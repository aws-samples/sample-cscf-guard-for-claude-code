#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""cscf-guard: Claude Code hook that routes package installs through cscf.

Modes
  (default)        PreToolUse hook for the Bash tool. Reads the hook event JSON on stdin.
                   - Denies package-manager commands that download dependencies and are not
                     run through `cscf`: installs for npm, npx, pip/pip3, python -m pip and gem,
                     plus build/test/fetch commands for cargo, go, mvn/mvnw and dotnet (Linux).
                     It tells the agent the exact command to rerun.
                   - If CSCF_PROFILE / CSCF_REGION are set, a cscf command must carry the same
                     AWS_PROFILE / AWS_REGION (inline or in the environment), so the hook checks
                     exactly the credentials cscf will use.
                   - Before a cscf command runs, checks those credentials with
                     `aws sts get-caller-identity`. If they are missing or expired, it denies the
                     command and asks the user to refresh them (cscf would block every package
                     with exit code 1 anyway).
  --session-start  SessionStart hook: warns the user and the agent at session start when
                   cscf is missing or the credentials are expired.
  --check          Human-readable status check. Exit 1 = cscf missing or credentials invalid;
                   exit 0 = not known to be broken (see the printed state).

Environment
  CSCF_PROFILE          AWS profile cscf should use. Required on cscf commands when set.
  CSCF_REGION           Region of your Continuum policies. Required on cscf commands when set.
  CSCF_GUARD_DISABLE=1  Turn the guard off (operator escape hatch).
  CSCF_GUARD_STRICT=1   Also deny pnpm, yarn, bun, poetry and pipx install/run commands
                        (cscf cannot wrap them).
  CSCF_GUARD_CRED_TTL   Seconds to cache a successful credential check (default 300).
  CSCF_GUARD_NO_CRED_CHECK=1  Skip the credential check.

uv/uvx are always exempt. This is a guard rail for an agent, not a security boundary:
commands inside scripts, Makefiles, `sh -c "..."` strings or eval are not inspected.
Enforce in CI too (CSCF_FAIL_CLOSED=1). Standard library only; Python 3.8+.
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

# --- subcommands that download dependencies, per package manager -------------------
NPM_SUB = {'install', 'i', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isntall', 'add',
           'ci', 'clean-install', 'ic', 'install-clean', 'isntall-clean',
           'install-test', 'it', 'install-ci-test', 'cit', 'clean-install-test', 'sit',
           'update', 'up', 'upgrade', 'udpate', 'exec', 'x'}
PIP_SUB = {'install', 'download', 'wheel'}
CARGO_SUB = {'build', 'b', 'check', 'c', 'run', 'r', 'test', 't', 'bench', 'install', 'fetch',
             'update', 'vendor', 'doc', 'd', 'clippy', 'add', 'generate-lockfile'}
GO_SUB = {'get', 'install', 'build', 'run', 'test', 'mod', 'generate', 'vet', 'list'}
GEM_SUB = {'install', 'i', 'update', 'fetch'}
DOTNET_SUB = {'restore', 'build', 'run', 'test', 'publish', 'pack', 'add', 'tool'}
MVN_NOOP = {'-v', '--version', '-h', '--help', 'help'}
STRICT_SUB = {'install', 'add', 'i', 'update', 'up', 'upgrade', 'dlx', 'x', 'exec', 'run', 'sync', 'lock'}

UNSUPPORTED = {'pnpm', 'yarn', 'bun', 'poetry', 'pipx'}   # denied only in strict mode
EXEMPT = {'uv', 'uvx'}                                   # never denied
WRAPPERS = {'sudo', 'env', 'time', 'command', 'exec', 'nohup', 'nice', 'stdbuf'}
OPS = {'&&', '||', ';', '|', '&', '|&', ';;', '(', ')', '{', '}', '!'}
ASSIGN = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')
PIP_NAME = re.compile(r'^pip(\d+(\.\d+)*)?$')
PY_NAME = re.compile(r'^python(\d+(\.\d+)*)?$')
INSTALL_CSCF = ('`npm install --global @aws-continuum/continuum-supply-chain-firewall` '
                'or `pip install aws-continuum-supply-chain-firewall`')
CRED_TIMEOUT = 15     # seconds per aws sts call; hooks.json allows 60 s per hook run

# The credential check runs BEFORE Claude Code's permission prompt, so nothing the agent
# writes into the command may reach it except these selector variables.
CHECK_ENV_ALLOW = ('AWS_PROFILE', 'AWS_REGION', 'AWS_DEFAULT_REGION')
# Inline assignments on a cscf command that could make the check (or cscf) run other code,
# read other config, or use other credentials. Such commands are denied outright.
UNSAFE_ASSIGN = re.compile(
    r'^(PATH|LD_\w*|DYLD_\w*|PYTHON\w*|AWS_CONFIG_FILE|AWS_SHARED_CREDENTIALS_FILE|AWS_CA_BUNDLE|'
    r'AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AWS_SECURITY_TOKEN|'
    r'AWS_WEB_IDENTITY_TOKEN_FILE|AWS_ROLE_ARN|AWS_CONTAINER_\w*|AWS_ENDPOINT_URL\w*)$')

# stderr patterns. Network trouble is checked first: cscf fails open when Continuum is
# unreachable, so the guard should not block on it.
NET_ERRORS = re.compile(
    r'Could not connect|EndpointConnectionError|Connection (was )?(refused|reset|aborted)|'
    r'timed out|Name or service not known|nodename nor servname|Temporary failure in name|'
    r'Network is unreachable|SSL validation failed|ProxyConnectionError', re.I)
CRED_ERRORS = re.compile(
    r'expired|ExpiredToken|InvalidClientTokenId|SignatureDoesNotMatch|UnrecognizedClient|'
    r'Unable to locate credentials|NoCredentialProviders|could not be found|'
    r'Error when retrieving token from sso|InvalidGrant|refresh failed|'
    r'Error loading SSO Token|AccessDenied', re.I)


# --- command parsing ---------------------------------------------------------------
def strip_heredocs(cmd):
    """Drop heredoc bodies so text written to files (README, Dockerfile) is not parsed."""
    out, lines, i = [], cmd.split('\n'), 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        m = re.search(r'<<-?\s*([\'"]?)([A-Za-z_][A-Za-z0-9_]*)\1', line)
        i += 1
        if m:
            while i < len(lines) and lines[i].strip() != m.group(2):
                i += 1
            i += 1
    return '\n'.join(out)


def segments(cmd):
    """Split a shell command line into simple-command token lists."""
    cmd = strip_heredocs(cmd.replace('\\\n', ' '))
    segs = []
    for line in cmd.split('\n'):
        lex = shlex.shlex(line, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = '#'
        try:
            toks = list(lex)
        except ValueError:          # unbalanced quotes: fall back to a plain split
            toks = line.split()
        cur = []
        for t in toks:
            if t in OPS:
                if cur:
                    segs.append(cur)
                cur = []
            else:
                cur.append(t)
        if cur:
            segs.append(cur)
    return segs


def unwrap(toks):
    """Strip leading VAR=value assignments and wrappers (sudo, env, time...)."""
    prefix, i = [], 0
    while i < len(toks):
        t = toks[i]
        if ASSIGN.match(t):
            prefix.append(t)
            i += 1
            continue
        if os.path.basename(t) in WRAPPERS:
            i += 1
            while i < len(toks) and (toks[i].startswith('-') or ASSIGN.match(toks[i])):
                if ASSIGN.match(toks[i]):
                    prefix.append(toks[i])
                i += 1
            continue
        break
    return prefix, toks[i:]


def first_arg(args, value_flags=()):
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in value_flags:
            skip = True
            continue
        if a.startswith('-'):
            continue
        return a
    return None


def python_pip_args(args):
    """For `python [-flags] -m pip ...` return the args after `pip`, else None."""
    i = 0
    while i < len(args) and args[i].startswith('-') and args[i] != '-m':
        i += 1
    if i + 1 < len(args) and args[i] == '-m' and PIP_NAME.match(args[i + 1]):
        return args[i + 2:]
    return None


def classify(toks):
    """Return (manager, needs_cscf, note) for one simple command."""
    if not toks:
        return None, False, ''
    base = os.path.basename(toks[0])
    args = toks[1:]
    if base == 'cscf':
        return 'cscf', False, ''
    if base in EXEMPT:
        return base, False, ''
    if PY_NAME.match(base):
        pip_args = python_pip_args(args)
        if pip_args is not None:
            return 'pip', first_arg(pip_args) in PIP_SUB, 'python -m pip'
        return None, False, ''
    if base == 'npm':
        return 'npm', first_arg(args, ('--prefix', '-C', '--workspace', '-w')) in NPM_SUB, ''
    if base == 'npx':
        return 'npx', True, 'npx'
    if PIP_NAME.match(base):
        return 'pip', first_arg(args) in PIP_SUB, ''
    if base == 'cargo':
        return 'cargo', first_arg([a for a in args if not a.startswith('+')]) in CARGO_SUB, ''
    if base == 'go':
        return 'go', first_arg(args) in GO_SUB, ''
    if base in ('mvn', 'mvnw'):
        return 'mvn', bool(args) and not all(a in MVN_NOOP for a in args), ''
    if base == 'gem':
        return 'gem', first_arg(args) in GEM_SUB, ''
    if base == 'dotnet':
        if not sys.platform.startswith('linux'):
            return 'dotnet', False, ''          # cscf wraps dotnet on Linux only
        return 'dotnet', first_arg(args) in DOTNET_SUB, ''
    if base in UNSUPPORTED:
        strict = os.environ.get('CSCF_GUARD_STRICT') == '1'
        sub = first_arg(args)
        installs = sub in STRICT_SUB or (base == 'yarn' and sub is None)   # bare `yarn` installs
        return base, strict and installs, 'unsupported'
    return None, False, ''


def npx_to_npm_exec(args):
    """Map `npx [npx-flags] cmd args` to the args of `npm exec --yes ... -- cmd args`."""
    opts, i = [], 0
    while i < len(args) and args[i].startswith('-'):
        a = args[i]
        if a in ('-p', '--package') and i + 1 < len(args):
            opts.append('--package=' + args[i + 1])
            i += 2
            continue
        if a.startswith('--package='):
            opts.append(a)
        elif a == '--':
            i += 1
            break
        # -y/--yes/--no/-q/--quiet and other npx flags are dropped (--yes is always added)
        i += 1
    return opts, args[i:]


def required_env():
    """AWS_* values that cscf commands must carry, from CSCF_PROFILE / CSCF_REGION."""
    req = []
    if os.environ.get('CSCF_PROFILE'):
        req.append(('AWS_PROFILE', os.environ['CSCF_PROFILE']))
    if os.environ.get('CSCF_REGION'):
        req.append(('AWS_REGION', os.environ['CSCF_REGION']))
    return req


def suggestion(prefix, toks, note):
    have = {p.split('=', 1)[0] for p in prefix}
    env = list(prefix) + ['%s=%s' % (k, v) for k, v in required_env()
                          if k not in have and os.environ.get(k) != v]
    lead = (' '.join(shlex.quote(e) for e in env) + ' ') if env else ''
    q = lambda ts: ' '.join(shlex.quote(t) for t in ts)
    if note == 'npx':
        opts, rest = npx_to_npm_exec(toks[1:])
        return lead + 'cscf npm exec --yes ' + (q(opts) + ' ' if opts else '') + '-- ' + q(rest)
    if note == 'python -m pip':
        i = toks.index('-m')
        return lead + 'cscf pip ' + q(toks[i + 2:])
    if note == 'unsupported':
        return '(cscf cannot wrap %s: use npm/pip/cargo/go/mvn/gem through cscf, or ask the user)' % toks[0]
    return lead + 'cscf ' + q(toks)


# --- credential check --------------------------------------------------------------
def _cache_dir():
    base = os.environ.get('XDG_CACHE_HOME') or os.path.join(os.path.expanduser('~'), '.cache')
    return os.path.join(base, 'cscf-guard')


def unsafe_assignments(prefix):
    """Names of inline assignments that must not be set on a cscf command."""
    return [p.split('=', 1)[0] for p in prefix if UNSAFE_ASSIGN.match(p.split('=', 1)[0])]


def effective_env(prefix=()):
    """Environment for the credential check: the hook's own env plus only the allowed
    inline selectors (AWS_PROFILE / AWS_REGION / AWS_DEFAULT_REGION)."""
    env = os.environ.copy()
    for p in prefix:
        k, v = p.split('=', 1)
        if k in CHECK_ENV_ALLOW:
            env[k] = v
    return env


def configured_env():
    """For --check / --session-start: the env a correctly prefixed cscf command will see."""
    env = os.environ.copy()
    env.update(dict(required_env()))
    return env


def _ttl():
    try:
        return max(0, int(os.environ.get('CSCF_GUARD_CRED_TTL', '300')))
    except ValueError:
        return 300


def _read_cache(path):
    """Return the cached caller ARN if a fresh successful check is cached, else None."""
    try:
        with open(path, encoding='utf-8') as fh:
            c = json.load(fh)
        fresh = time.time() - float(c['ts']) < _ttl()
    except (OSError, ValueError, KeyError, TypeError):
        return None                 # no cache or unreadable cache: run the check
    return str(c.get('arn', '')) if fresh else None


def _write_cache(path, arn):
    """Best effort: a cache that can't be written only means the next check runs again."""
    try:
        os.makedirs(_cache_dir(), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump({'ts': time.time(), 'arn': arn}, fh)
    except OSError:
        return False
    return True


def check_credentials(env, use_cache=True):
    """Return (state, detail). state: 'ok' | 'invalid' | 'unknown'."""
    if os.environ.get('CSCF_GUARD_NO_CRED_CHECK') == '1':
        return 'unknown', 'check skipped (CSCF_GUARD_NO_CRED_CHECK=1)'
    # aws is always resolved from the hook's own PATH, never from the command's.
    env = dict(env, PATH=os.environ.get('PATH', ''))
    if not shutil.which('aws', path=env['PATH']):
        return 'unknown', 'aws CLI not found; credentials not pre-checked'
    ident = '|'.join(env.get(k, '') for k in (
        'AWS_PROFILE', 'AWS_ACCESS_KEY_ID', 'AWS_SESSION_TOKEN', 'AWS_REGION',
        'AWS_CONFIG_FILE', 'AWS_SHARED_CREDENTIALS_FILE'))
    key = hashlib.sha256(ident.encode()).hexdigest()[:16]
    cache = os.path.join(_cache_dir(), 'creds-%s.json' % key)
    cached = _read_cache(cache) if use_cache else None
    if cached is not None:
        return 'ok', cached + ' (cached)'
    try:
        # Fixed argument list (no shell, no user input); `aws` comes from the hook's own PATH.
        r = subprocess.run(['aws', 'sts', 'get-caller-identity', '--output', 'json'],
                           env=env, capture_output=True, text=True, timeout=CRED_TIMEOUT)
    except subprocess.TimeoutExpired:
        return 'unknown', 'credential check timed out'
    if r.returncode == 0:
        try:
            arn = json.loads(r.stdout).get('Arn', '')
        except ValueError:
            arn = ''
        _write_cache(cache, arn)
        return 'ok', arn
    lines = (r.stderr or r.stdout).strip().splitlines()
    err = lines[-1] if lines else 'aws sts get-caller-identity failed'
    whole = r.stderr or r.stdout or ''
    if NET_ERRORS.search(whole):
        return 'unknown', err
    return ('invalid' if CRED_ERRORS.search(whole) else 'unknown'), err


def refresh_hint(env, detail=''):
    profile = env.get('AWS_PROFILE')
    if profile and 'could not be found' in detail:
        return '! aws configure sso --profile %s   (profile is not set up yet)' % profile
    if profile:
        return '! aws sso login --profile %s' % profile
    return '! aws sso login   (or your usual credential refresh, e.g. a new access key / credential_process)'


def cred_message(env, detail):
    who = ('profile `%s`' % env['AWS_PROFILE']) if env.get('AWS_PROFILE') else 'the default credential chain'
    return ('AWS credentials for cscf (%s) are missing or expired: %s\n'
            'cscf blocks every package when authentication fails. Refresh them by typing this in the '
            'Claude Code prompt:\n    %s\nthen ask the agent to retry.' % (who, detail, refresh_hint(env, detail)))


# --- hook output -------------------------------------------------------------------
def deny(reason, user_msg=None):
    out = {'hookSpecificOutput': {'hookEventName': 'PreToolUse',
                                  'permissionDecision': 'deny',
                                  'permissionDecisionReason': reason}}
    if user_msg:
        out['systemMessage'] = user_msg
    print(json.dumps(out))
    return 0


def pre_tool_use(event):
    if event.get('tool_name') != 'Bash':
        return 0
    cmd = (event.get('tool_input') or {}).get('command') or ''
    if not cmd.strip():
        return 0
    blocked, cscf_segs = [], []
    for seg in segments(cmd):
        prefix, toks = unwrap(seg)
        mgr, needs, note = classify(toks)
        if needs:
            blocked.append((' '.join(seg), suggestion(prefix, toks, note)))
        elif mgr == 'cscf':
            cscf_segs.append((seg, prefix, toks))

    if blocked:
        intro = ('cscf-guard denied this command: package installs must run through the AWS Continuum '
                 'for software supply chain CLI (cscf), which checks each package before it installs.')
        lines = [intro, '']
        for orig, sug in blocked:
            lines += ['  denied  : ' + orig, '  rerun as: ' + sug]
        lines.append('')
        if not shutil.which('cscf'):
            lines.append('cscf is not on PATH. Stop and ask the user to install it: ' + INSTALL_CSCF + '.')
        lines.append('Follow the cscf-package-installs skill. Never bypass this guard or retry without cscf.')
        return deny('\n'.join(lines))

    if not cscf_segs:
        return 0
    if not shutil.which('cscf'):
        return deny('cscf is not on PATH. Stop and ask the user to install it: ' + INSTALL_CSCF + '.',
                    'cscf-guard: cscf is not installed. Install it with ' + INSTALL_CSCF + '.')
    for seg, prefix, toks in cscf_segs:
        bad = unsafe_assignments(prefix)
        if bad:
            return deny('cscf-guard denied this command: cscf commands must not set %s inline. '
                        'These variables change which program, configuration or credentials run. '
                        'Remove them and rerun; if the user really needs them, ask the user to set '
                        'them in their own shell or settings.' % ', '.join(sorted(set(bad))),
                        'cscf-guard: denied a cscf command that set %s inline.' % ', '.join(sorted(set(bad))))
    checked = set()
    for seg, prefix, toks in cscf_segs:
        env = effective_env(prefix)
        missing = [(k, v) for k, v in required_env() if env.get(k) != v]
        if missing:
            fix = ' '.join('%s=%s' % kv for kv in missing)
            return deny('cscf-guard: this project runs cscf with %s so the policies and credentials '
                        'match. Rerun as:\n  %s %s' % (fix, fix, ' '.join(seg)))
        key = (env.get('AWS_PROFILE'), env.get('AWS_ACCESS_KEY_ID'), env.get('AWS_REGION'))
        if key in checked:
            continue
        checked.add(key)
        state, detail = check_credentials(env)
        if state == 'invalid':
            msg = cred_message(env, detail)
            return deny(msg + '\nDo not run the login yourself and do not retry without cscf. '
                        'Tell the user the exact command above and wait.',
                        'cscf-guard: ' + msg)
    return 0


def session_start():
    issues, ctx = [], []
    if not shutil.which('cscf'):
        issues.append('cscf is not installed. Install it with ' + INSTALL_CSCF + '.')
    else:
        env = configured_env()
        state, detail = check_credentials(env)
        if state == 'invalid':
            issues.append(cred_message(env, detail))
        elif state == 'ok':
            ctx.append('cscf credentials OK.')
    ctx.append('cscf-guard is active: run npm/pip/cargo/go/mvn/gem/dotnet dependency commands as '
               '`cscf <pm> ...`; uv is exempt.')
    req = required_env()
    if req:
        ctx.append('Prefix cscf commands with ' + ' '.join('%s=%s' % kv for kv in req) + '.')
    out = {'hookSpecificOutput': {'hookEventName': 'SessionStart',
                                  'additionalContext': ' '.join(ctx + issues)}}
    if issues:
        out['systemMessage'] = 'cscf-guard: ' + ' '.join(issues)
    print(json.dumps(out))
    return 0


def check_cli():
    path = shutil.which('cscf')
    print('cscf        :', path or 'NOT FOUND (install: %s)' % INSTALL_CSCF)
    env = configured_env()
    print('profile     :', env.get('AWS_PROFILE') or '(default chain)')
    print('region      :', env.get('AWS_REGION') or env.get('AWS_DEFAULT_REGION') or '(not set)')
    state, detail = check_credentials(env, use_cache=False)
    print('credentials :', state, '-', detail)
    if state == 'invalid':
        print('refresh     :', refresh_hint(env, detail).lstrip('! '))
    return 0 if path and state != 'invalid' else 1


def main(argv):
    if '--check' in argv:
        return check_cli()
    if os.environ.get('CSCF_GUARD_DISABLE') == '1':
        return 0
    if '--session-start' in argv:
        return session_start()
    try:
        event = json.load(sys.stdin)
    except Exception:
        return 0                    # malformed event: never break the session
    try:
        return pre_tool_use(event)
    except Exception as exc:        # never fail open silently: deny and explain
        return deny('cscf-guard hit an internal error (%s: %s). Ask the user to check the hook.'
                    % (type(exc).__name__, exc))


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
