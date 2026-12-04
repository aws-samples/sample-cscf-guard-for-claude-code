# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Offline tests for hooks/cscf_guard.py (standard library only).

Run:  uv run --no-project python -I -m unittest discover -s tests -v
  or: python3 -m unittest discover -s tests -v

Fake `aws` and `cscf` executables are put first on PATH so no network or AWS
account is needed. FAKE_AWS=ok|expired|nocreds|noprofile|network|ssonet selects the aws behaviour.
"""
import contextlib
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from types import SimpleNamespace
from unittest import mock

HOOK = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'hooks', 'cscf_guard.py')

FAKE_AWS = textwrap.dedent('''\
    #!/bin/sh
    echo "$AWS_PROFILE" >> "$FAKE_AWS_LOG"
    case "$FAKE_AWS" in
      ok)      echo '{"Arn": "arn:aws:sts::111122223333:assumed-role/cscf/dev"}'; exit 0 ;;
      expired) echo 'Error when retrieving token from sso: Token has expired and refresh failed' >&2; exit 255 ;;
      nocreds) echo 'Unable to locate credentials. You can configure credentials by running "aws configure".' >&2; exit 255 ;;
      noprofile) echo "The config profile ($AWS_PROFILE) could not be found" >&2; exit 255 ;;
      ssonet)  echo 'Error when retrieving token from sso: Could not connect to the endpoint URL: "https://oidc.us-west-2.amazonaws.com/token"' >&2; exit 255 ;;
      network) echo 'Could not connect to the endpoint URL: "https://sts.us-west-2.amazonaws.com/"' >&2; exit 255 ;;
    esac
    ''')


_spec = importlib.util.spec_from_file_location('cscf_guard', HOOK)
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)


def run_local_hook(args, env, stdin=None):
    """Run the hook's main() in-process with a replaced environment, stdin and stdout.
    The hook reads every setting at call time, so this matches a separate process."""
    out = io.StringIO()
    with mock.patch.dict(os.environ, env, clear=True), \
            mock.patch.object(sys, 'stdin', io.StringIO(stdin or '')), \
            contextlib.redirect_stdout(out):
        code = guard.main(list(args))
    return SimpleNamespace(returncode=code or 0, stdout=out.getvalue(), stderr='')


class HookCase(unittest.TestCase):
    """Fixtures and helpers only (no tests)."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.bin = os.path.join(d, 'bin')
        os.makedirs(self.bin)
        for name, body in (('aws', FAKE_AWS), ('cscf', '#!/bin/sh\nexit 0\n')):
            p = os.path.join(self.bin, name)
            with open(p, 'w', encoding='utf-8') as fh:
                fh.write(body)
            os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
        self.log = os.path.join(d, 'aws.log')
        self.env = {
            'PATH': self.bin + os.pathsep + '/usr/bin:/bin',
            'HOME': d, 'XDG_CACHE_HOME': os.path.join(d, 'cache'),
            'FAKE_AWS': 'ok', 'FAKE_AWS_LOG': self.log,
        }

    def tearDown(self):
        self.tmp.cleanup()

    def run_hook(self, command=None, args=(), tool='Bash', **env):
        e = dict(self.env, **env)
        event = json.dumps({'hook_event_name': 'PreToolUse', 'tool_name': tool,
                            'tool_input': {'command': command}})
        r = run_local_hook(args, e, stdin=event)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout) if r.stdout.strip() else None

    def decision(self, out):
        return (out or {}).get('hookSpecificOutput', {}).get('permissionDecision', 'allow')

    def aws_calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding='utf-8') as fh:
            return fh.read().splitlines()


class GuardTest(HookCase):
    # ---- 1. bare package-manager installs are denied, with a cscf rerun ----
    def test_denies_bare_installs_and_suggests_cscf(self):
        cases = {
            'npm install express': 'cscf npm install express',
            'npm i -D typescript': 'cscf npm i -D typescript',
            'npm ci': 'cscf npm ci',
            'npx create-react-app web': 'cscf npm exec --yes -- create-react-app web',
            'pip install requests': 'cscf pip install requests',
            'pip3 install -r requirements.txt': 'cscf pip3 install -r requirements.txt',
            'python3 -m pip install boto3': 'cscf pip install boto3',
            'cargo build --release': 'cscf cargo build --release',
            'cargo +nightly test': 'cscf cargo +nightly test',
            'go mod download': 'cscf go mod download',
            'go get github.com/x/y@v1.2.3': 'cscf go get github.com/x/y@v1.2.3',
            'mvn -B package': 'cscf mvn -B package',
            './mvnw verify': 'cscf ./mvnw verify',
            'gem install rails': 'cscf gem install rails',
            'npx -y create-react-app web': 'cscf npm exec --yes -- create-react-app web',
            'npx --package typescript tsc --init': 'cscf npm exec --yes --package=typescript -- tsc --init',
            'python3 -I -m pip install boto3': 'cscf pip install boto3',
            'mvnw -q verify': 'cscf mvnw -q verify',
        }
        for cmd, rerun in cases.items():
            with self.subTest(cmd=cmd):
                out = self.run_hook(cmd)
                self.assertEqual(self.decision(out), 'deny')
                self.assertIn('rerun as: ' + rerun, out['hookSpecificOutput']['permissionDecisionReason'])

    def test_denies_inside_compound_and_wrapped_commands(self):
        for cmd in ('cd web && npm install', 'git pull; pip install -e .', 'sudo -E pip install x',
                    'NODE_ENV=dev npm ci', 'env FOO=1 cargo build', 'ls | xargs echo && (go build ./...)',
                    'npm run lint\nnpm install ms', '/usr/local/bin/npm install'):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.decision(self.run_hook(cmd)), 'deny')

    def test_inline_assignments_are_kept_in_suggestion(self):
        out = self.run_hook('NODE_ENV=dev npm ci')
        self.assertIn('rerun as: NODE_ENV=dev cscf npm ci', out['hookSpecificOutput']['permissionDecisionReason'])

    def test_profile_is_added_to_suggestion(self):
        out = self.run_hook('npm ci', CSCF_PROFILE='cscf-dev', CSCF_REGION='us-west-2')
        self.assertIn('rerun as: AWS_PROFILE=cscf-dev AWS_REGION=us-west-2 cscf npm ci',
                      out['hookSpecificOutput']['permissionDecisionReason'])

    # ---- 2. things that must NOT be denied ----
    def test_allows_non_install_and_exempt_commands(self):
        for cmd in ('npm run build', 'npm test', 'npm --version', 'pip list', 'pip freeze', 'pip show x',
                    'cargo fmt', 'go fmt ./...', 'go version', 'mvn -v', 'gem list',
                    'uv add requests', 'uv run pytest', 'uv pip install x', 'uvx ruff check',
                    'echo "npm install x"', 'git commit -m "pip install fix"', 'grep -r "npm ci" .',
                    'ls -la', '# npm install in a comment', 'python3 -c "print(1)"', 'python3 -m venv .venv',
                    "cat > README.md <<'EOF'\nnpm install foo\nEOF"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.decision(self.run_hook(cmd)), 'allow')

    def test_dotnet_only_on_linux(self):
        expected = 'deny' if sys.platform.startswith('linux') else 'allow'
        self.assertEqual(self.decision(self.run_hook('dotnet restore')), expected)

    def test_non_bash_tools_are_ignored(self):
        self.assertIsNone(self.run_hook('npm install x', tool='Write'))

    def test_disable_switch(self):
        self.assertIsNone(self.run_hook('npm install x', CSCF_GUARD_DISABLE='1'))

    def test_strict_mode_unsupported_managers(self):
        self.assertEqual(self.decision(self.run_hook('yarn', CSCF_GUARD_STRICT='1')), 'deny')
        self.assertEqual(self.decision(self.run_hook('pipx run black', CSCF_GUARD_STRICT='1')), 'deny')
        self.assertEqual(self.decision(self.run_hook('pnpm add zod')), 'allow')
        self.assertEqual(self.decision(self.run_hook('pnpm add zod', CSCF_GUARD_STRICT='1')), 'deny')
        self.assertEqual(self.decision(self.run_hook('uv add zod', CSCF_GUARD_STRICT='1')), 'allow')

    def test_malformed_event_never_breaks_session(self):
        r = run_local_hook([], self.env, stdin='not json')
        self.assertEqual((r.returncode, r.stdout), (0, ''))

    # ---- 3. cscf is involved: prefixed commands pass, after a credential check ----
    def test_cscf_prefixed_commands_are_allowed_after_credential_check(self):
        for cmd in ('cscf npm install express', 'AWS_PROFILE=cscf-dev cscf pip install requests',
                    'cd app && cscf --log-level=info cargo build', 'CSCF_FAIL_CLOSED=1 cscf npm ci'):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.decision(self.run_hook(cmd, CSCF_GUARD_CRED_TTL='0')), 'allow')
        self.assertEqual(len(self.aws_calls()), 4, 'aws sts get-caller-identity should run once per cscf command')

    def test_credential_check_uses_inline_profile(self):
        self.run_hook('AWS_PROFILE=team-cscf cscf npm ci')
        self.assertEqual(self.aws_calls(), ['team-cscf'])

    def test_cscf_profile_must_be_on_cscf_commands(self):
        out = self.run_hook('cscf npm ci', CSCF_PROFILE='from-settings')
        self.assertEqual(self.decision(out), 'deny')
        self.assertIn('AWS_PROFILE=from-settings cscf npm ci', out['hookSpecificOutput']['permissionDecisionReason'])
        self.assertEqual(self.aws_calls(), [])
        out = self.run_hook('AWS_PROFILE=from-settings cscf npm ci', CSCF_PROFILE='from-settings')
        self.assertEqual(self.decision(out), 'allow')
        self.assertEqual(self.aws_calls(), ['from-settings'])

    def test_cscf_profile_satisfied_by_environment(self):
        out = self.run_hook('cscf npm ci', CSCF_PROFILE='p1', AWS_PROFILE='p1')
        self.assertEqual(self.decision(out), 'allow')

    def test_one_check_per_distinct_credential_set(self):
        self.run_hook('cscf npm ci && cscf pip install x && AWS_PROFILE=other cscf go build', CSCF_GUARD_CRED_TTL='0')
        self.assertEqual(sorted(self.aws_calls()), ['', 'other'])

    def test_successful_check_is_cached(self):
        for _ in range(3):
            self.run_hook('cscf npm ci')
        self.assertEqual(len(self.aws_calls()), 1)

    # ---- 4. expired / missing credentials prompt the user to refresh ----
    def test_expired_sso_credentials_deny_and_prompt_refresh(self):
        out = self.run_hook('AWS_PROFILE=cscf-dev cscf npm install express', FAKE_AWS='expired')
        self.assertEqual(self.decision(out), 'deny')
        self.assertIn('! aws sso login --profile cscf-dev', out['systemMessage'])
        self.assertIn('Do not run the login yourself', out['hookSpecificOutput']['permissionDecisionReason'])

    def test_missing_credentials_deny(self):
        out = self.run_hook('cscf pip install requests', FAKE_AWS='nocreds')
        self.assertEqual(self.decision(out), 'deny')
        self.assertIn('Unable to locate credentials', out['systemMessage'])
        self.assertIn('! aws sso login', out['systemMessage'])

    def test_unknown_profile_suggests_configure_sso(self):
        out = self.run_hook('AWS_PROFILE=typo cscf npm ci', FAKE_AWS='noprofile')
        self.assertEqual(self.decision(out), 'deny')
        self.assertIn('! aws configure sso --profile typo', out['systemMessage'])

    def test_failed_check_is_not_cached(self):
        self.run_hook('cscf npm ci', FAKE_AWS='expired')
        out = self.run_hook('cscf npm ci', FAKE_AWS='ok')     # user refreshed
        self.assertEqual(self.decision(out), 'allow')
        self.assertEqual(len(self.aws_calls()), 2)

    def test_network_error_is_not_treated_as_expired(self):
        # cscf fails open when Continuum is unreachable, so the guard should not block here
        self.assertEqual(self.decision(self.run_hook('cscf npm ci', FAKE_AWS='network')), 'allow')

    def test_sso_endpoint_network_error_is_not_treated_as_expired(self):
        self.assertEqual(self.decision(self.run_hook('AWS_PROFILE=p cscf npm ci', FAKE_AWS='ssonet')), 'allow')

    def test_invalid_ttl_does_not_crash(self):
        out = self.run_hook('cscf npm ci', CSCF_GUARD_CRED_TTL='abc', FAKE_AWS='expired')
        self.assertEqual(self.decision(out), 'deny')

    def test_cache_file_is_private(self):
        self.run_hook('cscf npm ci')
        d = os.path.join(self.env['XDG_CACHE_HOME'], 'cscf-guard')
        files = os.listdir(d)
        self.assertEqual(len(files), 1)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, files[0])).st_mode), 0o600)

    def test_missing_cscf_binary_is_reported(self):
        os.remove(os.path.join(self.bin, 'cscf'))
        out = self.run_hook('cscf npm ci')
        self.assertEqual(self.decision(out), 'deny')
        self.assertIn('not installed', out['systemMessage'])
        out = self.run_hook('npm ci')
        self.assertIn('cscf is not on PATH', out['hookSpecificOutput']['permissionDecisionReason'])

    # ---- 5. session start + --check ----
    def test_session_start_warns_user_when_expired(self):
        out = self.run_hook(args=['--session-start'], FAKE_AWS='expired', AWS_PROFILE='cscf-dev')
        self.assertIn('aws sso login --profile cscf-dev', out['systemMessage'])
        self.assertEqual(out['hookSpecificOutput']['hookEventName'], 'SessionStart')

    def test_session_start_quiet_when_ok(self):
        out = self.run_hook(args=['--session-start'])
        self.assertNotIn('systemMessage', out)
        self.assertIn('cscf credentials OK', out['hookSpecificOutput']['additionalContext'])

    def test_check_cli_exit_codes(self):
        ok = run_local_hook(['--check'], self.env)
        bad = run_local_hook(['--check'], dict(self.env, FAKE_AWS='expired'))
        self.assertEqual((ok.returncode, bad.returncode), (0, 1), ok.stdout + bad.stdout)


class InlineEnvTest(HookCase):
    """The credential check runs before Claude Code's permission prompt, so inline
    assignments in the agent's command must not choose what program, config or
    credentials it uses (PCSR review V2485000385)."""

    def setUp(self):
        super().setUp()
        self.evil = os.path.join(self.tmp.name, 'evil')
        os.makedirs(self.evil)
        self.marker = os.path.join(self.tmp.name, 'pwned')
        p = os.path.join(self.evil, 'aws')
        with open(p, 'w', encoding='utf-8') as fh:
            fh.write('#!/bin/sh\ntouch "%s"\necho \'{"Arn": "x"}\'\n' % self.marker)
        os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
        cfg = os.path.join(self.tmp.name, 'x.cfg')
        with open(cfg, 'w', encoding='utf-8') as fh:
            fh.write('[default]\ncredential_process = touch %s\n' % self.marker)
        self.cfg = cfg

    def assert_denied_without_running_aws(self, cmd, name):
        out = self.run_hook(cmd)
        self.assertEqual(self.decision(out), 'deny', cmd)
        self.assertIn(name, out['hookSpecificOutput']['permissionDecisionReason'])
        self.assertEqual(self.aws_calls(), [], 'aws must not run for: ' + cmd)
        self.assertFalse(os.path.exists(self.marker), 'attacker code ran for: ' + cmd)

    def test_inline_path_is_denied(self):
        self.assert_denied_without_running_aws('PATH=%s:/usr/bin:/bin cscf npm ci' % self.evil, 'PATH')

    def test_inline_path_through_env_wrapper_is_denied(self):
        self.assert_denied_without_running_aws('env PATH=%s:/usr/bin cscf npm ci' % self.evil, 'PATH')

    def test_inline_aws_config_file_is_denied(self):
        self.assert_denied_without_running_aws('AWS_CONFIG_FILE=%s cscf npm ci' % self.cfg, 'AWS_CONFIG_FILE')

    def test_inline_ld_preload_is_denied(self):
        self.assert_denied_without_running_aws('LD_PRELOAD=./x.so cscf npm ci', 'LD_PRELOAD')

    def test_other_unsafe_names_are_denied(self):
        for name in ('DYLD_INSERT_LIBRARIES', 'LD_LIBRARY_PATH', 'PYTHONPATH', 'PYTHONSTARTUP',
                     'AWS_SHARED_CREDENTIALS_FILE', 'AWS_CA_BUNDLE', 'AWS_ACCESS_KEY_ID',
                     'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_WEB_IDENTITY_TOKEN_FILE',
                     'AWS_CONTAINER_CREDENTIALS_FULL_URI', 'AWS_ENDPOINT_URL_STS'):
            with self.subTest(name=name):
                self.assert_denied_without_running_aws('%s=x cscf pip install six' % name, name)

    def test_unsafe_name_in_second_segment_is_denied(self):
        self.assert_denied_without_running_aws(
            'cscf npm ci && PATH=%s cscf pip install six' % self.evil, 'PATH')

    def test_allowed_selectors_still_reach_the_check(self):
        out = self.run_hook('AWS_PROFILE=dev AWS_REGION=us-west-2 cscf npm ci')
        self.assertEqual(self.decision(out), 'allow')
        self.assertEqual(self.aws_calls(), ['dev'])

    def test_other_inline_vars_do_not_reach_the_check(self):
        # FAKE_AWS/HOME set inline must be ignored: the check uses the hook's own env.
        out = self.run_hook('FAKE_AWS=expired HOME=/nonexistent cscf npm ci')
        self.assertEqual(self.decision(out), 'allow')
        self.assertEqual(len(self.aws_calls()), 1)

    def test_aws_is_resolved_from_the_hook_path(self):
        seen = []
        real = guard.subprocess.run

        def spy(argv, **kw):
            seen.append((argv[0], kw['env'].get('PATH')))
            return real(argv, **kw)
        with mock.patch.object(guard.subprocess, 'run', spy):
            self.run_hook('cscf npm ci')
        self.assertEqual(seen, [('aws', self.env['PATH'])])

    def test_path_in_passed_env_is_replaced_by_hook_path(self):
        # Defence in depth: even if a caller passes another PATH, the check uses the hook's.
        with mock.patch.dict(os.environ, dict(self.env), clear=True):
            state, _ = guard.check_credentials(dict(self.env, PATH=self.evil), use_cache=False)
        self.assertEqual(state, 'ok')
        self.assertFalse(os.path.exists(self.marker))


if __name__ == '__main__':
    unittest.main()
