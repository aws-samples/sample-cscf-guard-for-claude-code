# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Live check that cscf is really in the install path (needs network + AWS credentials).

Run:  uv run --no-project python -I tests/live_cscf_check.py [--profile NAME] [--region us-west-2]
  or: python3 tests/live_cscf_check.py --profile NAME

What it proves
  1. cscf is installed.
  2. The credentials cscf will use are valid (aws sts get-caller-identity).
  3. The guard hook denies a bare `npm install` and suggests `cscf npm install`.
  4. CONTROL: with deliberately invalid AWS credentials and WITHOUT cscf, the download succeeds
     (the package manager itself does not use AWS credentials).
  5. NEGATIVE: with the same invalid credentials, `cscf pip3 download` exits 1 and downloads
     nothing. The only difference from step 4 is cscf, so the download really goes through
     Continuum. (cscf blocks every package when authentication fails.)
  6. POSITIVE: with your real credentials the same download succeeds (exit 0, or 3 = installed
     but at least one package got no decision).

It only downloads one small, pinned public package (six==1.17.0, or ms@2.1.3 via npm if pip3 is missing) into a
temp directory. Nothing is installed. Each run uses a few Continuum package evaluations.
If you have an ENFORCE policy that denies the test package, step 6 reports FAIL (exit 1): expected.
"""
import argparse
import json
import os
import secrets
import shutil
import string
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(HERE, '..', 'hooks', 'cscf_guard.py')
results = []


def step(name, ok, detail=''):
    results.append(ok)
    print('[%s] %s%s' % ('PASS' if ok else 'FAIL', name, ('\n       ' + detail) if detail else ''))


def run_fixed(argv, env=None, stdin=None, timeout=300):
    """Run a fixed argument list built by this script (no shell, no external input)."""
    allowed = {'cscf', 'pip3', 'npm', sys.executable}
    if not argv or argv[0] not in allowed:
        raise ValueError('unexpected command: %r' % (argv[:1],))
    return subprocess.run(argv, env=env, input=stdin, capture_output=True, text=True,  # nosec B603 # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
                          timeout=timeout, check=False)


def download_cmd(dest):
    if shutil.which('pip3'):
        return ['pip3', 'download', '--no-deps', '--no-cache-dir', '--disable-pip-version-check',
                '-d', dest, 'six==1.17.0']
    if shutil.which('npm'):
        return ['npm', 'pack', 'ms@2.1.3', '--pack-destination', dest, '--cache', os.path.join(dest, '.npm')]
    return None


def run_cscf(env, dest, use_cscf=True):
    cmd = download_cmd(dest)
    if use_cscf:
        cmd = ['cscf', '--log-level=info'] + cmd
    r = run_fixed(cmd, env=env)
    files = [f for f in os.listdir(dest) if not f.startswith('.')]
    return r, files


def tail(r, n=6):
    out = ((r.stdout or '') + (r.stderr or '')).strip().splitlines()
    return '\n       '.join(out[-n:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--profile', default=os.environ.get('CSCF_PROFILE') or os.environ.get('AWS_PROFILE'))
    ap.add_argument('--region', default=os.environ.get('CSCF_REGION') or 'us-west-2')
    a = ap.parse_args()

    env = os.environ.copy()
    if a.profile:
        env['AWS_PROFILE'] = a.profile
    env['AWS_REGION'] = a.region

    # 1. cscf installed
    path = shutil.which('cscf')
    ver = run_fixed(['cscf', '--version'], timeout=30).stdout.strip() if path else ''
    step('cscf installed', bool(path), ver or 'not on PATH')
    if not path:
        return finish()
    if not download_cmd('.'):
        step('pip3 or npm available for the test download', False)
        return finish()

    # 2. credentials valid
    r = run_fixed([sys.executable, HOOK, '--check'], env=env, timeout=60)
    step('credentials valid for cscf', r.returncode == 0, r.stdout.strip().replace('\n', '\n       '))
    creds_ok = r.returncode == 0

    # 3. hook denies a bare install and points at cscf
    ev = json.dumps({'tool_name': 'Bash', 'tool_input': {'command': 'npm install ms@2.1.3'}})
    r = run_fixed([sys.executable, HOOK], env=env, stdin=ev, timeout=60)
    try:
        hso = json.loads(r.stdout)['hookSpecificOutput']
        ok = hso['permissionDecision'] == 'deny' and 'cscf npm install ms@2.1.3' in hso['permissionDecisionReason']
    except Exception:
        ok = False
    step('guard hook denies `npm install ms@2.1.3` and suggests cscf', ok)

    # 4-5. control without cscf, then negative with cscf: invalid credentials must block the download
    bad = {k: v for k, v in env.items() if not k.startswith('AWS_') or k == 'AWS_REGION'}
    # Random, syntactically valid but non-existent credentials, generated per run.
    bad.update(AWS_ACCESS_KEY_ID='ASIA' + ''.join(secrets.choice(string.ascii_uppercase + '234567') for _ in range(16)),
               AWS_SECRET_ACCESS_KEY=secrets.token_urlsafe(30)[:40],
               AWS_SESSION_TOKEN=secrets.token_urlsafe(64),
               AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull)
    with tempfile.TemporaryDirectory() as d:
        r, files = run_cscf(bad, d, use_cscf=False)
    step('control: invalid credentials, no cscf -> download succeeds', r.returncode == 0 and bool(files),
         'exit=%s files=%s' % (r.returncode, files))
    with tempfile.TemporaryDirectory() as d:
        r, files = run_cscf(bad, d)
    step('negative: invalid credentials -> cscf blocks (exit 1, nothing downloaded)',
         r.returncode == 1 and not files, 'exit=%s files=%s\n       %s' % (r.returncode, files, tail(r)))

    # 6. positive: real credentials -> download allowed through cscf
    if not creds_ok:
        step('positive: download through cscf with your credentials', False,
             'skipped: refresh credentials first (aws sso login%s)' % (' --profile ' + a.profile if a.profile else ''))
        return finish()
    with tempfile.TemporaryDirectory() as d:
        r, files = run_cscf(env, d)
    ok = r.returncode in (0, 3) and bool(files)
    note = ' (exit 3: installed but some package got no decision; check region/endpoint/proxy)' if r.returncode == 3 else ''
    step('positive: download allowed through cscf with your credentials' + note, ok,
         'exit=%s files=%s\n       %s' % (r.returncode, files, tail(r)))
    return finish()


def finish():
    print('\n%d/%d checks passed' % (sum(results), len(results)))
    return 0 if results and all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
