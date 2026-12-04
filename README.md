# cscf-guard for Claude Code

A sample Claude Code plugin that routes a coding agent's package installs through the
[AWS Continuum for software supply chain](https://aws.amazon.com/about-aws/whats-new/2026/12/continuum-software-supply-chain-preview/) CLI (`cscf`, preview),
and asks the developer to refresh AWS credentials when they expire.

> **Disclaimer:** This is sample code for demonstration and learning. It is not intended for production use
> as-is. It is a guard rail for an AI agent, not a security boundary (see [Limits](#limits-read-before-relying-on-it)).
> Review, test and adapt it to your own security requirements before you use it with real workloads.
> AWS Continuum for software supply chain is in preview and is subject to change. Security in your own
> environment is your responsibility under the [AWS Shared Responsibility Model](https://aws.amazon.com/compliance/shared-responsibility-model/).

| Piece | What it does |
|---|---|
| `hooks/cscf_guard.py` (PreToolUse, Bash) | Denies package-manager commands that download dependencies unless they run through cscf: installs with npm, npx, pip/pip3, `python -m pip` and gem, plus build/test/fetch commands for cargo (`build`, `check`, `test`, `run`, `clippy`…), go (`build`, `test`, `get`, `mod`, `vet`, `list`…), any mvn/mvnw goal, and dotnet (Linux only). It tells the agent the exact `cscf ...` command to rerun. Before a cscf command runs, it checks the AWS credentials cscf will use. If they're expired or missing, it denies the command and shows **you** the refresh command. |
| `hooks/cscf_guard.py --session-start` | Warns at session start if cscf is missing or the credentials are expired. |
| `skills/cscf-package-installs/SKILL.md` | Teaches the agent the cscf syntax, how to read exit codes 0/1/3, and what to do when Continuum denies a package. |
| `uv` / `uvx` | **Exempt.** They are never denied. cscf can't wrap uv, so cover uv with your own controls. |

Requirements: Python 3.8+ (`python3` on PATH, standard library only), `cscf`, and the AWS CLI v2 for the credential check. Without the AWS CLI the check is skipped silently and cscf reports credential problems itself (exit 1).

## 1. One-time AWS setup (platform team)

1. Choose **one account and one region** for Continuum (preview regions: `us-east-1`, `us-west-2`, `eu-central-1`). Policies are per account and region, so every developer and CI job should use the same pair.
2. Create an IAM Identity Center permission set (for example `ContinuumPackageCheck`) with only:
   ```json
   { "Version": "2012-10-17",
     "Statement": [ { "Effect": "Allow", "Action": "continuum:CreatePackageDecision", "Resource": "*" } ] }
   ```
   `continuum:CreatePackageDecision` doesn't support resource-level permissions, which is why `Resource` is `"*"`. The permission set grants nothing else.
   Assign it to developers in that account. For CI, attach the same statement to the build role.
3. Optional: add deny policies (`KEV`, `INSPECTOR_SEVERITY`, `PACKAGE_IDENTITY`), starting in AUDIT mode. The malicious-package baseline is always on.

## 2. Developer setup

```sh
# install cscf (either one)
npm install --global @aws-continuum/continuum-supply-chain-firewall
pip install aws-continuum-supply-chain-firewall

# one-time SSO profile that holds the ContinuumPackageCheck permission set
aws configure sso --profile cscf-dev        # region: us-west-2
aws sso login --profile cscf-dev            # repeat when the session expires
```

## 3. Install the plugin

**Option A: plugin (recommended).** In Claude Code run:
```
/plugin marketplace add https://github.com/aws-samples/sample-cscf-guard-for-claude-code
/plugin install cscf-guard@cscf-guard-marketplace
```
To try it without installing, clone the repo and start Claude Code with `claude --plugin-dir /path/to/sample-cscf-guard-for-claude-code`.

**Option B: copy into a project.** Copy `hooks/cscf_guard.py` to `<repo>/.claude/hooks/`, copy `skills/cscf-package-installs/` to `<repo>/.claude/skills/`, and merge `examples/settings.json` into `<repo>/.claude/settings.json`. Commit them, and everyone working in the repo gets the guard.

Then tell the hook which profile and region cscf must use. Put this in `~/.claude/settings.json` or the project's `.claude/settings.json`:
```json
{ "env": { "CSCF_PROFILE": "cscf-dev", "CSCF_REGION": "us-west-2" } }
```
With these set, the hook requires every cscf command to carry `AWS_PROFILE=cscf-dev AWS_REGION=us-west-2` (inline, or already in the environment) and suggests commands in that form. That way the credentials the hook checks are the ones cscf actually uses.

## 4. Verify it works

| Test | Command | Proves |
|---|---|---|
| Offline unit tests (38) | `python3 -m unittest discover -s tests -v` | Dependency commands are denied with the right `cscf` rerun (including npx flags and `python -I -m pip`); uv, non-downloading commands, quoted text and heredocs pass; cscf commands must carry `CSCF_PROFILE`/`CSCF_REGION` and are credential-checked once per credential set; expired, missing or unknown profiles deny and show the refresh command; network errors don't; a bad TTL value doesn't crash the hook; the cache file is mode 0600 and never hides a failed check; inline `PATH`, `LD_*`/`DYLD_*`, `PYTHON*`, `AWS_CONFIG_FILE` and credential variables on a cscf command are denied before `aws` runs, and other inline variables never reach the check. |
| Live check (network + AWS) | `python3 tests/live_cscf_check.py --profile cscf-dev` | **cscf is really in the download path.** With deliberately invalid credentials, a plain `pip3 download six==1.17.0` succeeds (control), but the same download through cscf is blocked (exit 1, nothing downloaded). With your real credentials the cscf download succeeds. Uses `npm pack ms@2.1.3` if pip3 is missing. Test packages are pinned. |
| Agent end to end (uses model tokens) | `sh tests/e2e_agent_check.sh` and `sh tests/e2e_agent_check.sh expired` | A real Claude session gets denied on `npm install`, reruns it as `cscf npm install`, and the package installs. With an unusable profile, the agent stops and asks you to fix the credentials (the test profile doesn't exist, so the hint is `aws configure sso`). Each prints PASS/FAIL and exits 0/1. |
| Status | `python3 hooks/cscf_guard.py --check` | cscf path, profile, region and credential state. Exit 1 = cscf missing or credentials invalid. Exit 0 = not known to be broken; read the state (`unknown` means the check couldn't run). It prints your caller ARN, so don't paste the output publicly. |

Expected live-check output:
```
[PASS] cscf installed
[PASS] credentials valid for cscf
[PASS] guard hook denies `npm install ms@2.1.3` and suggests cscf
[PASS] control: invalid credentials, no cscf -> download succeeds
[PASS] negative control: invalid credentials -> cscf blocks (exit 1, nothing downloaded)
       cscf: ⛔ blocked 1 package(s): • pkg:pypi/six@1.17.0 — no verdict available (... could not authenticate ...)
[PASS] positive: download allowed through cscf with your credentials
6/6 checks passed
```
To check that your **deny policies** apply, create an ENFORCE `PACKAGE_IDENTITY` policy for a test package (for example `pkg:pypi/six`) in a non-production account and region. Run the live check: the positive step should now report FAIL with exit 1 and a decision id. Then delete the policy.

## When credentials expire

Before each cscf command, the hook runs `aws sts get-caller-identity`. It runs the `aws` found on the hook's own PATH, with the hook's own environment plus only the inline `AWS_PROFILE`, `AWS_REGION` and `AWS_DEFAULT_REGION` from the command. This check runs before Claude Code asks you to approve the command, so a cscf command that sets `PATH`, `LD_*`/`DYLD_*`, `PYTHON*`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CA_BUNDLE`, `AWS_ENDPOINT_URL*` or credential variables inline is denied without running anything. Set those in your own shell or settings if you really need them. A success is cached for 5 minutes (`CSCF_GUARD_CRED_TTL`), so a session that expires inside that window is caught by cscf itself (exit 1). If the check fails:

- The command is denied, and Claude Code shows you: `cscf-guard: AWS credentials for cscf (profile cscf-dev) are missing or expired: <error> cscf blocks every package when authentication fails. Refresh them by typing this in the Claude Code prompt: ! aws sso login --profile cscf-dev`
- The agent is told not to log in for you, and to wait.
- After you log in, ask the agent to retry. A failed check is never cached.
- If the profile doesn't exist, the hint is `aws configure sso --profile <name>` instead.
- Errors that look like network trouble (connection failures, DNS, timeouts) are not treated as expired credentials, because cscf fails open when Continuum is unreachable (exit 3). This classification is best effort, based on the AWS CLI's error text.

## Settings

| Variable | Default | Effect |
|---|---|---|
| `CSCF_PROFILE` | unset (default chain) | Profile cscf commands must use (`AWS_PROFILE`); checked and added to suggested commands |
| `CSCF_REGION` | unset | Region cscf commands must use (`AWS_REGION`); use the region your policies live in |
| `CSCF_GUARD_STRICT=1` | off | Also deny install/add/update/exec/run/sync commands (and bare `yarn`) for pnpm, yarn, bun, poetry and pipx, which cscf can't wrap |
| `CSCF_GUARD_CRED_TTL` | `300` | Seconds to cache a successful credential check |
| `CSCF_GUARD_NO_CRED_CHECK=1` | off | Skip the credential check (cscf still fails on bad credentials) |
| `CSCF_GUARD_DISABLE=1` | off | Turn the guard off (human escape hatch) |
| `CSCF_FAIL_CLOSED=1` | off | cscf's own setting: block packages that get no decision. Use it in CI. |

## Limits (read before relying on it)

- **It guards the agent; it isn't a security boundary.** The hook reads the command text. Installs hidden in scripts, Makefiles, `sh -c "..."` or `eval` are not detected, and command substitution is detected only on a best-effort basis. CI with `CSCF_FAIL_CLOSED=1` is the real gate.
- **Fail-open by default.** On a developer machine, a package that gets no decision still installs (exit 3). The skill tells the agent to report those packages.
- **`python -m pip` is rewritten to `cscf pip`.** cscf wraps `pip`/`pip3` by name, so in a virtualenv make sure the venv's `pip` is first on PATH.
- **Not inspected:** cached packages, vendored code and git dependencies; some private registry layouts; Maven mirrors outside `~/.m2/settings.xml`.
- **Proxies:** if npm, pip or cargo sets its own proxy, cscf exits 1. Use `HTTPS_PROXY` / `NO_PROXY` instead.
- **Install scripts still run** for allowed packages. cscf isn't a sandbox.
- **Preview:** cscf behaviour, regions and pricing (per package evaluation, with a 30-day free trial) may change.

## Clean up

1. Remove the plugin (`/plugin uninstall cscf-guard@cscf-guard-marketplace`), or delete the copied `.claude/hooks/cscf_guard.py`, `.claude/skills/cscf-package-installs/` and the hook entries in `.claude/settings.json`. Remove `CSCF_PROFILE` / `CSCF_REGION` from your Claude Code settings.
2. Delete the credential-check cache: `rm -rf ~/.cache/cscf-guard` (or `$XDG_CACHE_HOME/cscf-guard`).
3. In IAM Identity Center, remove the `ContinuumPackageCheck` account assignments and delete the permission set. Remove the statement from CI build roles.
4. Delete the Continuum deny policies you created for testing, in each account and region you used.
5. Optionally uninstall cscf (`npm uninstall --global @aws-continuum/continuum-supply-chain-firewall` or `pip uninstall aws-continuum-supply-chain-firewall`) and remove the `cscf-dev` profile from `~/.aws/config`.

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
