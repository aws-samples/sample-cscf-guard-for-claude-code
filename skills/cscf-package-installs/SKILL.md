---
name: cscf-package-installs
description: Run every package install through the AWS Continuum for software supply chain CLI (cscf). Use whenever you are about to install, add, update, restore, fetch or build dependencies with npm, npx, pip/pip3, python -m pip, cargo, go, mvn/mvnw, gem or dotnet, or when the cscf-guard hook denies a command or reports expired AWS credentials. uv/uvx are exempt.
---

# Package installs go through cscf

`cscf` wraps the package manager and checks each downloaded package with AWS Continuum before it installs. The cscf-guard hook denies bare installs, so get it right the first time.

## Rules

1. Prefix the package manager with `cscf`. Put cscf options before the manager:
   - `cscf npm ci`, `cscf npm install express`
   - `cscf pip install -r requirements.txt`, `cscf pip3 install requests`
   - `cscf cargo build --release`, `cscf go mod download`, `cscf mvn -B package`, `cscf gem install rails`
   - `cscf dotnet restore` (Linux only)
   - `npx <tool>` becomes `cscf npm exec --yes -- <tool>`
   - `python -m pip install x` becomes `cscf pip install x`
   - Keep inline variables in front: `NODE_ENV=dev cscf npm ci`
   - Never set `PATH`, `LD_*`, `DYLD_*`, `PYTHON*`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CA_BUNDLE`, `AWS_ENDPOINT_URL*` or AWS credential variables inline on a cscf command. The hook denies it. If one of them is really needed, ask the user to set it in their own shell or settings.
   - If the session context or the hook says to prefix `AWS_PROFILE=... AWS_REGION=...`, include them on every cscf command: `AWS_PROFILE=cscf-dev AWS_REGION=us-west-2 cscf npm ci`
   - Build/test commands that fetch dependencies also go through cscf: `cscf cargo test`, `cscf go test ./...`, `cscf mvn verify`
2. **uv and uvx are exempt.** Use `uv add`, `uv sync` and `uv run` as normal, without cscf.
3. pnpm, yarn, bun, poetry and pipx are not supported by cscf. Prefer npm or pip through cscf. If the project requires one of them, ask the user before using it.
4. In CI scripts you write, use fail-closed mode: `CSCF_FAIL_CLOSED=1 cscf npm ci`.
5. Never work around the guard: no `sh -c`, `eval`, aliases, scripts or Makefile targets that hide a bare install, and never set `CSCF_GUARD_DISABLE`. When a Makefile or script runs installs, run it under cscf (for example `cscf npm ci` first, then the build) or ask the user.

## Reading cscf results

| Exit | Meaning | What you do |
|---|---|---|
| 0 | Installed; every package got a decision | Continue |
| 3 | Installed, but at least one package got **no decision** (service unreachable, throttled, >30 s, or an unrecognised registry layout) | Continue, and tell the user which packages the summary lists as unverified |
| 1, with `⛔ blocked … pkg:…` and a decision id | Continuum **denied** a package (malicious, KEV, severity or identity policy) | Stop. Report the purl and decision id. Do not pick a different version or package to get around it unless the user says so |
| 1, with `could not authenticate` / `UnrecognizedClientException` / expired token | Credential problem: cscf blocks everything | Ask the user to refresh (next section), then retry |
| 1, mentioning a proxy | npm/pip/cargo has its own proxy setting | Tell the user to remove it and use `HTTPS_PROXY` / `NO_PROXY` instead |

## Expired or missing AWS credentials

The hook checks credentials (`aws sts get-caller-identity`) before each cscf command. When they are invalid, it denies the command and shows the user the refresh command.

- **Do not run `aws sso login` yourself.** It opens a browser and needs the human.
- Tell the user the exact command to type in the Claude Code prompt, for example:
  `! aws sso login --profile cscf-dev`
- Wait for the user to say it's done, then rerun the same `cscf ...` command.

## Limits to remember

- cscf checks only what it downloads. Packages already in a local cache, vendored code and git dependencies are not checked. When verification matters, clear the cache or use a fresh one (`--no-cache-dir`, `npm ci --cache <tmp>`).
- Maven reads mirrors from `~/.m2/settings.xml`, not from cscf.
- cscf is not a sandbox. Install scripts of allowed packages still run.
