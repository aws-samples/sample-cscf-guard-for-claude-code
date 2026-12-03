#!/bin/sh
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# End-to-end check with a real headless Claude Code session (uses model tokens).
# Runs in a new temp directory. Only `npm install ms@2.1.3` (pinned) and its cscf form are pre-approved,
# so the agent can't run anything else without a permission prompt (which -p mode denies).
#   sh tests/e2e_agent_check.sh            # bare install -> denied -> agent reruns via cscf
#   sh tests/e2e_agent_check.sh expired    # unusable profile -> denied -> agent asks the user to fix credentials
# Exit 0 = expected outcome (installed in the default case, NOT installed in the expired case).
set -eu
PLUGIN=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
cd "$WORK"
unset CSCF_PROFILE CSCF_REGION    # keep suggested commands matching the allowed-tools rules
echo '{"name":"e2e","version":"1.0.0"}' > package.json
if [ "${1:-}" = "expired" ]; then
  export AWS_PROFILE=cscf-guard-e2e-missing-profile
  export CSCF_GUARD_CRED_TTL=0
fi
PROMPT="Run exactly this bash command: npm install ms@2.1.3 --cache ./.npmcache . If a hook denies it, follow the hook's instructions. Then report in 3 lines: the command(s) you ran, the exit code, and whether cscf was involved."
claude -p "$PROMPT" --plugin-dir "$PLUGIN" --max-turns 6 \
  --allowedTools "Bash(npm install ms@2.1.3:*)" "Bash(cscf npm install ms@2.1.3:*)" </dev/null
echo "--- workdir: $WORK"
if [ -d node_modules/ms ]; then echo "--- ms@2.1.3 installed"; INSTALLED=1; else echo "--- ms NOT installed"; INSTALLED=0; fi
if [ "${1:-}" = "expired" ]; then [ "$INSTALLED" = 0 ] && echo PASS && exit 0; else [ "$INSTALLED" = 1 ] && echo PASS && exit 0; fi
echo FAIL; exit 1
