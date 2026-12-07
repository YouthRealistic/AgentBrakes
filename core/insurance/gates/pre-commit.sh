#!/usr/bin/env bash
# Commit gates: the thin entry point. It checks almost nothing itself: it makes sure the gates of THIS
# working copy are the ones running (`worktree_gate.sh`) and starts the common part, `common.sh`.
# Called by the `.git/hooks/pre-commit` hook (installed by install.sh). Stop journal: see `base.sh`.
set -e
PKG="$(cd "$(dirname "$0")/.." && pwd)"
export INSURANCE_PKG="$PKG"
. "$PKG/gates/quiet.sh"
quiet_wrap "commit gates" "$0" "$@"
. "$PKG/gates/base.sh"

# Worktree gate: are the gates of the copy where the commit happens the ones running, and does every copy have the hook?
step worktree_gate bash "$PKG/gates/worktree_gate.sh" --own "$0"

# The gates themselves are being edited: run the worktree self-test (about two seconds).
if [ -z "${INSURANCE_SELFTEST_RUNNING-}" ] && git diff --cached --no-renames --name-only | grep -qE '^\.agent-(brakes|core)/insurance/gates/'; then
  step worktree_selftest bash "$PKG/gates/worktree_gate.sh" --selftest
fi

# Parts run as separate processes with their own journal: drop our traps here, otherwise a failed
# part would be written a second time as a line of this script.
trap - DEBUG EXIT
bash "$PKG/gates/common.sh"
