#!/usr/bin/env bash
# Worktree gate (git worktree): checks that a commit in EVERY working copy goes through the gates, and
# through the gates that live in that very copy.
#
# -- Why ----------------------------------------------------------------------------------------------
# All working copies of a repository, the main one and the branch worktrees, share one `.git/hooks` folder.
# The hook there starts the gates package. If it always took the main copy's package, the gates of a branch
# would silently not run in branch worktrees: the main copy may sit on an old branch, and a commit in a new
# copy would pass under foreign rules. The entry hook (`hook-shim.sh`) takes the package from the root of the
# copy where the commit happens; if that copy has none, it takes the main copy's package and says so.
#
# Usage:
#   bash worktree_gate.sh --own "$0"   from pre-commit.sh on every commit, about 0.2 s
#   bash worktree_gate.sh --selftest   a sandbox with real worktrees; runs when the gates themselves are edited
set -uo pipefail

MODE="${1:---own}"
MARK='agent-core-insurance-hook'
PKG="$(cd "$(dirname "$0")/.." && pwd)"

TOP="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "✗ [worktree_gate] this is not a git working copy"; exit 2; }
COMMON="$(git rev-parse --path-format=absolute --git-common-dir)" || exit 2
MAIN="$(dirname "$COMMON")"
# Drop the GIT_* variables: under a hook git sets GIT_DIR and GIT_INDEX_FILE for its own copy,
# and `git -C other_copy` does not override them, so a nested git would read the wrong copy.
for NAME in $(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p'); do
  case "$NAME" in GIT_CONFIG_GLOBAL|GIT_CONFIG_NOSYSTEM) ;; *) unset "$NAME" ;; esac
done

own_check() {
  local gate="${1:-}" own="$TOP/.agent-brakes/insurance/gates/pre-commit.sh" problems=() line count=0 wt hooks
  [ -f "$own" ] || own="$TOP/.agent-core/insurance/gates/pre-commit.sh"  # an install made before 1.3.0
  if [ -z "$gate" ]; then
    problems+=('the path of the running gates was not passed: call it as bash worktree_gate.sh --own "$0"')
  elif [ -f "$own" ] && [ ! "$gate" -ef "$own" ]; then
    problems+=("foreign gates are running: $gate. The commit is in $TOP but its own gates did not start; check the .git/hooks/pre-commit hook (install.sh installs the right one)")
  fi
  # Every copy must have a hook with our marker in the place where git looks for hooks for that copy.
  while IFS= read -r wt; do
    [ -d "$wt" ] || continue
    count=$((count + 1))
    hooks="$(git -C "$wt" rev-parse --path-format=absolute --git-path hooks 2>/dev/null)" || hooks=""
    if [ -z "$hooks" ] || ! grep -qF "$MARK" "$hooks/pre-commit" 2>/dev/null; then
      problems+=("working copy $wt has no gates: its hooks folder (${hooks:-not found}) has no package hook; reinstall with install.sh")
    fi
  done < <(git -C "$MAIN" worktree list --porcelain 2>/dev/null | sed -n 's/^worktree //p')
  if [ "${#problems[@]}" -gt 0 ]; then
    echo "✗ [worktree_gate] the commit gates do not work in every working copy:"
    for line in "${problems[@]}"; do echo "   • $line"; done
    return 1
  fi
  if [ -f "$own" ]; then
    echo "✓ [worktree_gate] the gates of this copy are running; working copies with the hook: $count"
  else
    echo "· [worktree_gate] this copy has no gates package: the main copy's gates are used (working copies: $count)"
  fi
}

selftest() {
  if [ -n "${INSURANCE_SELFTEST_RUNNING-}" ]; then
    echo "· [worktree_gate] self-test is already running: nested run skipped"
    return 0
  fi
  export INSURANCE_SELFTEST_RUNNING=1
  local problems=() out code stand main branch old line
  stand="$(mktemp -d)"
  SELFTEST_STAND="$stand"
  trap 'rm -rf "${SELFTEST_STAND:-}"' EXIT
  export GIT_CONFIG_GLOBAL="$stand/gitconfig" GIT_CONFIG_NOSYSTEM=1
  printf '[user]\n\tname = stand\n\temail = stand@example.com\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n[gc]\n\tauto = 0\n' > "$GIT_CONFIG_GLOBAL"
  main="$stand/main"; branch="$stand/branch"; old="$stand/old-copy"

  git init -q "$main"
  echo 1 > "$main/f"
  git -C "$main" add f && git -C "$main" commit -qm 'chore(stand): start'
  git -C "$main" branch old
  bash "$PKG/install.sh" "$main" --approve >/dev/null 2>&1 || problems+=("the installer failed in the sandbox")
  git -C "$main" add -A
  out="$(cd "$main" && git commit -qm 'chore(stand): package' 2>&1)" || problems+=("the package commit in the main copy failed: $out")

  # A branch copy with its OWN gates: they carry a marker, and the commit must run exactly them.
  git -C "$main" worktree add -q -b branch "$branch" 2>/dev/null
  printf '\necho "BRANCH-GATE-MARK"\n' >> "$branch/.agent-brakes/insurance/gates/pre-commit.sh"
  # Changed gates do not run until approved (the hook's trust check), so approve them as the owner would.
  out="$(cd "$branch" && git commit -qm 'chore(stand): unapproved gates' --allow-empty 2>&1)" \
    && problems+=("changed gates in the branch copy ran without approval")
  git -C "$main" config --local --add insurance.trusted "$(cd "$branch" && bash "$main/.git/hooks/pre-commit" --fingerprint)"
  echo 2 >> "$branch/f"
  git -C "$branch" add -A
  out="$(cd "$branch" && git commit -qm 'chore(stand): branch gates' 2>&1)"; code=$?
  [ "$code" = 0 ] || problems+=("the commit in the branch copy failed: $out")
  case "$out" in *BRANCH-GATE-MARK*) ;; *) problems+=("the branch copy did not run its own gates (marker missing): $out") ;; esac

  # A copy without the package (old branch): the commit uses the main copy's gates and says so.
  git -C "$main" worktree add -q "$old" old 2>/dev/null
  echo 3 >> "$old/f"
  git -C "$old" add f
  out="$(cd "$old" && git commit -qm 'chore(stand): old copy' 2>&1)"; code=$?
  [ "$code" = 0 ] || problems+=("the copy without a package could not commit: $out")
  case "$out" in *'has no gates package'*) ;; *) problems+=("the copy without a package gave no warning: $out") ;; esac

  # Planted fault: the main copy's gates started from a branch copy must turn red.
  echo 4 >> "$branch/f"
  git -C "$branch" add f
  out="$(cd "$branch" && bash "$main/.agent-brakes/insurance/gates/pre-commit.sh" 2>&1)"; code=$?
  [ "$code" != 0 ] || problems+=("planted fault: foreign gates in the branch copy did not stop the commit")
  case "$out" in *'foreign gates are running'*) ;; *) problems+=("planted fault: no \"foreign gates are running\" message: $out") ;; esac

  if [ "${#problems[@]}" -gt 0 ]; then
    echo "✗ [worktree_gate] self-test:"
    for line in "${problems[@]}"; do echo "   • $line"; done
    return 1
  fi
  echo "✓ [worktree_gate] self-test: a branch copy runs its own gates, a copy without a package gets the main copy's gates, foreign gates are red"
}

case "$MODE" in
  --own) own_check "${2:-}" ;;
  --selftest) selftest ;;
  *) sed -n '/^# Usage:/,/^set -uo/p' "$0" | sed '$d'; exit 2 ;;
esac
