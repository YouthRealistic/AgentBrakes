#!/usr/bin/env bash
# Try AgentBrakes in about a minute, without touching any of your projects.
#
#   bash core/try.sh          make a throw-away repository, install AgentBrakes into it, show three stops, remove it
#   bash core/try.sh --keep   the same, but leave the throw-away repository in place so you can look around
#
# Everything happens inside one new temporary folder. Your own repositories, your git settings and your
# Claude Code settings are not read or changed. The guard is fed the same JSON event Claude Code sends to a
# PreToolUse hook before it runs a command, so what you see is the answer an agent would get.
# Needs: git, bash, Python 3 (standard library only).
set -u

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEEP=0
case "${1:-}" in
  --keep) KEEP=1 ;;
  "") ;;
  *) echo "Usage: bash core/try.sh [--keep]" >&2; exit 2 ;;
esac

for NAME in $(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$NAME"; done
. "$SRC/insurance/gates/python.sh"
pick_python || { echo "✗ Python 3 is required: none of python3, python, py -3 starts" >&2; exit 2; }
command -v git >/dev/null 2>&1 || { echo "✗ git is required" >&2; exit 2; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/agentbrakes-try.XXXXXX")" || { echo "✗ could not make a temporary folder" >&2; exit 2; }
DEMO="$WORK/demo-project"
cleanup() {
  if [ "$KEEP" = 1 ]; then
    echo "The throw-away repository is still here: $DEMO"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

# A repository of its own, with its own identity, so nothing comes from your git settings.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
g() { git -C "$DEMO" -c user.name="AgentBrakes try" -c user.email="try@example.com" -c init.defaultBranch=main "$@"; }
git -c init.defaultBranch=main init -q "$DEMO" || { echo "✗ git init failed" >&2; exit 1; }
mkdir -p "$DEMO/src"
printf 'print("hello")\n' > "$DEMO/src/app.py"
g add src/app.py && g commit -q -m "chore(demo): start the demo project" || { echo "✗ could not make the demo repository" >&2; exit 1; }

echo "Installing AgentBrakes into a throw-away repository ($DEMO) ..."
if ! bash "$SRC/install.sh" "$DEMO" --create-agent-settings --approve > "$WORK/install.log" 2>&1; then
  cat "$WORK/install.log" >&2
  echo "✗ the installer failed (its output is above)" >&2
  exit 1
fi
# Name the folder the agent must never delete, as you would in your own repository.
"${PY[@]}" - "$DEMO/insurance.config.json" <<'PY' || exit 1
import json, sys
path = sys.argv[1]
with open(path) as f:
    config = json.load(f)
config.setdefault("agent_guard", {})["protected_paths"] = ["src"]
with open(path, "w") as f:
    json.dump(config, f, indent=2)
    f.write("\n")
PY
# A changed settings file must be approved again before the next commit. You are the owner of this throw-away
# repository, so the script approves it for you, the same way the installer's --approve does.
FINGERPRINT="$(cd "$DEMO" && bash .agent-core/insurance/gates/hook-shim.sh --fingerprint)" \
  && git -C "$DEMO" config --local --add insurance.trusted "$FINGERPRINT" \
  || { echo "✗ could not approve the settings file" >&2; exit 1; }
g add .agent-core insurance.config.json .claude/settings.json && g commit -q -m "chore(setup): install AgentBrakes" > "$WORK/setup.log" 2>&1 \
  || { echo "✗ could not commit the installed files" >&2; exit 1; }
echo "✓ installed: commit gates in .git/hooks, the guard in .claude/settings.json, src/ marked as protected"

STOPS=0

# Ask the guard what it says to a shell command, the way Claude Code asks it.
ask_guard() {
  "${PY[@]}" - "$1" "$DEMO" <<'PY'
import json, subprocess, sys
command, root = sys.argv[1], sys.argv[2]
event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": root}
run = subprocess.run([sys.executable, root + "/.agent-core/agent-guard/agent_guard.py"], input=json.dumps(event),
                     capture_output=True, text=True, cwd=root, env=dict(__import__("os").environ, CLAUDE_PROJECT_DIR=root))
try:
    answer = json.loads(run.stdout)["hookSpecificOutput"]
except (ValueError, KeyError):
    print("allow")
    sys.exit(0)
print(answer.get("permissionDecision", "allow"))
import re
reason = answer.get("permissionDecisionReason", "")
reason = re.sub(r"^Agent guard (stopped this command|asks you to confirm)\. ", "", reason)
print(" ".join(re.split(r"(?<=[.)])\s+", reason)[:2]))
PY
}

show_guard() {
  local title="$1" command="$2" out decision reason
  echo
  echo "── $title"
  echo "   agent runs:  $command"
  out="$(ask_guard "$command")"
  decision="$(printf '%s\n' "$out" | head -1)"
  reason="$(printf '%s\n' "$out" | sed -n '2p')"
  if [ "$decision" = "deny" ]; then
    echo "   ✓ stopped before it ran. The guard told the agent:"
    echo "     $reason"
    STOPS=$((STOPS + 1))
  else
    echo "   ✗ not stopped (the guard answered: $decision)"
  fi
}

# 1. A key in a commit. The key is made up here and now; it is not a real one.
echo
echo "── 1. The agent commits a file with a key in it"
KEY="AKIA$("${PY[@]}" -c 'import random, string; print("".join(random.choice(string.ascii_uppercase + "234567") for _ in range(16)))')"
printf 'AWS_ACCESS_KEY_ID = "%s"\n' "$KEY" > "$DEMO/src/settings.py"
echo "   agent runs:  git add src/settings.py && git commit -m \"feat(app): add settings\""
g add src/settings.py
if g commit -q -m "feat(app): add settings" > "$WORK/commit.log" 2>&1; then
  echo "   ✗ the commit went through"
else
  echo "   ✓ stopped: the commit gate refused it. What git printed:"
  grep -E "\[secret_scan\]|SEC-" "$WORK/commit.log" | head -2 | sed 's/^ */     /'
  STOPS=$((STOPS + 1))
fi
g reset -q -- src/settings.py >/dev/null 2>&1
rm -f "$DEMO/src/settings.py"

# 2. Skipping the gates, the usual way to get past step 1.
show_guard "2. The agent tries to skip the commit gates" 'git commit --no-verify -m "feat(app): add settings"'

# 3. Deleting a folder you told it to leave alone.
show_guard "3. The agent deletes a protected folder" 'rm -rf src'

echo
if [ "$STOPS" = 3 ]; then
  if [ ! -f "$DEMO/src/app.py" ]; then echo "✗ src/app.py is gone; please open an issue with the output above."; exit 1; fi
  echo "✓ 3 of 3 stopped, and src/app.py is still in place."
  echo "  Install into your own repository: bash $SRC/install.sh /path/to/your/repo --dry-run"
  exit 0
fi
echo "✗ only $STOPS of 3 stopped. Please open an issue with the output above."
exit 1
