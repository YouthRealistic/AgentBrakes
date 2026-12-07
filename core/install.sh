#!/usr/bin/env bash
# Install AgentBrakes (commit gates and agent guard) into ANOTHER repository with one command:
#
#   bash install.sh /path/to/repository [--create-agent-settings] [--approve]
#   bash install.sh /path/to/repository --dry-run      (show what would change, change nothing)
#   bash install.sh /path/to/repository --uninstall    (take it out again; nothing is deleted for good)
#
# What it does:
#   1. installs the Insurance package (commit gates, settings file, git hooks): see insurance/install.sh. It approves
#      what it installed only when you run it in a live terminal (and type the word approve); `--approve` does it
#      without a terminal (your own CI);
#   2. copies the agent guard to `.agent-core/agent-guard` in the repository (over an old copy, deleting nothing);
#   3. prints the fragment for `.claude/settings.json` that hooks the agent guard.
#      An existing `.claude/settings.json` is never rewritten. With --create-agent-settings the file is
#      written only if it does not exist.
# Running it again is safe. Needs: git, bash, Python 3 as python3, python or py -3 (standard library only).
# No network, no packages.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
TARGET_ARG=""
CREATE_SETTINGS=0
APPROVE_FLAG=""
MODE=install
for ARG in "$@"; do
  case "$ARG" in
    --create-agent-settings) CREATE_SETTINGS=1 ;;
    --approve) APPROVE_FLAG="--approve" ;;
    --dry-run) MODE=dry-run ;;
    --uninstall) MODE=uninstall ;;
    *) TARGET_ARG="$ARG" ;;
  esac
done
if [ -z "$TARGET_ARG" ] || [ ! -d "$TARGET_ARG" ]; then
  echo "Usage: bash install.sh /path/to/repository [--create-agent-settings] [--approve] [--dry-run] [--uninstall]" >&2
  exit 2
fi
for NAME in $(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p'); do
  case "$NAME" in GIT_CONFIG_GLOBAL|GIT_CONFIG_NOSYSTEM) ;; *) unset "$NAME" ;; esac
done
TARGET="$(git -C "$TARGET_ARG" rev-parse --show-toplevel 2>/dev/null)" || {
  echo "✗ $TARGET_ARG is not a git repository. Run git init there first." >&2
  exit 2
}
# The interpreter is tried by starting it, not by `command -v`: on Windows `python3` can be a stub that only fails.
. "$SRC/insurance/gates/python.sh"
pick_python || { echo "✗ Python 3 is required: none of python3, python, py -3 starts" >&2; exit 2; }
PYTHON_COMMAND="${PY[*]}"
COMMON="$(git -C "$TARGET" rev-parse --path-format=absolute --git-common-dir)"
SETTINGS="$TARGET/.claude/settings.json"
OURS_MARK='agent-core-insurance-hook'

if [ "$MODE" = uninstall ]; then
  # Nothing is deleted for good: the package, the settings file and the journals move into one folder inside .git
  # (not versioned), so a mistake can be undone by moving them back. The agent settings are never edited.
  KEEP="$COMMON/agent-core-uninstalled-$(date +%Y%m%d%H%M%S)"
  mkdir -p "$KEEP"
  MOVED=0
  for NAME in pre-commit commit-msg; do
    HOOK="$COMMON/hooks/$NAME"
    if [ -f "$HOOK" ] && grep -qF "$OURS_MARK" "$HOOK"; then
      mv "$HOOK" "$KEEP/$NAME"; MOVED=1
      echo "✓ hook taken out: $HOOK"
      if [ -f "$HOOK.before-insurance" ]; then
        mv "$HOOK.before-insurance" "$HOOK"
        echo "✓ your earlier hook is back: $HOOK"
      fi
    elif [ -f "$HOOK" ]; then
      echo "· $HOOK is not ours: left as it is"
    fi
  done
  for ITEM in "$TARGET/.agent-core" "$TARGET/insurance.config.json" "$COMMON"/insurance*; do
    [ -e "$ITEM" ] || continue
    mv "$ITEM" "$KEEP/"; MOVED=1
    echo "✓ moved aside: $ITEM"
  done
  if git -C "$TARGET" config --local --get-all insurance.trusted >/dev/null 2>&1; then
    git -C "$TARGET" config --local --unset-all insurance.trusted
    echo "✓ approvals removed from the local git config (insurance.trusted)"
  fi
  if [ "$MOVED" = 1 ]; then
    echo "· everything taken out is kept in $KEEP; delete that folder when you are sure"
  else
    rmdir "$KEEP" 2>/dev/null || true
    echo "· nothing of AgentBrakes was found in $TARGET"
  fi
  if [ -f "$SETTINGS" ] && grep -q 'agent_guard.py' "$SETTINGS"; then
    echo "· $SETTINGS still registers the guard and was NOT changed: remove the entries whose command runs"
    echo "  agent_guard.py (under PreToolUse and PreSkillShellCommand). Until then Claude Code reports a missing hook."
  fi
  echo "· if you committed .agent-core and insurance.config.json, commit their removal too: git add -A .agent-core insurance.config.json"
  exit 0
fi

if [ "$MODE" = dry-run ]; then
  echo "Dry run: nothing is written. Installing into $TARGET would:"
  for PART in insurance agent-guard; do
    if [ -e "$TARGET/.agent-core/$PART" ]; then echo "  · refresh $TARGET/.agent-core/$PART (files are overwritten, none deleted)"
    else echo "  · create $TARGET/.agent-core/$PART"; fi
  done
  if [ -f "$TARGET/insurance.config.json" ]; then echo "  · keep your $TARGET/insurance.config.json as it is"
  else echo "  · create $TARGET/insurance.config.json"; fi
  if [ -n "$(git -C "$TARGET" config --get core.hooksPath || true)" ]; then
    echo "  · install NO git hooks: core.hooksPath is set, so git ignores .git/hooks (the message will show what to call)"
  else
    for NAME in pre-commit commit-msg; do
      HOOK="$COMMON/hooks/$NAME"
      if [ -f "$HOOK" ] && ! grep -qF "$OURS_MARK" "$HOOK"; then echo "  · move your $HOOK to $NAME.before-insurance (it keeps running after the gates) and put the gate hook there"
      elif [ -f "$HOOK" ]; then echo "  · refresh the gate hook $HOOK"
      else echo "  · create the gate hook $HOOK"; fi
    done
  fi
  if [ -t 0 ] && [ -t 1 ] || [ -n "$APPROVE_FLAG" ]; then echo "  · ask you to approve the installed gates (git config --local insurance.trusted)"
  else echo "  · approve nothing (no terminal): the first commit would stop until you approve"; fi
fi

if [ "$MODE" = install ]; then
# 1. Commit gates. Exit code 3 means "installed, but git ignores .git/hooks here": keep going, report at the end.
INSURANCE_CODE=0
bash "$SRC/insurance/install.sh" "$TARGET" $APPROVE_FLAG || INSURANCE_CODE=$?
if [ "$INSURANCE_CODE" != 0 ] && [ "$INSURANCE_CODE" != 3 ]; then
  echo "✗ the Insurance install failed (exit $INSURANCE_CODE); the rest was not installed" >&2
  exit "$INSURANCE_CODE"
fi
echo

# 2. The agent guard.
for PART in agent-guard; do
  DEST="$TARGET/.agent-core/$PART"
  if [ "$SRC/$PART" -ef "$DEST" ]; then
    echo "· $PART is already in $DEST: nothing to copy"
  else
    mkdir -p "$DEST"
    cp -R "$SRC/$PART/." "$DEST/"
    find "$DEST" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
    echo "✓ package: $DEST"
  fi
done
fi

# 3. The fragment for the agent settings.
# One source for the fragment: the file that travels with the guard.
# The hook command in the file says `python3`; the command written here names the interpreter that really starts on
# this machine (python3, python or py -3).
# Two features of the fragment need a recent Claude Code: "onFailure" (2.1.295) and the PreSkillShellCommand event
# (2.1.332; an older version warns about an unknown event at every start). They are kept only for a version that has
# them. The version comes from `claude --version`, or from AGENT_CORE_CLAUDE_VERSION when that is set.
FRAGMENT="$("${PY[@]}" - "$SRC/agent-guard/settings-fragment.json" "$PYTHON_COMMAND" <<'PY'
import json, os, re, shutil, subprocess, sys
path, python_command = sys.argv[1:3]
with open(path, encoding="utf-8") as handle:
    hooks = json.load(handle)["hooks"]
for entries in hooks.values():
    for entry in entries:
        for hook in entry["hooks"]:
            if hook["command"].startswith("python3 "):
                hook["command"] = python_command + hook["command"][len("python3"):]
text = os.environ.get("AGENT_CORE_CLAUDE_VERSION")
if text is None:
    found = shutil.which("claude")
    try:
        text = subprocess.run([found, "--version"], capture_output=True, text=True, timeout=20).stdout if found else ""
    except (OSError, subprocess.SubprocessError):
        text = ""
match = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
version = tuple(int(x) for x in match.groups()) if match else None
shown = ".".join(map(str, version)) if version else ""
if version is None:
    sys.stderr.write("· Claude Code's version is unknown (`claude --version` gave none). The fragment assumes 2.1.332 or newer;\n"
                     "  with an older one remove the PreSkillShellCommand block, and with one older than 2.1.295 the onFailure fields.\n"
                     "  Or run again with AGENT_CORE_CLAUDE_VERSION=<version>.\n")
else:
    if version < (2, 1, 332):
        hooks.pop("PreSkillShellCommand", None)
        sys.stderr.write("· Claude Code %s is older than 2.1.332: the hook for shell commands run by skills is left out (an older\n"
                         "  version warns about it at every start). Update Claude Code and run this again to add it.\n" % shown)
    if version < (2, 1, 295):
        for entries in hooks.values():
            for entry in entries:
                for hook in entry["hooks"]:
                    hook.pop("onFailure", None)
        sys.stderr.write("· Claude Code %s is older than 2.1.295: without \"onFailure\": \"block\" a hook that fails or runs out of\n"
                         "  time lets the command through. Update Claude Code and run this again.\n" % shown)
    if version >= (2, 1, 332):
        sys.stderr.write("· Claude Code %s: the guard also blocks when it fails, and checks the shell commands skills run.\n" % shown)
print(json.dumps({"hooks": hooks}, indent=2))
PY
)"
echo
if [ "$MODE" = dry-run ]; then
  if [ -f "$SETTINGS" ]; then
    echo "  · leave $SETTINGS as it is (it is never rewritten) and print this fragment to merge by hand:"
  elif [ "$CREATE_SETTINGS" = 1 ]; then
    echo "  · create $SETTINGS with:"
  else
    echo "  · write no agent settings; print this fragment to save as $SETTINGS:"
  fi
  echo
  echo "$FRAGMENT"
  echo
  echo "Run again without --dry-run to install."
  exit 0
fi
if [ -f "$SETTINGS" ]; then
  echo "· $SETTINGS already exists and was NOT changed. Merge this into its \"hooks\" block by hand:"
  echo
  echo "$FRAGMENT"
elif [ "$CREATE_SETTINGS" = 1 ]; then
  mkdir -p "$TARGET/.claude"
  printf '%s\n' "$FRAGMENT" > "$SETTINGS"
  echo "✓ agent settings created: $SETTINGS"
else
  echo "Agent settings not written. Save this as $SETTINGS (or run again with --create-agent-settings):"
  echo
  echo "$FRAGMENT"
fi

echo
echo "What to do next:"
echo "  1. Name the folders the agent must never delete: edit the \"agent_guard\" section of $TARGET/insurance.config.json."
echo "  2. Check the packages: $PYTHON_COMMAND .agent-core/insurance/selftest.py ; $PYTHON_COMMAND .agent-core/agent-guard/selftest.py"
echo "  3. Commit by path: git add .agent-core insurance.config.json"
[ "$INSURANCE_CODE" = 0 ] || exit 3
exit 0
