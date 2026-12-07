#!/usr/bin/env bash
# Install AgentBrakes (commit gates and agent guard) into ANOTHER repository with one command:
#
#   bash install.sh /path/to/repository [--create-agent-settings] [--protect src,docs] [--approve]
#                                        [--python /full/path/to/python3]
#   bash install.sh /path/to/repository --dry-run      (show what would change, change nothing)
#   bash install.sh /path/to/repository --uninstall    (take it out again; nothing is deleted for good)
#
# What it does:
#   1. installs the Insurance package (commit gates, settings file, git hooks): see insurance/install.sh. It approves
#      what it installed only when you run it in a live terminal (and type the word approve); `--approve` does it
#      without a terminal (your own CI);
#   2. copies the agent guard to `.agent-brakes/agent-guard` in the repository (over an old copy, deleting nothing);
#   3. hooks the agent guard into `.claude/settings.json`. Without --create-agent-settings it only prints the fragment.
#      With it, a missing file is created, and an existing one gets the guard hooks added: its other settings and
#      hooks stay, its exact old bytes are kept in .git/agent-core-settings.before-install.json, and --uninstall puts
#      them back. A file that is not plain JSON is never touched (the fragment is printed instead).
#   --protect src,docs names the folders the agent must never delete (agent_guard.protected_paths), so the settings
#   file does not have to be edited by hand.
#   --python /full/path/to/python3 (or AGENT_CORE_PYTHON=...) names the interpreter the agent hook starts, for a
#   machine where the `python3` the agent finds is not the one that works. Without it the hook names the first of
#   python3, python, py -3 that starts here, as before. Only the hook of the agent guard uses the path; the commit
#   gates pick their interpreter each time they run.
# Running it again is safe. Needs: git, bash, Python 3 as python3, python or py -3 (standard library only).
# No network, no packages.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
TARGET_ARG=""
CREATE_SETTINGS=0
APPROVE_FLAG=""
MODE=install
PROTECT=""
HOOK_PYTHON="${AGENT_CORE_PYTHON:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --create-agent-settings) CREATE_SETTINGS=1 ;;
    --approve) APPROVE_FLAG="--approve" ;;
    --dry-run) MODE=dry-run ;;
    --uninstall) MODE=uninstall ;;
    --protect=*) PROTECT="${1#--protect=}" ;;
    --python=*) HOOK_PYTHON="${1#--python=}" ;;
    --python)
      [ $# -gt 1 ] || { echo "✗ --python needs the full path of an interpreter, for example: --python /usr/local/bin/python3.12" >&2; exit 2; }
      HOOK_PYTHON="$2"; shift ;;
    --protect)
      [ $# -gt 1 ] || { echo "✗ --protect needs folder names, for example: --protect src,docs" >&2; exit 2; }
      PROTECT="$2"; shift ;;
    *) TARGET_ARG="$1" ;;
  esac
  shift
done
if [ -z "$TARGET_ARG" ] || [ ! -d "$TARGET_ARG" ]; then
  echo "Usage: bash install.sh /path/to/repository [--create-agent-settings] [--protect src,docs] [--approve] [--python /full/path/to/python3] [--dry-run] [--uninstall]" >&2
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
# An interpreter named by its full path, for the hook command only. It is tried by starting it, like the others. Its
# file name must read as Python (python3, python3.12, pypy3, python.exe): that is how --uninstall later tells the
# guard's own hook from somebody else's.
if [ -n "$HOOK_PYTHON" ] && [ "$MODE" != uninstall ]; then
  HOOK_PYTHON="${HOOK_PYTHON//\\//}"
  case "$HOOK_PYTHON" in
    /*|[A-Za-z]:/*) ;;
    *) echo "✗ --python needs the FULL path of the interpreter (for example /usr/local/bin/python3.12), got: $HOOK_PYTHON" >&2; exit 2 ;;
  esac
  case "$HOOK_PYTHON" in
    *[\"\'\$\`]*) echo "✗ --python: the path must not hold a quote, a dollar sign or a backtick: $HOOK_PYTHON" >&2; exit 2 ;;
  esac
  HOOK_PYTHON_NAME="$(basename "$HOOK_PYTHON" | tr '[:upper:]' '[:lower:]')"
  if ! [[ "$HOOK_PYTHON_NAME" =~ ^(python|pypy)[0-9.]*(\.exe)?$ ]]; then
    echo "✗ --python: the file name must be python, python3, python3.12, pypy3 or the like, got: $HOOK_PYTHON_NAME" >&2; exit 2
  fi
  if ! "$HOOK_PYTHON" -c 'import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)' >/dev/null 2>&1; then
    echo "✗ --python: $HOOK_PYTHON does not start as Python 3" >&2; exit 2
  fi
  case "$HOOK_PYTHON" in
    *[[:space:]]*) PYTHON_COMMAND="\"$HOOK_PYTHON\"" ;;
    *) PYTHON_COMMAND="$HOOK_PYTHON" ;;
  esac
  echo "· the agent hook will start this interpreter: $HOOK_PYTHON"
fi
# The installed folder. An install made before 1.3.0 lives in `.agent-core`: it is refreshed where it is and keeps working.
FOLDER=.agent-brakes
if [ -d "$TARGET/.agent-core" ] && [ ! -d "$TARGET/.agent-brakes" ]; then
  FOLDER=.agent-core
fi
COMMON="$(git -C "$TARGET" rev-parse --path-format=absolute --git-common-dir)"
SETTINGS="$TARGET/.claude/settings.json"
SETTINGS_BACKUP="$COMMON/agent-core-settings.before-install.json"
OURS_MARK='agent-core-insurance-hook'

if [ "$MODE" = uninstall ]; then
  # Nothing is deleted for good: the package, the settings file and the journals move into one folder inside .git
  # (not versioned), so a mistake can be undone by moving them back. In the agent settings only the guard hooks
  # are taken out; the file as it was before the install comes back when nothing else changed in it.
  KEEP="$COMMON/agent-core-uninstalled-$(date +%Y%m%d%H%M%S)"
  mkdir -p "$KEEP"
  MOVED=0
  if "${PY[@]}" "$SRC/install_settings.py" unmerge "$SETTINGS" "$KEEP" "$SETTINGS_BACKUP"; then MOVED=1; fi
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
  for ITEM in "$TARGET/.agent-brakes" "$TARGET/.agent-core" "$TARGET/insurance.config.json" "$COMMON"/insurance* "$COMMON/agent-guard.pycache"; do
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
  echo "· if you committed $FOLDER and insurance.config.json, commit their removal too: git add -A $FOLDER insurance.config.json"
  exit 0
fi

if [ "$MODE" = dry-run ]; then
  echo "Dry run: nothing is written. Installing into $TARGET would:"
  for PART in insurance agent-guard; do
    if [ -e "$TARGET/$FOLDER/$PART" ]; then echo "  · refresh $TARGET/$FOLDER/$PART (files are overwritten, none deleted)"
    else echo "  · create $TARGET/$FOLDER/$PART"; fi
  done
  if [ -f "$TARGET/insurance.config.json" ]; then echo "  · keep your $TARGET/insurance.config.json as it is"
  else echo "  · create $TARGET/insurance.config.json"; fi
  [ -z "$PROTECT" ] || echo "  · name the folders the agent must never delete: $PROTECT"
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

if [ "$FOLDER" != .agent-brakes ]; then
  echo "· this repository has an install from before 1.3.0 in $FOLDER: it is refreshed there and keeps working."
  echo "  To move it to .agent-brakes, run the installer with --uninstall and install again."
fi
if [ "$MODE" = install ]; then
# 0. The protected folders, written before the gates are installed so that the installer approves the file as it is.
if [ -n "$PROTECT" ]; then
  PROTECT_CODE=0
  "${PY[@]}" "$SRC/install_settings.py" protect "$TARGET/insurance.config.json" "$SRC/insurance/insurance.config.json" \
    "$PROTECT" || PROTECT_CODE=$?
  [ "$PROTECT_CODE" = 2 ] && exit 2
fi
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
  DEST="$TARGET/$FOLDER/$PART"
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
# this machine (python3, python or py -3), or the one given with --python.
# Two features of the fragment need a recent Claude Code: "onFailure" (2.1.295) and the PreSkillShellCommand event
# (2.1.332; an older version warns about an unknown event at every start). They are kept only for a version that has
# them. The version comes from `claude --version`, or from AGENT_CORE_CLAUDE_VERSION when that is set.
FRAGMENT="$("${PY[@]}" - "$SRC/agent-guard/settings-fragment.json" "$PYTHON_COMMAND" "$FOLDER" <<'PY'
import json, os, re, shutil, subprocess, sys
path, python_command, folder = sys.argv[1:4]
with open(path, encoding="utf-8") as handle:
    hooks = json.load(handle)["hooks"]
for entries in hooks.values():
    for entry in entries:
        for hook in entry["hooks"]:
            if hook["command"].startswith("python3 "):
                hook["command"] = python_command + hook["command"][len("python3"):]
            hook["command"] = hook["command"].replace("/.agent-brakes/", "/%s/" % folder)  # an install made before 1.3.0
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
  if [ -f "$SETTINGS" ] && [ "$CREATE_SETTINGS" = 1 ]; then
    echo "  · add the guard hooks to $SETTINGS, keeping everything else in it (the old file is kept in"
    echo "    $SETTINGS_BACKUP); these are the hooks:"
  elif [ -f "$SETTINGS" ]; then
    echo "  · leave $SETTINGS as it is and print this fragment to merge by hand (or add --create-agent-settings):"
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
SETTINGS_DONE=0
if [ -f "$SETTINGS" ] && [ "$CREATE_SETTINGS" = 1 ]; then
  FRAGMENT_FILE="$(mktemp "${TMPDIR:-/tmp}/agentbrakes-fragment.XXXXXX")"
  printf '%s\n' "$FRAGMENT" > "$FRAGMENT_FILE"
  MERGE_CODE=0
  "${PY[@]}" "$SRC/install_settings.py" merge "$SETTINGS" "$FRAGMENT_FILE" "$SETTINGS_BACKUP" || MERGE_CODE=$?
  rm -f "$FRAGMENT_FILE"
  if [ "$MERGE_CODE" = 2 ]; then
    echo "  Merge this into its \"hooks\" block by hand:"
    echo
    echo "$FRAGMENT"
  else
    SETTINGS_DONE=1
  fi
elif [ -f "$SETTINGS" ]; then
  echo "· $SETTINGS already exists and was NOT changed (add --create-agent-settings to add the guard hooks to it,"
  echo "  keeping everything else). Or merge this into its \"hooks\" block by hand:"
  echo
  echo "$FRAGMENT"
elif [ "$CREATE_SETTINGS" = 1 ]; then
  mkdir -p "$TARGET/.claude"
  printf '%s\n' "$FRAGMENT" > "$SETTINGS"
  SETTINGS_DONE=1
  echo "✓ agent settings created: $SETTINGS"
else
  echo "Agent settings not written. Save this as $SETTINGS (or run again with --create-agent-settings):"
  echo
  echo "$FRAGMENT"
fi

echo
echo "What to do next:"
STEP=1
FINGERPRINT_NOW="$(cd "$TARGET" && bash $FOLDER/insurance/gates/hook-shim.sh --fingerprint 2>/dev/null || true)"
if [ -z "$FINGERPRINT_NOW" ] || ! git -C "$TARGET" config --local --get-all insurance.trusted 2>/dev/null | grep -qxF "$FINGERPRINT_NOW"; then
  echo "  $STEP. Approve the gates YOURSELF, in your own terminal (an agent must not do it): run the line above that"
  echo "     starts with git -C and ends with insurance.trusted and a long fingerprint. Until then every commit stops."
  STEP=$((STEP + 1))
fi
if [ -z "$PROTECT" ]; then
  echo "  $STEP. Name the folders the agent must never delete: run this again with --protect src,docs (your folder names)."
  STEP=$((STEP + 1))
fi
echo "  $STEP. Commit by path: git add $FOLDER insurance.config.json$( [ "$SETTINGS_DONE" = 1 ] && echo " .claude/settings.json" )"
STEP=$((STEP + 1))
if [ "$SETTINGS_DONE" = 1 ]; then
  echo "  $STEP. Start a NEW Claude Code session in this repository, so that it surely loads the new hooks."
  STEP=$((STEP + 1))
fi
echo "  $STEP. See the stops for yourself, in a throw-away folder: bash $SRC/try.sh"
[ "$INSURANCE_CODE" = 0 ] || exit 3
exit 0
