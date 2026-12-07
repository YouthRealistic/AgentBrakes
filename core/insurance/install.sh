#!/usr/bin/env bash
# Install the Insurance package into ANOTHER repository with one command:
#
#   bash install.sh /path/to/repository [--approve]
#
# What it does:
#   1. copies the package to `.agent-brakes/insurance` in the repository (over an old copy, deleting nothing);
#   2. creates `insurance.config.json` in the repository root if it does not exist (an existing one is kept);
#   3. installs the hooks `.git/hooks/pre-commit` and `.git/hooks/commit-msg`; a foreign hook is not lost:
#      it is set aside as `<name>.before-insurance` and runs after the package gates;
#   4. approves what it installed (the fingerprint the commit hook checks), but only when YOU are at the keyboard:
#      in a live terminal it shows what is being approved and asks you to type the word approve. Without a
#      terminal (a script, an agent, CI) it approves nothing: it prints "installed, NOT approved yet" and the one
#      command the owner runs. `--approve` approves on purpose without a terminal (your own CI); it still does
#      not approve a command or a file that was in the repository before the installer came;
#   5. prints what was installed and what is left to configure.
# Running it again is safe: the package and the hooks are refreshed, your settings stay as they are.
# Needs: git, bash, Python 3 as python3, python or py -3 (standard library only). No network and no packages.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
TARGET_ARG=""
APPROVE=0
for ARG in "$@"; do
  case "$ARG" in
    --approve) APPROVE=1 ;;
    *) TARGET_ARG="$ARG" ;;
  esac
done
if [ -z "$TARGET_ARG" ] || [ ! -d "$TARGET_ARG" ]; then
  echo "Usage: bash install.sh /path/to/repository [--approve]" >&2
  exit 2
fi
. "$SRC/approve_lib.sh"
for NAME in $(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p'); do
  case "$NAME" in GIT_CONFIG_GLOBAL|GIT_CONFIG_NOSYSTEM) ;; *) unset "$NAME" ;; esac
done
TARGET="$(git -C "$TARGET_ARG" rev-parse --show-toplevel 2>/dev/null)" || {
  echo "✗ $TARGET_ARG is not a git repository. Run git init there first." >&2
  exit 2
}
COMMON="$(git -C "$TARGET" rev-parse --path-format=absolute --git-common-dir)"
# The interpreter is tried by starting it, not by `command -v`: on Windows `python3` can be a stub that only fails.
. "$SRC/gates/python.sh"
pick_python || { echo "✗ Python 3 is required: none of python3, python, py -3 starts" >&2; exit 2; }

# The installed folder. An install made before 1.3.0 lives in `.agent-core`: it is refreshed where it is and keeps working.
FOLDER=.agent-brakes
if [ -d "$TARGET/.agent-core" ] && [ ! -d "$TARGET/.agent-brakes" ]; then
  FOLDER=.agent-core
fi
DEST="$TARGET/$FOLDER/insurance"
if [ "$SRC" -ef "$DEST" ]; then
  echo "· the package is already in $DEST: nothing to copy"
else
  mkdir -p "$DEST"
  # `cp -R src/. dest/` overwrites files of the same name and never deletes anything.
  cp -R "$SRC/." "$DEST/"
  find "$DEST" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
fi
chmod +x "$DEST"/*.sh "$DEST"/gates/*.sh "$DEST"/checks/*.sh 2>/dev/null || true
echo "✓ package: $DEST"

# Settings: created from the template and adjusted to the repository. An existing file is never touched.
CONFIG="$TARGET/insurance.config.json"
if [ -f "$CONFIG" ]; then
  echo "· settings already exist, left as they are: $CONFIG"
  CONFIG_NEW=0
else
  "${PY[@]}" -B - "$DEST/insurance.config.json" "$CONFIG" "$TARGET" <<'PY'
import json, os, sys
template, out, root = sys.argv[1:4]
config = json.load(open(template, encoding="utf-8"))
lock = config["steps"]["lockfile"]
if os.path.isfile(os.path.join(root, "package-lock.json")):
    lock["enabled"] = True  # an npm lockfile exists: guard it
    if os.path.isfile(os.path.join(root, ".nvmrc")):
        lock["node_version_file"] = ".nvmrc"
with open(out, "w", encoding="utf-8") as handle:
    json.dump(config, handle, ensure_ascii=False, indent=2)
    handle.write("\n")
PY
  echo "✓ settings created: $CONFIG"
  CONFIG_NEW=1
fi

# Hooks. The custom hooks-directory setting of git is read here but never changed: when it is set,
# git does not look at .git/hooks at all and our hooks would never run.
CUSTOM_DIR="$(git -C "$TARGET" config --get core.hooksPath || true)"
HOOKS_OK=1
if [ -n "$CUSTOM_DIR" ]; then
  HOOKS_OK=0
  echo "⚠ this repository sets a custom hooks directory ($CUSTOM_DIR): git ignores .git/hooks, so the hooks were NOT installed."
  echo "  Either remove that setting, or call the gates from your own hooks:"
  echo "    bash $FOLDER/insurance/gates/pre-commit.sh"
  echo "    bash $FOLDER/insurance/gates/commit-msg.sh \"\$1\""
else
  HOOKS_DIR="$COMMON/hooks"
  mkdir -p "$HOOKS_DIR"
  for NAME in pre-commit commit-msg; do
    HOOK="$HOOKS_DIR/$NAME"
    if [ -f "$HOOK" ] && ! grep -qF 'agent-core-insurance-hook' "$HOOK"; then
      BACKUP="$HOOK.before-insurance"
      [ -e "$BACKUP" ] && BACKUP="$BACKUP.$(date +%Y%m%d%H%M%S)"
      mv "$HOOK" "$BACKUP"
      echo "· foreign $NAME hook set aside: $BACKUP (it runs after the package gates if it is named *.before-insurance)"
    fi
    cp "$SRC/gates/hook-shim.sh" "$HOOK"
    chmod +x "$HOOK"
    echo "✓ hook: $HOOK"
  done
  # Approve the gates and commands, but only what this installer put there itself, and only when a person is at
  # the keyboard (or said --approve). Commands that were already in the settings file, or files in the package
  # folder that did not come from this installer, may have arrived with the repository: those the owner must
  # read and approve by hand, whatever the flags.
  FINGERPRINT="$(cd "$TARGET" && bash "$SRC/gates/hook-shim.sh" --fingerprint)"
  if git -C "$TARGET" config --local --get-all insurance.trusted 2>/dev/null | grep -qxF "$FINGERPRINT"; then
    echo "· the current gates and commands are already approved"
  else
    FOREIGN="$("${PY[@]}" -I -X utf8 -B "$SRC/checks/list_unreviewed.py" "$SRC" "$DEST" "$CONFIG")"
    FOREIGN="${FOREIGN//$'\r'/}"  # Python on Windows ends its lines with \r\n
    if [ -z "$FOREIGN" ]; then
      FILE_COUNT="$(find "$DEST" -type f -not -path '*/__pycache__/*' | wc -l | tr -d ' ')"
      approve_fingerprint "$TARGET" "$FINGERPRINT" "$APPROVE" \
        "This installer put $FILE_COUNT files in $FOLDER/insurance. The settings file has no commands to run.
They run on your machine at every commit, so approving means you trust them." || true  # not approved is not a failure
    else
      echo "⚠ installed, NOT approved: the repository already had files, commands or weaker settings this installer did not write:"
      printf '%s\n' "$FOREIGN" | sed 's/^/    /'
      echo "  Read them. If they are yours or you trust them, approve once, in your own terminal:"
      echo "    git -C \"$TARGET\" config --local --add insurance.trusted $FINGERPRINT"
    fi
  fi
fi

echo
echo "Installed: the Insurance package in $TARGET"
echo "What to do next:"
STEP=1
echo "  $STEP. Open $CONFIG and check which steps are on, the file size ceiling and the commit types."
STEP=$((STEP + 1))
if [ "$CONFIG_NEW" = 1 ] && [ -f "$TARGET/package-lock.json" ] && [ ! -f "$TARGET/.nvmrc" ]; then
  echo "  $STEP. The lockfile step is on but there is no .nvmrc: the Node version check is skipped (node_version_file is empty)."
  echo "     Add .nvmrc and name it in steps.lockfile.node_version_file."
  STEP=$((STEP + 1))
fi
echo "  $STEP. Type check, linter and tests are off: turn them on with steps.types / steps.lint / steps.tests (enabled and command)."
echo "     After you change anything in the settings file, the next commit asks you to approve it once (it prints how)."
STEP=$((STEP + 1))
echo "  $STEP. Commit the package so other copies have it too: git add $FOLDER insurance.config.json"
STEP=$((STEP + 1))
echo "  $STEP. Try it: ${PY[*]} $FOLDER/insurance/selftest.py"
[ "$HOOKS_OK" = 1 ] || exit 3
exit 0
