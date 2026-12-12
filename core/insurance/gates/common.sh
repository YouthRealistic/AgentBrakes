#!/usr/bin/env bash
# Commit gates, COMMON part: checks that suit any project. Which steps are on is set in the settings
# (`insurance.config.json`). Started by `pre-commit.sh`. The exit code is that of the first failing step.
#
# Step rules:
#   - a step turned off in the settings does not run; all the turned-off ones are named in one line;
#   - a step with nothing to check says so in one line instead of staying silent;
#   - a step that is on but lacks a file it needs is RED with a hint (the step itself reports this).
set -e
PKG="${INSURANCE_PKG:-$(cd "$(dirname "$0")/.." && pwd)}"
. "$PKG/gates/base.sh"

. "$PKG/gates/python.sh"
pick_python || {
  echo "✗ [insurance] Python 3 is required (standard library only) but none of python3, python, py -3 starts."
  exit 1
}
config() { "${PY[@]}" -B "$PKG/checks/insurance_config.py" "$@"; }
# Python on Windows ends its lines with \r\n. A name that keeps its \r matches no step, and every step would be
# silently "turned off": both characters become spaces here.
ENABLED=" $(config enabled-steps | tr '\r\n' '  ')"
CONFIG_FILE="$(config where)"
CONFIG_FILE="${CONFIG_FILE//$'\r'/}"
case "$CONFIG_FILE" in "("*) echo "· [insurance] no project settings file: using defaults (create one with install.sh)";; esac

on() { case "$ENABLED" in *" $1 "*) return 0;; *) return 1;; esac; }

# 0. Free disk space: warns, never blocks.
on disk_space && step disk_space bash "$PKG/checks/disk_space.sh"
# 0b. Private files staged by their NAME (`.env`, `.claude/settings.local.json`, a private key): the scan below reads text only.
on sensitive_files && step sensitive_files "${PY[@]}" -B "$PKG/checks/sensitive_files.py"
# 1. Secrets in the staged files.
on secret_scan && step secret_scan "${PY[@]}" -B "$PKG/checks/secret_scan.py"
# 2. Dependency lockfile.
on lockfile && step lockfile bash "$PKG/checks/lockfile.sh"
# 3. File size ratchet.
on file_size && step file_size "${PY[@]}" -B "$PKG/checks/file_size_ratchet.py"
# 3b. Tests switched off or checks silenced in the staged diff (`.only`, a new skip, a bare `# noqa`).
on test_shortcuts && step test_shortcuts "${PY[@]}" -B "$PKG/checks/test_shortcuts.py"
# 4. Your own commands: type check, linter, tests (off by default).
# On Windows a command step runs its command under bash, and it must be THIS bash, by its full path: a `bash` looked
# up on the PATH could be a file that a folder of the repository offers (a pulled branch can bring one). Whatever the
# environment said before is replaced here. cygpath is called by its own full path for the same reason.
INSURANCE_BASH="$BASH"
if [ -x /usr/bin/cygpath ]; then
  INSURANCE_BASH="$(/usr/bin/cygpath -w "$BASH" 2>/dev/null)" || INSURANCE_BASH=""
fi
export INSURANCE_BASH
for NAME in types lint tests; do
  on "$NAME" && step "$NAME" "${PY[@]}" -B "$PKG/checks/run_command_step.py" "$NAME"
done

OFF=""
for NAME in disk_space sensitive_files secret_scan lockfile file_size test_shortcuts types lint tests; do
  on "$NAME" || OFF="$OFF $NAME"
done
[ -z "$OFF" ] || echo "· [insurance] turned off in the settings:$OFF"
exit 0
