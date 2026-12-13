#!/usr/bin/env bash
# Commit message gates: (1) a secret in the message TEXT, (2) the format "type(area): summary", (3) when
# steps.test_shortcuts.require_reason is on, a reason line for a changed or deleted existing test.
# Called by the `.git/hooks/commit-msg` hook with the path of the message file. Settings: steps.secret_scan
# and steps.commit_message.
#
# A secret in a commit message is as dangerous as one in a file: the file scanner stays quiet, and history
# keeps the message forever. This check goes FIRST: a secret matters more than the format.
set -e
PKG="$(cd "$(dirname "$0")/.." && pwd)"
. "$PKG/gates/quiet.sh"
quiet_wrap "" "$0" "$@"
. "$PKG/gates/base.sh"
MESSAGE_FILE="$1"
. "$PKG/gates/python.sh"
pick_python || {
  echo "✗ [insurance] Python 3 is required (standard library only) but none of python3, python, py -3 starts."
  exit 1
}
# \r too: Python on Windows ends its lines with \r\n, and a name that keeps its \r would match no step.
ENABLED=" $("${PY[@]}" -B "$PKG/checks/insurance_config.py" enabled-steps | tr '\r\n' '  ')"
on() { case "$ENABLED" in *" $1 "*) return 0;; *) return 1;; esac; }

if on secret_scan; then
  step message_secret "${PY[@]}" -B "$PKG/checks/secret_scan.py" --text "$MESSAGE_FILE" || {
    echo "  A secret in a commit message is as dangerous as one in a file: rewriting history after a push"
    echo "  is almost impossible. Remove the value from the text and name the variable, not the key."
    exit 1
  }
else
  echo "· [message_secret] turned off in the settings (steps.secret_scan)"
fi
if on commit_message; then
  step message_format "${PY[@]}" -B "$PKG/checks/commit_message.py" "$MESSAGE_FILE"
else
  echo "· [message_format] turned off in the settings (steps.commit_message)"
fi
if on test_shortcuts; then
  step test_change_reason "${PY[@]}" -B "$PKG/checks/test_shortcuts.py" --message "$MESSAGE_FILE"
fi
