#!/usr/bin/env bash
# Free disk space guard. It only warns; it never stops the commit.
#
# When a disk fills up, every command starts failing at once, including the ones you use to check things,
# and the failure looks like data instead of an error. So this step speaks early, while there is still room.
# It does not block on purpose: taking away the chance to save your work exactly when the disk is about
# to run out would be the opposite of what you need.
#
# The threshold (GB) is set in the settings: steps.disk_space.min_free_gb.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../gates/python.sh"
pick_python || { echo "· [disk_space] nothing to check: no Python 3 to read the threshold with"; exit 0; }
LIMIT_GB="$("${PY[@]}" -B "$HERE/insurance_config.py" get steps.disk_space.min_free_gb)"
LIMIT_GB="${LIMIT_GB//$'\r'/}"  # Python on Windows ends the line with \r\n
LIMIT_GB="${LIMIT_GB:-5}"

# Look at the disk the repository itself lives on (on a modern Mac the system volume and the data volume differ).
FREE_GB="$(df -Pk . 2>/dev/null | awk 'NR==2 {print int($4 / 1048576)}')"
if [ -z "$FREE_GB" ]; then
  echo "· [disk_space] nothing to check: could not read the free space"
  exit 0
fi

if [ "$FREE_GB" -lt "$LIMIT_GB" ]; then
  echo "⚠ [disk_space] only $FREE_GB GB left on the disk (threshold $LIMIT_GB)."
  echo "  When it fills up, every command fails at once, checks included."
  echo "  Free some space (build caches, old copies). This does not stop the commit."
else
  echo "✓ [disk_space] $FREE_GB GB free (threshold $LIMIT_GB)"
fi
exit 0
