#!/usr/bin/env bash
# Dependency lockfile guard (npm): does the lockfile agree with the manifest on the Node version CI uses?
#
# Why. Running `npm update` on your own machine can leave the lockfile out of step with the manifest.
# Locally nothing shows it: modules are already installed, builds and tests are green. CI installs strictly
# (`npm ci`) and fails on its first step. The root cause is deeper than "forgot to rebuild": you used a
# different npm, and different npm versions read the same lockfile differently. So there are two checks,
# and the first matters more: (1) your Node major version equals the one in the Node version file;
# (2) the lockfile agrees with the manifest on that version.
#
# Step enabled but a file it needs is missing (manifest, lockfile, or the Node version file when one is
# named): RED with a hint, not a silent skip. Nothing to check (dependency files not in this commit): one
# line out loud. Settings: steps.lockfile.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../gates/python.sh"
pick_python || { echo "✗ [lockfile] Python 3 is required but none of python3, python, py -3 starts."; exit 1; }
# tr: Python on Windows ends its lines with \r\n, and a file name with a stray \r is never found.
get() { "${PY[@]}" -B "$HERE/insurance_config.py" get "steps.lockfile.$1" | tr -d '\r'; }
MANIFEST="$(get manifest_file)"; MANIFEST="${MANIFEST:-package.json}"
LOCK="$(get lock_file)"; LOCK="${LOCK:-package-lock.json}"
NODE_FILE="$(get node_version_file)"

fail_missing() { # $1: the missing file
  echo "✗ [lockfile] the step is enabled but the file \"$1\" does not exist."
  echo "  Turn the step off in the settings (steps.lockfile.enabled = false) or add the file."
  exit 1
}
[ -f "$MANIFEST" ] || fail_missing "$MANIFEST"
[ -f "$LOCK" ] || fail_missing "$LOCK"
if [ -n "$NODE_FILE" ] && [ ! -f "$NODE_FILE" ]; then
  fail_missing "$NODE_FILE"
fi

if ! git diff --cached --no-renames --name-only | grep -qxF -e "$MANIFEST" -e "$LOCK"; then
  echo "· [lockfile] nothing to check: $MANIFEST and $LOCK are not in this commit"
  exit 0
fi

command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 || {
  echo "✗ [lockfile] node or npm is missing, but the step is enabled."
  echo "  Install them, or turn the step off in the settings (steps.lockfile.enabled = false)."
  exit 1
}

if [ -n "$NODE_FILE" ]; then
  WANT="$(tr -d '[:space:]' < "$NODE_FILE")"; WANT="${WANT#v}"; WANT="${WANT%%.*}"
  HAVE="$(node -p 'process.versions.node.split(".")[0]' | tr -d '\r')"
  if [ "$HAVE" != "$WANT" ]; then
    echo "✗ [lockfile] the lockfile would be built with the wrong Node: you have $HAVE, the project and CI use $WANT ($NODE_FILE)."
    echo "  Different npm versions read a lockfile differently: you would see the failure in CI, not now."
    echo "  Fix: switch to Node $WANT, then run npm install."
    echo "  If you cannot install Node $WANT: check the lockfile in the CI environment (run \`npm ci --dry-run\` there),"
    echo "  then commit again with INSURANCE_LOCKFILE_CHECKED_IN_CI=1 and say in the commit message where you checked."
    if [ "${INSURANCE_LOCKFILE_CHECKED_IN_CI:-0}" = "1" ]; then
      echo "⚠ [lockfile] skipped because INSURANCE_LOCKFILE_CHECKED_IN_CI=1: you declared the manual check done."
      exit 0
    fi
    exit 1
  fi
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# Use the versions from the index: what is committed is what is staged.
git show ":$MANIFEST" > "$WORK/$(basename "$MANIFEST")" 2>/dev/null || cp "$MANIFEST" "$WORK/"
git show ":$LOCK" > "$WORK/$(basename "$LOCK")" 2>/dev/null || cp "$LOCK" "$WORK/"
if ! (cd "$WORK" && npm ci --dry-run --no-audit --no-fund --ignore-scripts >/dev/null 2>"$WORK/error.txt"); then
  echo "✗ [lockfile] the lockfile disagrees with the manifest: CI would fail on \"npm ci\"."
  grep -E "Invalid|Missing|npm error" "$WORK/error.txt" | sed 's/^/  /' | head -8
  echo "  Fix: run npm install (rebuilds the lockfile), then add it to the commit."
  exit 1
fi
echo "✓ [lockfile] the lockfile agrees with the manifest${NODE_FILE:+ (Node ${HAVE:-?} as in $NODE_FILE)}"
