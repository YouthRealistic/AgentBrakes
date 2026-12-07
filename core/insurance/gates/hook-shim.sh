#!/usr/bin/env bash
# agent-core-insurance-hook  (marker: the installer recognises its own hook by this line and updates it)
# A git hook. The same file serves pre-commit and commit-msg (the name comes from the file name).
# All working copies of a repository share one hooks folder. This hook takes the gates of the copy where the
# commit happens; if that copy has no package, it takes the main copy's package and says so,
# so no copy is left without gates.
#
# Trust check. The gates and the commands in the settings file are versioned with the repository, so a
# pulled branch can change what runs on your machine at commit time. This hook lives in .git/hooks, which
# is NOT versioned, and it refuses to run gates or commands that you have not approved: it fingerprints
# them (the files of the package and the whole settings file) and compares with the fingerprints stored in the local git config (also not versioned).
#   hook-shim.sh --fingerprint   prints the current fingerprint (the installer uses it to approve).
MODE="${1:-}"
NAME="$(basename "$0")"
TOP="$(git rev-parse --show-toplevel 2>/dev/null)" || TOP=""
COMMON="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || COMMON=""
MAIN="$(dirname "$COMMON")"
PACKAGE=""
# The installed folder is `.agent-brakes`; an install made before 1.3.0 lives in `.agent-core` and keeps working.
package_in() {
  local folder
  for folder in .agent-brakes .agent-core; do
    if [ -d "$1/$folder/insurance/gates" ]; then printf '%s' "$1/$folder/insurance"; return 0; fi
  done
  return 1
}
if [ -n "$TOP" ] && PACKAGE="$(package_in "$TOP")"; then
  :
elif PACKAGE="$(package_in "$MAIN")"; then
  [ "$MODE" = "--fingerprint" ] || echo "· [worktree_gate] the working copy $TOP has no gates package: using the main copy's gates" >&2
else
  echo "✗ [insurance] the hook is installed but there is no gates package in this copy or in the main one." >&2
  echo "  Reinstall (install.sh) or remove the hook: $0" >&2
  exit 1
fi

# The package folder itself must be a real folder too, not a link to somewhere else.
if [ -L "$PACKAGE" ] || [ -L "$(dirname "$PACKAGE")" ]; then
  echo "✗ [insurance] $PACKAGE is reached through a symbolic link. The gates do not run through links." >&2
  exit 1
fi

# INSURANCE_CONFIG names another settings file. In a git hook it would let `INSURANCE_CONFIG=/x git commit` swap the
# settings for one commit, so it is dropped here unless the owner allowed it in the local git config
# (`git config --local insurance.allowEnvConfig true`). The settings the gates read are then the ones the fingerprint covers.
if [ "$(git config --local --get insurance.allowEnvConfig 2>/dev/null)" != "true" ]; then
  unset INSURANCE_CONFIG
fi

# The interpreter: the first of python3, python, py -3 that really starts (on Windows `python3` is often a stub that
# only fails). This is a copy of gates/python.sh on purpose: no package file is read before the fingerprint check.
PY=()
PROBE='import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)'
if python3 -c "$PROBE" >/dev/null 2>&1; then PY=(python3)
elif python -c "$PROBE" >/dev/null 2>&1; then PY=(python)
elif py -3 -c "$PROBE" >/dev/null 2>&1; then PY=(py -3)
fi
if [ "${#PY[@]}" = 0 ]; then
  echo "✗ [insurance] could not fingerprint the gates: none of python3, python, py -3 starts. The commit is stopped." >&2
  exit 1
fi
export PYTHONUTF8=1

# -I: isolated mode. The working copy is never on the module path, so a file planted in the repository
# (say, a hashlib.py in its root) cannot run before the check. (-I also ignores PYTHONUTF8, hence -X utf8.)
FINGERPRINT="$("${PY[@]}" -I -X utf8 -B - "$PACKAGE" "${INSURANCE_CONFIG:-}" "$TOP/insurance.config.json" "$MAIN/insurance.config.json" <<'PY'
import hashlib, json, os, sys
package, candidates = sys.argv[1], sys.argv[2:]
digest = hashlib.sha256()
# Every file of the package counts, whatever its folder or extension: the gates can call any of them.
# Only __pycache__ folders are skipped, and the hook below makes Python ignore them altogether.
for root, dirs, files in os.walk(package):
    # A symbolic link would let the package run a file the fingerprint never read: refuse the package.
    for name in dirs + files:
        if os.path.islink(os.path.join(root, name)):
            print("LINK " + os.path.relpath(os.path.join(root, name), package))
            sys.exit(0)
    dirs[:] = sorted(d for d in dirs if d != "__pycache__")
    for name in sorted(files):
        path = os.path.join(root, name)
        digest.update(os.path.relpath(path, package).encode() + b"\0")
        with open(path, "rb") as handle:
            digest.update(hashlib.sha256(handle.read()).digest())
# The whole content of the settings file that is in force (the first of the candidates that exists), read as JSON and
# written back in a fixed form, so spacing and key order do not matter. Not only the commands: a threshold, a path
# pattern or an `allow_paths` entry decides what the gates let through, so changing any of them needs approval.
chosen = next((p for p in candidates if p and os.path.isfile(p)), "")
if chosen:
    try:
        settings = json.load(open(chosen, encoding="utf-8"))
        digest.update(b"settings\0" + json.dumps(settings, sort_keys=True, separators=(",", ":")).encode() + b"\0")
    except Exception:
        digest.update(b"unreadable-settings\0")
        with open(chosen, "rb") as handle:
            digest.update(hashlib.sha256(handle.read()).digest())
else:
    digest.update(b"no-settings\0")
print(digest.hexdigest())
PY
)" || FINGERPRINT=""
# Python on Windows ends the line with \r\n: without this the fingerprint would carry a stray \r.
FINGERPRINT="${FINGERPRINT//$'\r'/}"
if [ -z "$FINGERPRINT" ]; then
  echo "✗ [insurance] could not fingerprint the gates (is Python 3 installed?). The commit is stopped." >&2
  exit 1
fi
case "$FINGERPRINT" in LINK\ *)
  echo "✗ [insurance] the gates package contains a symbolic link (${FINGERPRINT#LINK }). The gates do not run" >&2
  echo "  through links, because a link can point at a file nobody reviewed. Replace it with a real file." >&2
  exit 1 ;;
esac
if [ "$MODE" = "--fingerprint" ]; then
  echo "$FINGERPRINT"
  exit 0
fi
if ! git config --local --get-all insurance.trusted 2>/dev/null | grep -qxF "$FINGERPRINT"; then
  echo "✗ [insurance] the gates or the settings file changed since you last approved them." >&2
  echo "  They run on your machine at every commit, so look at what changed before you approve:" >&2
  echo "    git log -p -- $(basename "$(dirname "$PACKAGE")")/insurance insurance.config.json" >&2
  echo "  If the change is yours or you trust it, approve it once:" >&2
  echo "    git config --local --add insurance.trusted $FINGERPRINT" >&2
  exit 1
fi

# Compiled Python files are not fingerprinted, so they must never be loaded from the working copy:
# bytecode goes to (and comes from) a folder inside .git, and none is written next to the sources.
export PYTHONDONTWRITEBYTECODE=1 PYTHONPYCACHEPREFIX="$COMMON/insurance-pycache"
bash "$PACKAGE/gates/$NAME.sh" "$@" || exit $?
# A foreign hook that stood here before the package was installed runs after the gates.
BEFORE="$(dirname "$0")/$NAME.before-insurance"
if [ -x "$BEFORE" ]; then exec "$BEFORE" "$@"; fi
exit 0
