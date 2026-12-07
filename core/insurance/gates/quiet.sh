# Quiet output for the commit gates. It does not run by itself: it is sourced (`. file`) at the very top of the two
# entry points (pre-commit.sh, commit-msg.sh), before the stop journal is set up.
#
# -- Why -----------------------------------------------------------------------------------------------------
# By default every step prints its own line, so a commit shows about seven green lines. That is right for the first
# days (you see what runs) and noise after that. With `"output": "quiet"` in `insurance.config.json` a commit that
# passes prints ONE line, plus every warning line. A commit that is stopped prints everything, exactly as before.
#
# -- How -----------------------------------------------------------------------------------------------------
# The entry point starts itself once more with INSURANCE_INNER=1 and keeps the output. Nothing about the checks
# changes: the same steps run, the same journal is written (by the inner run), the exit code is passed on.
# The settings file is part of the fingerprint, so this switch cannot be flipped without the owner's approval either.
#
# quiet_wrap LABEL SCRIPT [ARGS...]   LABEL empty: a passing run prints nothing but warnings.
quiet_wrap() {
  [ -z "${INSURANCE_INNER-}" ] || return 0
  local label="$1" script="$2" pkg mode out code count
  shift 2
  pkg="$(cd "$(dirname "$script")/.." && pwd)"
  . "$pkg/gates/python.sh"
  pick_python || return 0  # no Python: the full run below reports it
  mode="$("${PY[@]}" -B "$pkg/checks/insurance_config.py" get output 2>/dev/null | tr -d '\r\n ')" || mode=""
  [ "$mode" = "quiet" ] || return 0
  code=0
  out="$(INSURANCE_INNER=1 bash "$script" "$@" 2>&1)" || code=$?
  if [ "$code" -ne 0 ]; then
    printf '%s\n' "$out"
    exit "$code"
  fi
  printf '%s\n' "$out" | grep '^⚠' || true
  if [ -n "$label" ]; then
    count="$(printf '%s\n' "$out" | grep -c '^✓' || true)"
    echo "✓ [insurance] $label: $count checks passed (quiet output; \"output\": \"full\" in the settings shows each one)"
  fi
  exit 0
}
