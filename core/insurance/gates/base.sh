# Foundation of the commit gates: the stop journal. It does not run by itself: it is sourced (`. file`) at
# the start of EVERY part of the gates (pre-commit.sh, common.sh, commit-msg.sh), because the traps work
# inside a single process.
#
# -- Stop journal ----------------------------------------------------------------------------------
# Gates stop commits, but without a journal you cannot tell WHICH step did it: there is no way to say which
# check ever caught anything and which only wastes time. A failing step is written as one line
#   time <TAB> step <TAB> line number <TAB> the line itself <TAB> part file
# to `insurance-stops.tsv` inside the shared git folder (shared by all working copies; never committed).
# Read it: `cut -f2 "$(git rev-parse --git-common-dir)/insurance-stops.tsv" | sort | uniq -c`.
#
# How it works: a DEBUG trap remembers the line number of the last command run in the part, and an EXIT
# trap writes it when the exit code is not zero. The step name comes from `step NAME command...` (below).
# INSURANCE_NO_JOURNAL=1 turns the journal off.
INSURANCE_PART="$0"
INSURANCE_LINE=0
INSURANCE_STEP="(before the first step)"
INSURANCE_READY=0
if [ -z "${INSURANCE_NO_JOURNAL-}" ]; then
  trap '[ -z "${INSURANCE_ENDING-}" ] && [ "$INSURANCE_READY" = 1 ] && INSURANCE_LINE=$LINENO' DEBUG
  trap 'INSURANCE_CODE=$?; INSURANCE_ENDING=1; if [ "$INSURANCE_CODE" -ne 0 ] && [ "$INSURANCE_LINE" -gt 0 ]; then printf "%s\t%s\t%s\t%s\t%s\n" "$(date +%FT%T)" "$INSURANCE_STEP" "$INSURANCE_LINE" "$(sed -n "${INSURANCE_LINE}p" "$INSURANCE_PART" | sed "s/^[[:space:]]*//" | cut -c1-140)" "$(basename "$INSURANCE_PART")" >> "$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)/insurance-stops.tsv" 2>/dev/null || true; fi' EXIT
fi
INSURANCE_READY=1

# Run a command under a step name: the name goes into the journal if the step stops the commit.
step() {
  INSURANCE_STEP="$1"
  shift
  "$@"
}
