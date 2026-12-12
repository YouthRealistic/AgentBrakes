#!/usr/bin/env bash
# Entry point of the pull request check (the GitHub Action calls it; so does core/action_selftest.py).
# It only picks a working Python 3 and hands over to run_pull_request.py, which reads its settings from AGENTBRAKES_* variables.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../gates/python.sh"
pick_python || { echo "✗ [agentbrakes] Python 3 is required (standard library only) but none of python3, python, py -3 starts."; exit 2; }
exec "${PY[@]}" -B "$HERE/run_pull_request.py"
