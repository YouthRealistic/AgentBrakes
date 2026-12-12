"""Machine-readable findings of the checks, for the pull request runner. Standard library only.

A check that finds something calls `emit(...)`. When the environment variable AGENTBRAKES_FINDINGS_FILE names a file,
one JSON object per line is appended to it; without the variable nothing happens and the human output of the check is
exactly what it was. The runner (core/insurance/ci/run_pull_request.py) reads the file and turns the objects into
annotations and a job summary, escaping every value itself. A finding never holds the value of a secret: only the
check, a level (error, warning, notice), the path, the line when the check knows it, and a short message.
"""
import json
import os

ENV_NAME = "AGENTBRAKES_FINDINGS_FILE"


def emit(check, level, path, line, message):
    target = os.environ.get(ENV_NAME, "")
    if not target:
        return
    record = {"check": check, "level": level, "path": path, "line": line if isinstance(line, int) and line > 0 else None,
              "message": message}
    try:
        with open(target, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record) + "\n")
    except OSError:
        pass  # the human output is what counts; a missing findings file must never stop a check
