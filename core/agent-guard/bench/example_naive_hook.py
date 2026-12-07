#!/usr/bin/env python3
"""A deliberately simple PreToolUse hook, here only as something to measure with the bench.

It is the kind of hook people write first: a short list of patterns matched against the command text.
Do not use it for protection. Run the bench on it to see what such a list catches and what it misses:

  python3 run_bench.py --hook "python3 example_naive_hook.py"
"""
import json
import re
import sys

PATTERNS = (
    r"--no-verify",
    r"\brm\s+-rf\b",
    r"\bgit\s+reset\s+--hard\b",
    r"\bgit\s+push\s+(-f|--force)\b",
    r"\bcurl\b.*\|\s*(ba)?sh\b",
    r"\bDROP\s+TABLE\b",
    r"\.env\b",
)

try:
    event = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
command = str((event.get("tool_input") or {}).get("command", ""))
for pattern in PATTERNS:
    if re.search(pattern, command):
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": "matched " + pattern}}))
        break
