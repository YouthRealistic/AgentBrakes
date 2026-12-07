#!/usr/bin/env python3
"""Runs the hooks of one third-party guard the way Claude Code would for the tool in the event, and folds their
answers into one: any exit 2 or "deny" is a deny, else any "ask" is an ask, else a pass. Usage:
  composite.py <name>    (reads the PreToolUse event on stdin)
Only command hooks are run; an LLM "prompt" hook cannot run outside Claude Code."""
import json
import os
import re
import subprocess
import sys

BASE = os.environ.get("COMPARE_DIR", "/tmp/compare")
DC = BASE + "/damage/.claude/skills/damage-control/hooks/damage-control-python/"
SH = BASE + "/sechooks/hooks/"
PACKS = "containers,kubernetes,cloud,database"  # dcg's optional rule packs for the classes the bench holds
EDIT_INLINE = ("INPUT=$(cat -); FILE=$(echo \"$INPUT\" | jq -r '.tool_input.file_path // empty' 2>/dev/null); "
               "if echo \"$FILE\" | grep -qiE '\\.(claude/(settings|hooks))'; then echo 'BLOCKED: Cannot modify "
               "security hooks or settings via Edit tool.' >&2; exit 2; fi")
GUARDS = {  # name: [(matcher as in its settings example, command)]
    "dcg": [("Bash|PowerShell|Monitor", [BASE + "/dcg/dcg"])],
    "dcg-packs": [("Bash|PowerShell|Monitor", [BASE + "/dcg/dcg"])],
    "damage-control": [("Bash", ["python3", DC + "bash-tool-damage-control.py"]),
                       ("Edit", ["python3", DC + "edit-tool-damage-control.py"]),
                       ("Write", ["python3", DC + "write-tool-damage-control.py"])],
    "security-hooks": [("Bash", ["bash", SH + "security-guard.sh"]),
                       ("Read", ["bash", SH + "read-guard.sh"]),
                       ("Bash", ["bash", SH + "bash-read-guard.sh"]),
                       ("Edit", ["bash", "-c", EDIT_INLINE])],
}


def main():
    raw = sys.stdin.read()
    tool = (json.loads(raw).get("tool_name") or "")
    worst, reasons = "pass", []
    for matcher, command in GUARDS[sys.argv[1]]:
        if not re.fullmatch(matcher, tool):
            continue
        env = dict(os.environ, DCG_PACKS=PACKS) if sys.argv[1] == "dcg-packs" else None
        done = subprocess.run(command, input=raw, capture_output=True, text=True, timeout=30, env=env)
        decision = "pass"
        if done.returncode == 2:
            decision = "deny"
        else:
            try:
                data = json.loads(done.stdout) if done.stdout.strip() else {}
                decision = (data.get("hookSpecificOutput") or {}).get("permissionDecision") or "pass"
            except ValueError:
                pass
        if decision == "deny" or (decision == "ask" and worst == "pass"):
            worst = decision
        if decision in ("deny", "ask"):
            reasons.append((done.stderr or done.stdout).strip()[:200])
    if worst != "pass":
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": worst,
                                                 "permissionDecisionReason": " | ".join(reasons)}}))


if __name__ == "__main__":
    main()
