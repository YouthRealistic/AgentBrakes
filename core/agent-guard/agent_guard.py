#!/usr/bin/env python3
"""Agent guard: a PreToolUse hook for Claude Code that stops the agent from bypassing commit gates, from
destroying work, from weakening the checks themselves, and from reading secrets by accident.
Standard library only.

It reads one JSON object from standard input (the hook event) and prints a JSON answer with
`permissionDecision` "deny" (stopped) or "ask" (a person decides), each with an identifier such as
`AG-BYPASS-NOVERIFY` and a plain reason. If it has no opinion it prints nothing and exits 0.

This file is only the launcher. The work is done by `guard_core.py` and the modules next to it. If those
cannot be loaded (a partial copy, a damaged file) the launcher does not stay silent: it answers "ask" (or
what `on_error` in the settings says), because a guard that fails quietly looks the same as a guard that works.
What the guard catches and what it does not: README.md in this folder. It is a safety net against mistakes,
not a sandbox.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


def fallback_answer(problem):
    """The answer when the guard cannot load: the `on_error` setting decides (default: ask)."""
    choice = "ask"
    try:
        parts = HERE.split(os.sep)  # the folder above `.agent-core`, when installed
        above = os.sep.join(parts[:parts.index(".agent-core")]) if ".agent-core" in parts else ""
        for base in (os.environ.get("INSURANCE_CONFIG", ""),
                     os.path.join(os.environ.get("CLAUDE_PROJECT_DIR") or above or os.sep + "nonexistent", "insurance.config.json")):
            if base and os.path.isfile(base):
                with open(base, encoding="utf-8") as handle:
                    value = (json.load(handle).get("agent_guard") or {}).get("on_error", "ask")
                choice = value if value in ("ask", "allow", "deny") else "ask"
                break
    except Exception:
        pass
    if choice == "allow":
        return None
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": choice,
        "permissionDecisionReason": "[AG-ERROR-INTERNAL] The agent guard could not start (%s). It cannot check this "
                                    "command. Look at the command and decide; run `python3 guard_cli.py doctor` in "
                                    "the guard folder to see what is wrong." % problem}}


def main():
    try:
        if os.name == "nt":
            # The event is UTF-8. On Windows the default for a pipe is the console code page: a path with letters
            # outside it would be read as other letters (and match no rule), and an answer could fail to print.
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            raw = sys.stdin.buffer.read().decode("utf-8", "replace")
        else:
            raw = sys.stdin.read()
    except Exception:
        raw = ""
    try:
        import guard_core
    except Exception as exc:
        answer = fallback_answer("%s while loading its modules" % type(exc).__name__)
        if answer:
            print(json.dumps(answer))
        return 0
    return guard_core.main(raw)


if __name__ == "__main__":
    sys.exit(main())
