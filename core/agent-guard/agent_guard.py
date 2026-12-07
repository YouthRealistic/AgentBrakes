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
CACHE_NAME = "agent-guard.pycache"  # inside the git folder; the name starts like the journal, so the same rule guards it


def project_above():
    """The project the guard works for: what Claude Code names, or the folder above `.agent-brakes`
    (`.agent-core` in an install made before 1.3.0)."""
    named = os.environ.get("CLAUDE_PROJECT_DIR")
    if named:
        return named
    parts = HERE.split(os.sep)
    for folder in (".agent-brakes", ".agent-core"):
        if folder in parts:
            return os.sep.join(parts[:parts.index(folder)])
    return ""


def cache_is_ours(cache):
    """A cache folder that somebody else owns, or that others may write to, is not used: a compiled file in it could
    have been put there by another user of the machine. (POSIX; on Windows the folder is used as it is.)"""
    if os.name == "nt" or not os.path.lexists(cache):
        return True
    import stat
    info = os.lstat(cache)
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022


def use_bytecode_cache():
    """Most of the time of one call went into compiling the guard's own modules again. Their compiled form is now
    kept in `<project>/.git/agent-guard.pycache` and loaded from there. Nothing is written next to the sources, and a
    compiled file lying next to them is never loaded: Python looks only in the one folder named here. The guard
    refuses to let the agent write to a folder of that name, wherever it lies (AG-SELF-JOURNAL). Python checks each
    kept file against the size and the time of its source, so a changed guard is compiled again; a file marked "do
    not compare with the source" is compared all the same. Only a real `.git` folder is used: not a link, and not the
    file a `git worktree` copy has there (it names a folder, and the agent can write that file). A cache folder that
    another user owns, or that others may write to, is not used either. Otherwise, or with
    AGENT_GUARD_NO_CACHE set, there is no cache: every call compiles, as before. Deleting the folder is always safe."""
    sys.pycache_prefix = os.path.join(os.path.abspath(__file__), "no-cache")  # below a file: a place that cannot exist
    try:
        import _imp
        _imp.check_hash_based_pycs = "always"
    except Exception:
        pass
    project = project_above()
    if os.environ.get("AGENT_GUARD_NO_CACHE") or not project:
        return
    git_folder = os.path.join(project, ".git")
    cache = os.path.join(git_folder, CACHE_NAME)
    if os.path.isdir(git_folder) and not os.path.islink(git_folder) and not os.path.islink(cache) \
            and cache_is_ours(cache):
        sys.pycache_prefix = cache
        sys.dont_write_bytecode = False


def fallback_answer(problem):
    """The answer when the guard cannot load: the `on_error` setting decides (default: ask)."""
    choice = "ask"
    try:
        for base in (os.environ.get("INSURANCE_CONFIG", ""),
                     os.path.join(project_above() or os.sep + "nonexistent", "insurance.config.json")):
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
        use_bytecode_cache()
    except Exception:
        pass  # no cache this time: the guard still runs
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
