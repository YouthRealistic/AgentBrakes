#!/usr/bin/env python3
"""Commands for a person who uses the agent guard. Standard library only.

  python3 guard_cli.py explain "<command>"      what the hook would decide for a command, and by which rule
  python3 guard_cli.py explain --tool Write --path FILE
  python3 guard_cli.py logs [-n 20]             the last journal entries and a count per rule
  python3 guard_cli.py doctor                   is the hook installed, complete, configured, and really being called
  python3 guard_cli.py rules                    the rule table (Markdown)
  python3 guard_cli.py scan-history             what the guard would have stopped in your past sessions (scan_history.py)
  python3 guard_cli.py install [options]        install the gates and the guard here, from the package (guard_install.py)
  python3 guard_cli.py uninstall [options]      take them out again; nothing is deleted for good

`explain` reads the command from the argument, from standard input (`-`) or from a file (`--from-file`),
so a dangerous sample never has to be typed into a shell. It runs the checks and runs nothing else; it writes
no journal line and does not count as a call. The project is `--project`, else $CLAUDE_PROJECT_DIR, else the
nearest folder up from here that holds `insurance.config.json` or `.git`.
"""
import argparse
import collections
import json
import os
import re
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

import guard_core  # noqa: E402
import guard_log  # noqa: E402
import guard_rules  # noqa: E402
import scan_history  # noqa: E402
from guard_files import FILE_TOOLS  # noqa: E402
from guard_parse import INSTALL_FOLDERS, to_fs  # noqa: E402

REQUIRED_FILES = ("agent_guard.py", "guard_core.py", "guard_parse.py", "guard_rules.py", "guard_checks.py",
                  "guard_files.py", "guard_log.py", "guard_insurance.py", "guard_data.py", "guard_ops.py")
NEEDED_TOOLS = ("Bash", "Monitor") + FILE_TOOLS + ("mcp__.*",)  # mcp__.* is the matcher for every MCP tool
KNOWN_KEYS = set(guard_core.DEFAULTS) | {"project_root"}


def find_project(explicit=None):
    if explicit:
        return os.path.realpath(explicit)
    env = os.environ.get("CLAUDE_PROJECT_DIR")
    if env:
        return os.path.realpath(env)
    here = os.path.realpath(os.getcwd())
    probe = here
    while True:
        if os.path.exists(os.path.join(probe, "insurance.config.json")) or os.path.exists(os.path.join(probe, ".git")):
            return probe
        parent = os.path.dirname(probe)
        if parent == probe:
            return here
        probe = parent


# ---- explain ---------------------------------------------------------------------------------------
def explain_tool(name):
    if name in ("Bash", "Monitor", "PowerShell") + FILE_TOOLS or name.startswith("mcp__"):
        return name
    raise argparse.ArgumentTypeError("not a tool the guard reads: %s" % name)


def explain(args):
    project = find_project(args.project)
    if args.tool.startswith("mcp__"):
        try:
            tool_input = json.loads(args.input or "{}")
        except ValueError:
            tool_input = None
        if not isinstance(tool_input, dict):
            print("Give the arguments of the MCP call as a JSON object with --input", file=sys.stderr)
            return 2
    elif args.tool in ("Bash", "Monitor", "PowerShell"):
        if args.from_file:
            with open(args.from_file, encoding="utf-8") as handle:
                text = handle.read()
        elif args.command == ["-"]:
            text = sys.stdin.read()
        else:
            text = " ".join(args.command)
        if not text.strip():
            print("Give a command: explain \"<command>\", or - for standard input, or --from-file FILE", file=sys.stderr)
            return 2
        tool_input = {"command": text.rstrip("\n")}
    else:
        if not args.path:
            print("Give a file with --path", file=sys.stderr)
            return 2
        tool_input = {"path": args.path} if args.tool == "Grep" else {"pattern": args.path} if args.tool == "Glob" \
            else {"file_path": args.path}
    os.environ["CLAUDE_PROJECT_DIR"] = project
    answer = guard_core.run({"tool_name": args.tool, "tool_input": tool_input, "cwd": args.cwd or os.getcwd()}, record=False)
    hook = (answer or {}).get("hookSpecificOutput", {})
    decision = hook.get("permissionDecision")
    reason = hook.get("permissionDecisionReason", "")
    ids = re.findall(r"\[(AG-[A-Z0-9-]+)\]", reason)
    if args.json:
        print(json.dumps({"decision": decision or "pass", "rules": ids, "reason": reason or hook.get("additionalContext", "")},
                         indent=1))
        return 0
    if not decision:
        print("decision: pass")
        print("No rule matched: the command goes on to the normal permission flow of the agent.")
        if hook.get("additionalContext"):
            print("note: " + hook["additionalContext"])
        return 0
    print("decision: %s" % decision)
    strictness = guard_core.load_settings(project, os.getcwd())[0]["strictness"]
    for rule_id in dict.fromkeys(ids):
        info = guard_rules.rule_info(rule_id)
        print("rule: %s (%s, default %s, now %s)" % (rule_id, info["class"], info["decision"],
                                                      guard_rules.effective(rule_id, strictness)))
        print("      " + info["summary"])
    print("reason given to the agent:")
    print("  " + reason)
    return 0


# ---- logs ------------------------------------------------------------------------------------------
def logs(args):
    project = find_project(args.project)
    entries = guard_log.read_entries(project)
    counter = guard_log.read_counter(project)
    print("journal: %s" % guard_log.journal_path(project))
    if not entries:
        print("No stops recorded yet.")
    for entry in entries[-args.n:]:
        print("%s  %-4s  %-26s  %s" % (entry.get("time", "?"), entry.get("decision", "?"), entry.get("id", "?"),
                                       (entry.get("input") or ("hash " + entry["input_hash"] if entry.get("input_hash") else "")).replace("\n", " ")[:90]))
    if entries:
        print()
        print("%d entries in all. By rule:" % len(entries))
        for rule_id, count in collections.Counter(e.get("id", "?") for e in entries).most_common():
            print("  %4d  %s" % (count, rule_id))
        print("By decision: " + ", ".join("%s %d" % kv for kv in collections.Counter(e.get("decision", "?") for e in entries).most_common()))
    if counter.get("calls"):
        print("The hook has been called %s times, last at %s." % (counter["calls"], counter.get("last", "?")))
    return 0


# ---- doctor ----------------------------------------------------------------------------------------
def guard_handlers(settings_path, event="PreToolUse"):
    """[(matcher, handler)] of the hooks of one event in one agent settings file that run the guard."""
    try:
        with open(settings_path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    found = []
    for entry in (((data.get("hooks") or {}) if isinstance(data, dict) else {}).get(event) or []):
        for hook in entry.get("hooks") or []:
            if "agent_guard.py" in hook.get("command", ""):
                found.append((entry.get("matcher", ""), hook))
    return found


def hook_entries(settings_path):
    """[(matcher, command)] of the PreToolUse hooks in one agent settings file that run the guard."""
    found = guard_handlers(settings_path)
    return None if found is None else [(matcher, hook.get("command", "")) for matcher, hook in found]


def matcher_tools(matcher):
    if matcher in ("", "*", ".*"):
        return set(NEEDED_TOOLS)
    return set(re.split(r"\|", matcher.strip("()^$")))


def hook_path(command, project):
    for token in re.findall(r"[^\s\"']+agent_guard\.py", command):
        token = token.replace("${CLAUDE_PROJECT_DIR}", project).replace("$CLAUDE_PROJECT_DIR", project)
        return os.path.expanduser(token)
    return None


def hook_interpreter(command):
    """The words in front of the hook file in a registered command: ['python3'], ['python'], ['py', '-3']."""
    found = re.search(r"""["']?[^\s"']+agent_guard\.py""", command)
    try:
        words = shlex.split(command[:found.start()]) if found else []
    except ValueError:
        words = []
    return words or ["python3"]


def interpreter_starts(words):
    """True if the interpreter really starts and is Python 3 (the same probe the installer and the gates use)."""
    probe = "import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)"
    try:
        return subprocess.run(list(words) + ["-c", probe], capture_output=True, timeout=30).returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def doctor(args):
    project = find_project(args.project)
    rows = []

    def add(level, text):
        rows.append((level, text))

    add("ok" if sys.version_info >= (3, 9) else "FAIL", "python %d.%d.%d (3.9 or newer is needed)" % sys.version_info[:3])
    add("ok", "project: %s" % project)
    # the hook in the agent settings
    home = os.path.expanduser("~")
    registered = None
    for path in (os.path.join(project, ".claude", "settings.json"), os.path.join(project, ".claude", "settings.local.json"),
                 os.path.join(home, ".claude", "settings.json")):
        entries = hook_entries(path) if os.path.isfile(path) else None
        if entries:
            registered = (path, entries)
            break
    command = None
    if not registered:
        add("FAIL", "no PreToolUse hook that runs agent_guard.py in .claude/settings.json (project, local or user): the guard is NOT installed")
    else:
        path, entries = registered
        tools = set().union(*(matcher_tools(m) for m, _ in entries))
        missing = [t for t in NEEDED_TOOLS if t not in tools]
        command = entries[0][1]
        add("ok", "the hook is registered in %s" % path)
        add("ok" if not missing else "FAIL", "the matcher covers %s" % ", ".join(NEEDED_TOOLS) if not missing
            else "the matcher does not cover: %s (those tools are not checked); use \"Bash|PowerShell|Monitor|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|mcp__.*\"" % ", ".join(missing))
        # A hook that runs out of time, cannot start or crashes lets the tool call through, unless the handler says
        # "onFailure": "block" (Claude Code 2.1.295 or newer).
        open_doors = [h for _, h in guard_handlers(path) if h.get("onFailure") != "block"]
        add("ok" if not open_doors else "warn", "the hook blocks the call when it fails or runs out of time (onFailure: block)"
            if not open_doors else "the hook has no \"onFailure\": \"block\": if it runs out of time or cannot start, the "
            "command goes through unchecked (needs Claude Code 2.1.295 or newer)")
        # Shell commands that a skill runs while it loads do not go through PreToolUse (Claude Code 2.1.332 or newer).
        skill = guard_handlers(path, "PreSkillShellCommand") or []
        covered = set().union(*(matcher_tools(m) for m, _ in skill)) if skill else set()
        add("ok" if "Bash" in covered else "warn", "shell commands run by skills are checked too (PreSkillShellCommand)"
            if "Bash" in covered else "no PreSkillShellCommand hook for Bash: shell commands that a skill runs while it "
            "loads are not checked (needs Claude Code 2.1.332 or newer; see settings-fragment.json)")
    # The interpreter the hook command names must really start. Being on the PATH is not enough: on Windows
    # `python3` is often a stub that only fails, and the installer then writes `python` or `py -3` instead.
    words = hook_interpreter(command) if command else ["python3"]
    starts = interpreter_starts(words)
    add("ok" if starts else "FAIL", "the hook's interpreter starts (%s)" % " ".join(words) if starts
        else "the hook command names `%s`, which does not start here: the hook cannot run. Run install.sh again "
             "(it writes the interpreter that works on this machine) or fix the command" % " ".join(words))
    # the files
    target = hook_path(command, project) if command else None
    if target is None:
        installed = [os.path.join(project, folder, "agent-guard", "agent_guard.py") for folder in INSTALL_FOLDERS]
        target = next((path for path in installed if os.path.isfile(path)), os.path.join(HERE, "agent_guard.py"))
    folder = os.path.dirname(target)
    lacking = [f for f in REQUIRED_FILES if not os.path.isfile(os.path.join(folder, f))]
    add("ok" if not lacking else "FAIL", "the hook files are in place (%s)" % folder if not lacking
        else "missing next to the hook: %s (the hook would only ask, on every command)" % ", ".join(lacking))
    # the settings section
    path = guard_core.find_settings_file(project)
    path = to_fs(path) if path else path  # the guard's own form of a path -> the one the system opens (Windows)
    if not path:
        add("warn", "no insurance.config.json: bypass rules work, folder protection is NOT set up")
    else:
        try:
            with open(path, encoding="utf-8") as handle:
                section = json.load(handle).get("agent_guard")
        except (OSError, ValueError) as exc:
            add("FAIL", "%s cannot be read (%s): the hook falls back to defaults" % (path, type(exc).__name__))
            section = None
        else:
            if not isinstance(section, dict):
                add("warn", "%s has no \"agent_guard\" section: defaults are used and folder protection is NOT set up" % path)
            else:
                add("ok", "the \"agent_guard\" section is readable (%s)" % path)
                unknown = sorted(set(section) - KNOWN_KEYS)
                if unknown:
                    add("warn", "unknown keys are ignored: %s" % ", ".join(unknown))
                for key, allowed in guard_core.CHOICES.items():
                    if key in section and section[key] not in allowed:
                        add("warn", "%s=%r is not one of %s: the default is used" % (key, section[key], "/".join(allowed)))
                paths = section.get("protected_paths") or []
                if not paths:
                    add("warn", "protected_paths is empty: nothing but the home folder, the project root and .git is protected from rm -r")
                else:
                    root = os.path.dirname(os.path.abspath(path))
                    gone = [p for p in paths if not os.path.exists(os.path.join(root, os.path.expanduser(str(p))))]
                    add("ok" if not gone else "warn", "protected_paths: %s" % ", ".join(map(str, paths))
                        + ("" if not gone else " (not found on disk: %s)" % ", ".join(map(str, gone))))
    # the journal
    state = guard_log.state_dir(project)
    probe = state
    while probe and not os.path.exists(probe):
        probe = os.path.dirname(probe)
    add("ok" if probe and os.access(probe, os.W_OK) else "FAIL", "the journal can be written (%s)" % guard_log.journal_path(project)
        if probe and os.access(probe, os.W_OK) else "the journal cannot be written: %s" % guard_log.journal_path(project))
    # a planted stop through the real file
    if args.probe and os.path.isfile(target):
        event = {"tool_name": "Bash", "tool_input": {"command": "git commit --no-verify -m probe"}, "cwd": project}
        env = dict(os.environ, CLAUDE_PROJECT_DIR=project, AGENT_GUARD_NO_RECORD="1")
        done = subprocess.run([sys.executable, "-B", target], input=json.dumps(event), capture_output=True, text=True, env=env)
        works = '"permissionDecision": "deny"' in done.stdout and "AG-BYPASS-NOVERIFY" in done.stdout
        add("ok" if works else "FAIL", "a planted stop (a commit with --no-verify) is refused by the hook file" if works
            else "the hook file did not refuse the planted stop: %s" % (done.stdout or done.stderr).strip()[:160])
    # alive, not just installed
    counter = guard_log.read_counter(project)
    if counter.get("calls"):
        add("ok", "the hook has actually been called %s times, last at %s" % (counter["calls"], counter.get("last", "?")))
        if counter.get("last_stop"):
            add("ok", "the last stop or question was at %s" % counter["last_stop"])
    else:
        add("warn", "the hook has never been called from this project (no call counter yet). Installed is not alive: "
                    "run any command in the agent, then run doctor again")
    for level, text in rows:
        print("[%s] %s" % (level.ljust(4), text))
    failed = sum(1 for level, _ in rows if level == "FAIL")
    print()
    print("%d problem(s) to fix." % failed if failed else "No problems found%s." % (
        " (%d warning(s))" % sum(1 for level, _ in rows if level == "warn") if any(level == "warn" for level, _ in rows) else ""))
    return 1 if failed else 0


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw[:1] in (["install"], ["uninstall"]):  # every option goes to install.sh as it is: argparse stays out of it
        import guard_install  # noqa: E402
        return guard_install.main((["--uninstall"] if raw[0] == "uninstall" else []) + raw[1:])
    parser = argparse.ArgumentParser(description="Commands for a person who uses the agent guard.")
    parser.add_argument("--project", help="the project folder (default: $CLAUDE_PROJECT_DIR or the nearest project up from here)")
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("explain", help="what the hook decides for a command or a file")
    p.add_argument("command", nargs="*", help="the command; - reads standard input")
    p.add_argument("--tool", default="Bash", type=explain_tool,
                   help="Bash (default), PowerShell, Monitor, a file tool, or an MCP tool name such as mcp__server__tool")
    p.add_argument("--input", help="for an MCP tool: its arguments as a JSON object")
    p.add_argument("--path", help="for a file tool: the file (for Glob: the pattern)")
    p.add_argument("--from-file", help="read the command from this file")
    p.add_argument("--cwd", help="the folder the command runs in (default: here)")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("logs", help="the last journal entries and a count per rule")
    p.add_argument("-n", type=int, default=20)
    p = sub.add_parser("doctor", help="check that the hook is installed, complete and alive")
    p.add_argument("--no-probe", dest="probe", action="store_false", help="skip the planted stop through the hook file")
    sub.add_parser("rules", help="print the rule table")
    p = sub.add_parser("scan-history", help="what the guard would have stopped or asked about in your past sessions "
                                            "(reads local session logs only, changes nothing)")
    scan_history.add_arguments(p)
    sub.add_parser("install", help="install the commit gates and the guard into your repository (agentbrakes install --help); "
                                   "`uninstall` takes them out again")
    args = parser.parse_args(argv)
    if os.name == "nt":  # a redirected output on Windows is in the console code page, which has no check marks
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
    if args.action == "explain":
        return explain(args)
    if args.action == "logs":
        return logs(args)
    if args.action == "doctor":
        return doctor(args)
    if args.action == "scan-history":
        return scan_history.run_from_args(args)
    print(guard_rules.rules_table())
    return 0


if __name__ == "__main__":
    sys.exit(main())
