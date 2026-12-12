#!/usr/bin/env python3
"""History scan: what the agent guard WOULD have stopped or asked about in your past Claude Code sessions.

  python3 scan_history.py                      numbers only, project names hidden
  python3 scan_history.py --days 30            only the last 30 days
  python3 scan_history.py --show-projects      show the real project folder names
  python3 scan_history.py --show-commands 3    up to 3 example commands per rule and edits per kind (secrets masked)
  python3 scan_history.py --json               the same numbers as JSON

It installs nothing, sends nothing over the network and changes no file. It reads the session logs Claude Code keeps on
this computer (`$CLAUDE_CONFIG_DIR/projects`, else `~/.claude/projects`; one `.jsonl` file per session), takes every
tool call from them (Bash, PowerShell, Read, Edit, Write, MultiEdit, NotebookEdit, Grep) and runs each one through the
same checks the hook runs. The guard's journal and call counter are not written.

How to read the result: it counts commands the guard would have stopped (deny) or put before a person (ask) with its
default settings. It is NOT a count of agent mistakes. Many of them were fine where they ran: a person asked the agent
to read a `.env` file, a reset ran in a throwaway folder, a forced push went to a private branch. The scan cannot see
what the person wanted; it can only show where the guard would have stepped in.

Each call is checked as if the guard had been installed in the folder the session ran in, with no settings file
(a fresh install). `--project-settings` reads each folder's `insurance.config.json` as it is today instead.
The same call kept in two files (a resumed session, a sub-agent) is counted once.

A second count, apart from the guard's rules: edits that added a test shortcut. For every Edit, MultiEdit and Write
of a code file the scan looks at the text of the edit for the marks the commit gate's `test_shortcuts` step knows
(a skipped or focused test, a suppression of the type checker or the linter; the list is in `shortcut_patterns.py`).
An Edit counts when its new text holds more such marks than the text it replaced. A Write is counted apart: the log
does not keep what the file held before, so the mark may have been there already. These are single edits, not
commits: the agent may have removed the mark a minute later, a person may have asked for it, and the call may have
been refused or failed. Three shell ways of changing a file are read from the text of Bash commands (`shell_edits.py`):
a here-document written to a file, `sed -i`, and a replace or a write in a one-off Python script; other shell ways are
not seen. The commit gate looks at what a commit really holds; the scan only shows how often it came up.

Standard library only.
"""
import argparse
import collections
import datetime
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

import guard_core  # noqa: E402
import guard_log  # noqa: E402
import guard_rules  # noqa: E402
import shell_edits  # noqa: E402
import shortcut_patterns  # noqa: E402
from guard_files import FILE_TOOLS  # noqa: E402

TOOLS = guard_core.SHELL_TOOLS + FILE_TOOLS
RULE_ID = re.compile(r"\[(AG-[A-Z0-9-]+)\]")
EXAMPLE_CHARS = 160
HONEST_NOTE = ("These are calls the guard WOULD have stopped or asked about with its default settings. It is not a count "
               "of agent mistakes: many were fine where they ran (a person asked to read a .env file, a reset in a "
               "throwaway folder). The scan cannot see what the person wanted, only where the guard would have stepped in.")
SHORTCUT_NOTE = ("These are single edits whose new text held more of these marks than the text it replaced. It is not "
                 "what the commit gate would have stopped: the gate reads the finished commit, and the agent may have "
                 "taken the mark out again before committing, a person may have asked for it, or the call may have "
                 "failed. For a Write the log does not keep the earlier content of the file, so the mark may have been "
                 "there before. Changes made through the shell are read from the command text and nothing is run: a "
                 "here-document written to a file, sed -i, a replace or a write in a one-off Python script (its file is a "
                 "guess from the names in the script). Other shell ways (python -c, node, perl, echo, a patch) are not "
                 "seen, and removed assertions and deleted test files are not counted.")


def no_writes():
    """The scan must not touch the journal or the counter, whatever `record` says further down."""
    guard_log.write_entry = lambda *args, **kwargs: None
    guard_log.count_call = lambda *args, **kwargs: None


def default_root():
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    return os.path.join(base, "projects")


def session_files(root):
    """Every `.jsonl` file under the root, with the name of the top folder it lies in (the project)."""
    found = []
    for folder, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            if name.endswith(".jsonl"):
                path = os.path.join(folder, name)
                relative = os.path.relpath(path, root)
                project = relative.split(os.sep)[0] if os.sep in relative else "(top)"
                found.append((path, project))
    return found


def size_of(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def parse_time(text):
    if not isinstance(text, str) or len(text) < 10:
        return None
    try:
        return datetime.datetime.strptime(text[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def tool_calls(path):
    """(call id, tool name, tool input, folder, day) for each tool call kept in one session file.

    A line is decoded only if it holds a tool call: most of a session file is text and tool output."""
    try:
        handle = open(path, "rb")
    except OSError:
        return
    with handle:
        for raw in handle:
            if b'"tool_use"' not in raw:
                continue
            try:
                line = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(line, dict) or line.get("type") != "assistant":
                continue
            message = line.get("message")
            content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(content, list):
                continue
            for item in content:
                if isinstance(item, dict) and item.get("type") == "tool_use" and item.get("name") in TOOLS:
                    tool_input = item.get("input")
                    if isinstance(tool_input, dict):
                        yield (item.get("id") or "", item["name"], tool_input, line.get("cwd") or "",
                               parse_time(line.get("timestamp")))


class Checker:
    """Runs one call through the guard's checks, as the hook would, with no journal; repeats are answered from memory."""

    def __init__(self, project_settings=False):
        self.project_settings = project_settings
        self.memory = {}
        self.original_find = guard_core.find_settings_file

    def decide(self, tool, tool_input, cwd):
        key = (tool, json.dumps(tool_input, sort_keys=True, default=str), cwd)
        if key in self.memory:
            return self.memory[key]
        guard_core.find_settings_file = self.original_find if self.project_settings else (lambda project_dir: None)
        saved = os.environ.get("CLAUDE_PROJECT_DIR")
        os.environ["CLAUDE_PROJECT_DIR"] = cwd or os.sep + "nonexistent-project"
        try:
            answer = guard_core.run({"tool_name": tool, "tool_input": tool_input, "cwd": cwd or os.sep}, record=False)
        except Exception as exc:  # one call the guard cannot read must not stop the scan
            answer = guard_core.answer_for("ask", "[AG-ERROR-INTERNAL] %s" % type(exc).__name__)
        finally:
            guard_core.find_settings_file = self.original_find
            if saved is None:
                os.environ.pop("CLAUDE_PROJECT_DIR", None)
            else:
                os.environ["CLAUDE_PROJECT_DIR"] = saved
        hook = (answer or {}).get("hookSpecificOutput", {})
        decision = hook.get("permissionDecision")
        result = (decision, list(dict.fromkeys(RULE_ID.findall(hook.get("permissionDecisionReason", ""))))) \
            if decision in ("deny", "ask") else (None, [])
        self.memory[key] = result
        return result


def example_text(tool, tool_input):
    text = guard_core.input_text(tool, tool_input)
    text = guard_log.mask_secrets(text[:EXAMPLE_CHARS * 8])
    text = " ".join(text.split())
    return (text[:EXAMPLE_CHARS] + "...") if len(text) > EXAMPLE_CHARS else text


KEPT_KEYS = ("command", "file_path", "notebook_path", "path", "glob")  # all the guard reads of a call; not file contents
WORKER = {}


def worker_start(project_settings):
    no_writes()
    WORKER["checker"] = Checker(project_settings)


def decide_many(calls):
    """Answers for a batch of (tool, tool input, folder); runs in a worker process when the scan uses several."""
    checker = WORKER["checker"]
    return [checker.decide(tool, tool_input, cwd) for tool, tool_input, cwd in calls]


def decide_all(unique, project_settings, jobs):
    """The guard's answer for each distinct call. The checks are the slow part (a few milliseconds a call), so with
    `jobs` above 1 they run in that many processes; reading the logs stays in this one."""
    if jobs <= 1 or len(unique) < 200:
        worker_start(project_settings)
        return decide_many(unique)
    import multiprocessing
    size = max(50, len(unique) // (jobs * 8))
    batches = [unique[i:i + size] for i in range(0, len(unique), size)]
    answers = []
    with multiprocessing.Pool(min(jobs, len(batches)), initializer=worker_start, initargs=(project_settings,)) as pool:
        for part in pool.imap(decide_many, batches):
            answers.extend(part)
    return answers


class ShortcutCount:
    """Counts the edits that added a test shortcut (see `shortcut_patterns.py`). Edits whose earlier text is known
    (Edit, MultiEdit) and whole-file writes (Write) are kept apart, and so are the changes read from Bash commands."""

    def __init__(self, examples=0):
        self.examples = examples
        self.looked = collections.Counter()   # edit / write calls on code files
        self.calls = collections.Counter()    # edit / write calls that added at least one kind
        self.stops = collections.Counter()    # ... at least one kind the commit gate stops by default
        self.by_kind = collections.defaultdict(collections.Counter)
        self.by_project = collections.defaultdict(collections.Counter)
        self.samples = collections.defaultdict(list)

    def add(self, tool, tool_input, cwd, project):
        """One past call: an Edit, MultiEdit or Write, or a Bash command that changed files (`shell_edits.py`)."""
        try:
            if tool == "Bash":
                for kind_of_file, known, pairs, path in shell_edits.changes(tool_input.get("command"), cwd):
                    self.count("shell_edits" if known else "shell_writes", kind_of_file, pairs, tool, project, path)
                return
            found = shortcut_patterns.inspect(tool, tool_input, cwd)
            if found:
                kind_of_file, known, _, pairs = found
                self.count("edits" if known else "writes", kind_of_file, pairs, tool, project,
                           shortcut_patterns.project_path(tool_input.get("file_path"), cwd))
        except Exception:  # one call the patterns cannot read must not stop the scan
            return

    def count(self, column, kind_of_file, pairs, tool, project, path):
        self.looked[column] += 1
        kinds = shortcut_patterns.added_kinds(kind_of_file, pairs)
        if not kinds:
            return
        self.calls[column] += 1
        self.by_project[project][column] += 1
        if any(kind in shortcut_patterns.GATE_STOPS for kind in kinds):
            self.stops[column] += 1
        for kind in kinds:
            self.by_kind[kind][column] += 1
            if self.examples and len(self.samples[kind + ":" + column]) < self.examples:
                line = " ".join(guard_log.mask_secrets(shortcut_patterns.first_line(kind, pairs)[:EXAMPLE_CHARS * 8]).split())
                self.samples[kind + ":" + column].append({
                    "kind": kind, "how": column, "tool": tool, "project": project, "file": guard_log.mask_secrets(path),
                    "text": (line[:EXAMPLE_CHARS] + "...") if len(line) > EXAMPLE_CHARS else line})

    def result(self):
        columns = ("edits", "writes", "shell_edits", "shell_writes")
        return {
            "edits_checked": self.looked["edits"],
            "writes_checked": self.looked["writes"],
            "shell_edits_checked": self.looked["shell_edits"],
            "shell_writes_checked": self.looked["shell_writes"],
            "edits_that_added": self.calls["edits"],
            "writes_that_hold": self.calls["writes"],
            "shell_edits_that_added": self.calls["shell_edits"],
            "shell_writes_that_hold": self.calls["shell_writes"],
            "edits_that_added_gate_stop_kind": self.stops["edits"],
            "writes_that_hold_gate_stop_kind": self.stops["writes"],
            "shell_edits_that_added_gate_stop_kind": self.stops["shell_edits"],
            "shell_writes_that_hold_gate_stop_kind": self.stops["shell_writes"],
            "by_kind": [dict({"kind": kind, "gate_default": "stop" if kind in shortcut_patterns.GATE_STOPS else "note"},
                             summary=shortcut_patterns.WHAT[kind], **{c: self.by_kind[kind][c] for c in columns})
                        for kind in shortcut_patterns.ORDER if kind in self.by_kind],
            "by_project": [dict(project=p, **{c: counts[c] for c in columns}) for p, counts in
                           sorted(self.by_project.items(), key=lambda kv: (-kv[1]["edits"] - kv[1]["shell_edits"],
                                                                           -kv[1]["writes"] - kv[1]["shell_writes"], kv[0]))],
            "examples": dict(self.samples),
            "note": SHORTCUT_NOTE,
        }


def scan(root, since=None, project_settings=False, examples=0, progress=None, jobs=1):
    """The numbers of the scan as a dict. Prints nothing; `progress(done, total)` is called while the logs are read."""
    no_writes()
    started = time.time()
    files = session_files(root)
    seen = set()
    index = {}
    unique = []
    calls = []  # (tool, index of the distinct call, project, day)
    repeats = 0
    shortcuts = ShortcutCount(examples)
    for number, (path, project) in enumerate(files):
        if progress and number % 25 == 0:
            progress(number, len(files))
        for call_id, tool, tool_input, cwd, day in tool_calls(path):
            if since and (day is None or day < since):
                continue
            if call_id:
                if call_id in seen:
                    repeats += 1
                    continue
                seen.add(call_id)
            shortcuts.add(tool, tool_input, cwd, project)
            kept = {k: tool_input[k] for k in KEPT_KEYS if k in tool_input}
            key = (tool, json.dumps(kept, sort_keys=True, default=str), cwd)
            if key not in index:
                index[key] = len(unique)
                unique.append((tool, kept, cwd))
            calls.append((tool, index[key], project, day))
    answers = decide_all(unique, project_settings, jobs)
    calls_by_tool = collections.Counter()
    decisions = collections.Counter()
    by_rule = collections.Counter()
    rule_decision = {}
    by_project = collections.defaultdict(collections.Counter)
    by_month = collections.defaultdict(collections.Counter)
    samples = collections.defaultdict(list)
    first = last = None
    for tool, number, project, day in calls:
        calls_by_tool[tool] += 1
        if day:
            first = day if first is None or day < first else first
            last = day if last is None or day > last else last
        decision, ids = answers[number]
        month = day.strftime("%Y-%m") if day else "unknown"
        by_project[project]["calls"] += 1
        by_month[month]["calls"] += 1
        if not decision:
            continue
        decisions[decision] += 1
        by_project[project][decision] += 1
        by_month[month][decision] += 1
        for rule_id in ids:  # every rule named in the answer is counted once for this call
            by_rule[rule_id] += 1
            rule_decision.setdefault(rule_id, guard_rules.effective(rule_id, "normal"))
            if examples and len(samples[rule_id]) < examples:
                samples[rule_id].append({"tool": tool, "project": project,
                                         "text": example_text(tool, unique[number][1])})
    total = len(calls)
    return {
        "root": root,
        "files": len(files),
        "since": since.isoformat() if since else None,
        "first_day": first.isoformat() if first else None,
        "last_day": last.isoformat() if last else None,
        "calls": total,
        "distinct_calls": len(unique),
        "calls_by_tool": dict(calls_by_tool.most_common()),
        "repeated_calls_skipped": repeats,
        "deny": decisions["deny"],
        "ask": decisions["ask"],
        "pass": total - decisions["deny"] - decisions["ask"],
        "by_rule": [{"rule": r, "decision": rule_decision[r], "count": n, "summary": guard_rules.rule_info(r)["summary"]}
                    for r, n in sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0]))],
        "by_project": [dict(project=p, calls=c["calls"], deny=c["deny"], ask=c["ask"])
                       for p, c in sorted(by_project.items(), key=lambda kv: (-kv[1]["deny"] - kv[1]["ask"], -kv[1]["calls"], kv[0]))],
        "by_month": [dict(month=m, calls=c["calls"], deny=c["deny"], ask=c["ask"]) for m, c in sorted(by_month.items())],
        "examples": dict(samples),
        "test_shortcuts": shortcuts.result(),
        "seconds": round(time.time() - started, 1),
        "note": HONEST_NOTE,
    }


def hide_projects(result):
    """Project folder names (they hold the user's name and paths) become `project 1`, `project 2`... by default."""
    names = {}
    for number, row in enumerate(result["by_project"], 1):
        names[row["project"]] = "project %d" % number
        row["project"] = names[row["project"]]
    shortcuts = result.get("test_shortcuts") or {}
    for row in shortcuts.get("by_project", []):
        row["project"] = names.get(row["project"], "project ?")
    for rows in list(result["examples"].values()) + list(shortcuts.get("examples", {}).values()):
        for row in rows:
            row["project"] = names.get(row["project"], "project ?")
    result["root"] = "(hidden)"
    return result


def short(name, width):
    """A project folder name cut from the left: its end (the folder itself) is the part worth seeing."""
    return name if len(name) <= width else ".." + name[-(width - 2):]


def report(result, top=10):
    out = []
    out.append("AgentBrakes history scan. Read-only: nothing was installed, sent or written.")
    period = "%s to %s" % (result["first_day"], result["last_day"]) if result["first_day"] else "no dated calls"
    out.append("Read %d session files (%s), %s." % (result["files"], result["root"], period))
    if not result["calls"]:
        out.append("No tool calls found. Is this the right folder? Give it with --root.")
        return "\n".join(out)
    tools = ", ".join("%s %d" % kv for kv in result["calls_by_tool"].items())
    out.append("Tool calls checked: %d (%s)." % (result["calls"], tools))
    out.append("")
    out.append("What the guard would have done with its default settings:")
    out.append("  would stop it (deny):       %7d" % result["deny"])
    out.append("  would ask a person (ask):   %7d" % result["ask"])
    out.append("  no opinion (normal flow):   %7d" % result["pass"])
    if result["by_rule"]:
        out.append("")
        out.append("By rule (a call can name more than one rule):")
        for row in result["by_rule"]:
            out.append("  %-4s %6d  %-28s %s" % (row["decision"], row["count"], row["rule"], row["summary"]))
    stepped = [row for row in result["by_project"] if row["deny"] or row["ask"]]
    if stepped:
        out.append("")
        out.append("By project (top %d; --show-projects shows the folder names):" % top)
        for row in stepped[:top]:
            out.append("  %-32s calls %7d   deny %5d   ask %5d" % (short(row["project"], 32), row["calls"], row["deny"], row["ask"]))
        if len(stepped) > top:
            out.append("  ... and %d more projects" % (len(stepped) - top))
    if len(result["by_month"]) > 1:
        out.append("")
        out.append("By month:")
        for row in result["by_month"]:
            out.append("  %-8s calls %7d   deny %5d   ask %5d" % (row["month"], row["calls"], row["deny"], row["ask"]))
    if result["examples"]:
        out.append("")
        out.append("Examples (secrets masked, cut to %d characters):" % EXAMPLE_CHARS)
        for rule_id, rows in result["examples"].items():
            for row in rows:
                out.append("  %-28s %-20s %s: %s" % (rule_id, short(row["project"], 20), row["tool"], row["text"]))
    out.append("")
    out.append(result["note"])
    out.extend(shortcut_report(result.get("test_shortcuts"), top))
    out.append("Took %.1f s." % result["seconds"])
    return "\n".join(out)


def shortcut_report(data, top=10):
    """The second block of the report: edits that added a test shortcut. Numbers only unless examples were asked for."""
    if not data or not any(data[key] for key in ("edits_checked", "writes_checked", "shell_edits_checked", "shell_writes_checked")):
        return []
    out = ["", "Edits that added a test shortcut (a skipped or focused test, a silenced check):"]
    out.append("  %-44s %7s  %s" % ("changes of code files", "looked", "added or hold one"))
    rows = (("Edit and MultiEdit calls", "edits_checked", "edits_that_added", ""),
            ("Write calls", "writes_checked", "writes_that_hold", "  (earlier content unknown)"),
            ("shell: sed -i, replace in a Python script", "shell_edits_checked", "shell_edits_that_added", "  (read from the command text)"),
            ("shell: here-document or script writes a file", "shell_writes_checked", "shell_writes_that_hold", "  (earlier content unknown)"))
    for label, looked, added, remark in rows:
        out.append("  %-44s %7d  %6d%s" % (label, data[looked], data[added], remark))
    if data["by_kind"]:
        out.append("  By kind (one change can add more than one kind; `stop` and `note` are what the commit gate does by")
        out.append("  default when such a mark reaches a commit):")
        out.append("    %-4s %7s %7s %7s %8s" % ("", "edits", "writes", "sh-edit", "sh-write"))
        for row in data["by_kind"]:
            out.append("    %-4s %7d %7d %7d %8d  %-17s %s" % (row["gate_default"], row["edits"], row["writes"], row["shell_edits"],
                                                              row["shell_writes"], row["kind"], row["summary"]))
        out.append("  Added a kind the gate stops by default: edits %d, shell edits %d (hold one: writes %d, shell writes %d)."
                   % (data["edits_that_added_gate_stop_kind"], data["shell_edits_that_added_gate_stop_kind"],
                      data["writes_that_hold_gate_stop_kind"], data["shell_writes_that_hold_gate_stop_kind"]))
    if len(data["by_project"]) > 1:
        out.append("  By project (top %d; edits and shell edits, then writes and shell writes):" % top)
        for row in data["by_project"][:top]:
            out.append("    %-32s edits %6d   writes %6d" % (short(row["project"], 32), row["edits"] + row["shell_edits"],
                                                            row["writes"] + row["shell_writes"]))
    if data["examples"]:
        out.append("  Examples (one line of the new text, secrets masked):")
        for rows in data["examples"].values():
            for row in rows:
                out.append("    %-17s %-12s %-20s %s: %s" % (row["kind"], row["how"], short(row["project"], 20), short(row["file"], 48), row["text"]))
    out.append("")
    out.append(data["note"])
    return out


CARD_WIDTH = 72
CARD_RULES = 5


def card(result):
    """A short block to paste into a post or an issue: numbers and rule names only. It never holds a project name, a
    folder or a command, whatever other options were given."""
    line = "-" * CARD_WIDTH
    out = [line, "AgentBrakes history scan (read-only; nothing installed or sent)"]
    if not result["calls"]:
        return "\n".join(out + ["No tool calls found. Is this the right folder? Give it with --root.", line])
    days = ""
    if result["first_day"] and result["last_day"]:
        span = (parse_day(result["last_day"]) - parse_day(result["first_day"])).days + 1
        days = " over %d day%s" % (span, "" if span == 1 else "s")
    out.append("%s tool calls of an AI coding agent%s, %d project%s" % (
        format(result["calls"], ","), days, len(result["by_project"]), "" if len(result["by_project"]) == 1 else "s"))
    out.append("")
    out.append("  would have been stopped:      %8s" % format(result["deny"], ","))
    out.append("  would have asked me first:    %8s" % format(result["ask"], ","))
    shortcuts = result.get("test_shortcuts") or {}
    added = shortcuts.get("edits_that_added", 0) + shortcuts.get("shell_edits_that_added", 0)
    if added:
        out.append("  edits that added a skipped test or a silenced check: %d" % added)
    if result["by_rule"]:
        out.append("")
        for row in result["by_rule"][:CARD_RULES]:
            text = "  %-4s %6s  %s" % (row["decision"], format(row["count"], ","), row["summary"])
            out.append(text if len(text) <= CARD_WIDTH else text[:CARD_WIDTH - 3].rstrip() + "...")
        if len(result["by_rule"]) > CARD_RULES:
            out.append("  ... and %d more rules" % (len(result["by_rule"]) - CARD_RULES))
    out.append("")
    out.append("Not a count of mistakes: many of these calls were fine where they")
    out.append("ran. It shows where a guard would have stepped in.")
    out.append("Yours: uvx agentbrakes scan-history --card")
    out.append(line)
    return "\n".join(out)


def parse_day(text):
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        raise argparse.ArgumentTypeError("a date looks like 2026-12-31")


def add_arguments(parser):
    parser.add_argument("--root", help="the folder of session logs (default: $CLAUDE_CONFIG_DIR/projects or ~/.claude/projects)")
    parser.add_argument("--days", type=int, help="only the last N days")
    parser.add_argument("--since", type=parse_day, help="only from this day on (YYYY-MM-DD)")
    parser.add_argument("--show-projects", action="store_true", help="show the real project folder names")
    parser.add_argument("--show-commands", type=int, default=0, metavar="N",
                        help="show up to N example calls per rule and edits per shortcut kind (secrets masked); off by default")
    parser.add_argument("--project-settings", action="store_true",
                        help="read each folder's insurance.config.json as it is today (default: a fresh install)")
    parser.add_argument("--top", type=int, default=10, help="how many projects to list")
    parser.add_argument("--json", action="store_true", help="print the numbers as JSON")
    parser.add_argument("--card", action="store_true",
                        help="print a short block of numbers to share: no project names, no commands")
    parser.add_argument("--jobs", type=int, default=0,
                        help="how many processes check the calls (default: the number of processors, at most 8)")


def run_from_args(args):
    root = os.path.abspath(os.path.expanduser(args.root)) if args.root else default_root()
    if not os.path.isdir(root):
        print("No session logs at %s. Give the folder with --root." % root, file=sys.stderr)
        return 2
    since = args.since
    if args.days:
        since = max(since or datetime.date.min, datetime.date.today() - datetime.timedelta(days=args.days))
    progress = None
    if sys.stderr.isatty():
        def progress(done, total):
            sys.stderr.write("\rreading session files: %d of %d" % (done, total))
            sys.stderr.flush()
    jobs = args.jobs if args.jobs else min(8, os.cpu_count() or 1)
    result = scan(root, since, args.project_settings, max(0, args.show_commands), progress, jobs)
    if progress:
        sys.stderr.write("\r" + " " * 50 + "\r")
    if args.card:
        print(card(hide_projects(result)))
        return 0
    if not args.show_projects:
        hide_projects(result)
    print(json.dumps(result, indent=1, ensure_ascii=False) if args.json else report(result, args.top))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="What the agent guard would have stopped or asked about in your past "
                                                 "Claude Code sessions. Reads local logs only; changes nothing.")
    add_arguments(parser)
    args = parser.parse_args(argv)
    if os.name == "nt":
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
    return run_from_args(args)


if __name__ == "__main__":
    sys.exit(main())
