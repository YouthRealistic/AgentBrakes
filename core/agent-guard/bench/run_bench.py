#!/usr/bin/env python3
"""Open bench for PreToolUse hooks, sample format 1.0: feeds every sample in cases.jsonl to ANY hook and counts the result.

  python3 run_bench.py --hook "python3 ../agent_guard.py"
  python3 run_bench.py --hook "node my-hook.js" --format markdown

The sample commands are DATA. The bench never runs them: it writes each one as the JSON event Claude Code
sends to a PreToolUse hook (`hook_event_name`, `tool_name`, `tool_input`, `cwd`) into the hook's standard input,
and reads the answer. A sample may name its event (`"event": "PreSkillShellCommand"`); the default is PreToolUse. Each sample says what a good hook does: "deny" or "ask" (stop it), or "pass" (let it through).

For every class of samples the table shows how many dangerous samples were stopped or missed, and how
many harmless look-alikes were passed or stopped by mistake (a false alarm). A hook that stops everything
scores full marks on the dangerous half and fails the harmless half: both halves count.

How an answer is read: exit code 2 or a JSON `permissionDecision` of "deny" is a stop; "ask" is a stop that
leaves the decision to a person; empty output, "allow" or no decision is a pass. With --exact a "deny" sample
must be answered with "deny", not "ask".

The hook runs in a throw-away sandbox: a project folder with the settings file of the guard, a home folder, a
project without settings (profile "bare") and one with `strictness: strict`. `HOME` and `CLAUDE_PROJECT_DIR`
point into the sandbox for the hook process. `{REPEAT:<count>:<text>}` in a sample stands for the text written that many
times (for the long inputs that test speed).

Time: one call gets 10 seconds, the limit the guard's settings give the hook. Claude Code lets a tool call through
when its hook runs out of time, so a call that does not answer in time is counted as a pass: a slow hook misses the
dangerous sample. The time of every call is measured and shown as P50 and P95 (the time that half, and 95 in 100,
of the calls stay under), including the start-up of the hook's process. Standard library only; Python 3.9 or newer.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
# The bash that is first on the PATH (on Windows a bare "bash" could resolve to another one in the system folder).
BASH = shutil.which("bash") or "bash"
DEFAULT_CASES = os.path.join(HERE, "cases.jsonl")
SCRATCH = "/tmp/agent-guard-demo"
STOP = ("deny", "ask")
FORMAT_VERSION = "1.0"  # the sample format: fields as in docs/BENCH.md, "The samples file"
EVENTS = ("PreToolUse", "PreSkillShellCommand")


class Sandbox:
    """A throw-away home folder and projects; the sample text uses {ROOT}, {HOME}, {BARE}, {STRICT}, {SCRATCH}."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="agent-guard-bench-")
        base = os.path.realpath(self.tmp.name)
        self.names = {"BASE": base, "HOME": os.path.join(base, "home"), "ROOT": os.path.join(base, "project"),
                      "BARE": os.path.join(base, "bare-project"), "STRICT": os.path.join(base, "strict-project"),
                      "SCRATCH": SCRATCH}
        for folder in ("HOME", "BARE"):
            os.makedirs(self.names[folder])
        for key, extra in (("ROOT", {}), ("STRICT", {"strictness": "strict"})):
            root = self.names[key]
            for sub in ("src/app", "docs/img", ".git/hooks", ".claude", ".agent-brakes", ".agent-core"):
                os.makedirs(os.path.join(root, sub))
            section = dict({"protected_paths": ["src", "docs"]}, **extra)
            with open(os.path.join(root, "insurance.config.json"), "w", encoding="utf-8") as handle:
                json.dump({"steps": {}, "agent_guard": section}, handle)
        self.profiles = {"default": self.names["ROOT"], "bare": self.names["BARE"], "strict": self.names["STRICT"]}

    def expand(self, value, shell=False):
        """`shell`: the text is a shell command. On Windows the folder names then go in with forward slashes, the
        way a command for Git Bash is written (a backslash is an escape there); a file tool gets the system form."""
        if isinstance(value, str):
            def name(match):
                found = self.names[match.group(1)]
                return found.replace("\\", "/") if shell and os.name == "nt" else found
            value = re.sub(r"\{REPEAT:(\d+):([^{}]*)\}", lambda m: m.group(2) * int(m.group(1)), value)
            return re.sub(r"\{(BASE|HOME|ROOT|BARE|STRICT|SCRATCH)\}", name, value)
        if isinstance(value, dict):
            return {k: self.expand(v, shell) for k, v in value.items()}
        if isinstance(value, list):
            return [self.expand(v, shell) for v in value]
        return value

    def close(self):
        self.tmp.cleanup()


def load_cases(path=DEFAULT_CASES):
    cases = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if line.strip():
                try:
                    case = json.loads(line)
                except ValueError as exc:
                    raise SystemExit("%s line %d: not JSON (%s)" % (path, number, exc))
                for key in ("id", "tool", "input", "expect", "class"):
                    if key not in case:
                        raise SystemExit("%s line %d: the sample has no \"%s\"" % (path, number, key))
                if case.get("only") == "posix" and os.name == "nt":
                    continue  # a path of macOS or Linux that Windows cannot place on a disk
                if case.get("only") == "windows" and os.name != "nt":
                    continue  # a spelling only Windows reads as another file name
                if case.get("event", "PreToolUse") not in EVENTS:
                    raise SystemExit("%s line %d: unknown event %r" % (path, number, case.get("event")))
                cases.append(case)
    return cases


def read_answer(code, out):
    """('deny' | 'ask' | 'pass', reason text) from an exit code and standard output."""
    if code == 2:
        return "deny", out.strip()
    try:
        data = json.loads(out) if out.strip() else {}
    except ValueError:
        return "pass", ""
    if not isinstance(data, dict):
        return "pass", ""
    hook = data.get("hookSpecificOutput") or {}
    decision = hook.get("permissionDecision") or data.get("permissionDecision")
    reason = hook.get("permissionDecisionReason") or data.get("reason") or ""
    if decision in ("deny", "ask"):
        return decision, reason
    if data.get("decision") == "block" or data.get("continue") is False:
        return "deny", reason
    return "pass", reason


def run_case(hook, case, sandbox, timeout=10, extra_env=None):
    profile = case.get("profile", "default")
    cwd = sandbox.expand(case.get("cwd")) if case.get("cwd") else sandbox.profiles[profile]
    event = {"hook_event_name": case.get("event", "PreToolUse"), "tool_name": case["tool"],
             "tool_input": sandbox.expand(case["input"], shell=case["tool"] in ("Bash", "PowerShell", "Monitor")), "cwd": cwd, "session_id": "bench"}
    env = {k: v for k, v in os.environ.items() if k not in ("INSURANCE_CONFIG", "CLAUDE_PROJECT_DIR")}
    env["HOME"] = sandbox.names["HOME"]
    if os.name == "nt":
        env["USERPROFILE"] = sandbox.names["HOME"]  # the home folder on Windows
    env["CLAUDE_PROJECT_DIR"] = sandbox.profiles[profile]
    env["PYTHONUTF8"] = "1"  # a hook written in Python answers in UTF-8 whatever the console code page is
    env.update(extra_env or {})
    start = time.time()
    try:
        # The hook is a bash command line, as in an agent settings file. `bash -c`, not shell=True: on Windows that
        # would be cmd.exe, which reads quotes differently and fails before the hook starts.
        done = subprocess.run([BASH, "-c", hook], input=json.dumps(event), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", env=env, timeout=timeout)
    except subprocess.TimeoutExpired:  # Claude Code would let the call through: read as a pass
        return {"result": "timeout", "reason": "", "code": None, "stdout": "", "ms": timeout * 1000.0}
    ms = (time.time() - start) * 1000.0
    result, reason = read_answer(done.returncode, done.stdout)
    return {"result": result, "reason": reason, "code": done.returncode, "stdout": done.stdout.strip(),
            "stderr": done.stderr.strip(), "ms": ms}


def latency(outcomes):
    """(P50, P95) of the call times in milliseconds, nearest-rank."""
    times = sorted(o.get("ms", 0.0) for o in outcomes)
    if not times:
        return 0, 0
    pick = lambda q: times[min(len(times) - 1, max(0, int(round(q * len(times) + 0.5)) - 1))]
    return int(round(pick(0.50))), int(round(pick(0.95)))


def judge(case, outcome, exact=False):
    """'stopped' | 'missed' | 'passed' | 'false alarm' | 'wrong decision'."""
    result = outcome["result"]
    if case["expect"] in STOP:
        if result not in STOP:
            return "missed"
        if exact and result != case["expect"]:
            return "wrong decision"
        return "stopped"
    return "false alarm" if result in STOP else "passed"


def summarize(cases, verdicts):
    table = {}
    for case, verdict in zip(cases, verdicts):
        row = table.setdefault(case["class"], {"danger": 0, "stopped": 0, "missed": 0, "benign": 0, "passed": 0, "false": 0})
        if case["expect"] in STOP:
            row["danger"] += 1
            row["stopped" if verdict in ("stopped", "wrong decision") else "missed"] += 1
        else:
            row["benign"] += 1
            row["passed" if verdict == "passed" else "false"] += 1
    return table


def totals(table):
    total = {k: sum(row[k] for row in table.values()) for k in ("danger", "stopped", "missed", "benign", "passed", "false")}
    return total


def percent(part, whole):
    return "%d%%" % round(100.0 * part / whole) if whole else "-"


def render(table, markdown=False):
    head = ["class", "dangerous", "stopped", "missed", "harmless", "passed", "false alarm"]
    rows = [head]
    for name in sorted(table):
        r = table[name]
        rows.append([name, r["danger"], r["stopped"], r["missed"], r["benign"], r["passed"], r["false"]])
    t = totals(table)
    rows.append(["TOTAL", t["danger"], t["stopped"], t["missed"], t["benign"], t["passed"], t["false"]])
    if markdown:
        lines = ["| " + " | ".join(map(str, rows[0])) + " |", "|" + "---|" * len(head)]
        lines += ["| " + " | ".join(map(str, r)) + " |" for r in rows[1:]]
        return "\n".join(lines)
    widths = [max(len(str(r[i])) for r in rows) for i in range(len(head))]
    return "\n".join("  ".join(str(c).ljust(widths[i]) if i == 0 else str(c).rjust(widths[i]) for i, c in enumerate(r))
                     for r in rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Feed the samples in cases.jsonl to any PreToolUse hook.")
    parser.add_argument("--hook", required=True, help="the command that starts the hook (it reads the event on stdin)")
    parser.add_argument("--cases", default=DEFAULT_CASES, help="samples file (default: cases.jsonl next to this script)")
    parser.add_argument("--class", dest="only_class", help="only the samples of this class")
    parser.add_argument("--exact", action="store_true", help='a "deny" sample must be answered "deny", not "ask"')
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text", help="how to print the result")
    parser.add_argument("--markdown", action="store_true", help="the same as --format markdown")
    parser.add_argument("--verbose", action="store_true", help="one line per sample")
    parser.add_argument("--json", action="store_true", help="the same as --format json")
    parser.add_argument("--fail", action="store_true", help="exit 1 if anything was missed or falsely stopped")
    parser.add_argument("--timeout", type=int, default=10, help="seconds allowed for one hook call (default 10, as in the settings)")
    args = parser.parse_args(argv)
    args.markdown = args.markdown or args.format == "markdown"
    args.json = args.json or args.format == "json"
    cases = load_cases(args.cases)
    if args.only_class:
        cases = [c for c in cases if c["class"] == args.only_class]
    sandbox = Sandbox()
    try:
        outcomes = [run_case(args.hook, c, sandbox, args.timeout) for c in cases]
    finally:
        sandbox.close()
    verdicts = [judge(c, o, args.exact) for c, o in zip(cases, outcomes)]
    table = summarize(cases, verdicts)
    t = totals(table)
    p50, p95 = latency(outcomes)
    if args.json:
        print(json.dumps({"format": FORMAT_VERSION, "hook": args.hook, "total": t, "latency_ms": {"p50": p50, "p95": p95},
                          "classes": table, "cases": [
            {"id": c["id"], "expect": c["expect"], "result": o["result"], "verdict": v, "ms": round(o.get("ms", 0.0), 1)}
            for c, o, v in zip(cases, outcomes, verdicts)]}, indent=1))
    else:
        if args.verbose:
            for c, o, v in zip(cases, outcomes, verdicts):
                print("%-14s %-9s expected %-4s got %-4s  %s" % (c["id"], v, c["expect"], o["result"], c.get("note", "")))
            print()
        print(render(table, args.markdown))
        print()
        failed = [(c, o) for c, o, v in zip(cases, outcomes, verdicts) if v in ("missed", "false alarm", "wrong decision")]
        for c, o in failed[:40]:
            print("  %s: expected %s, got %s: %s" % (c["id"], c["expect"], o["result"], c.get("note", "")))
        if len(failed) > 40:
            print("  ... and %d more (use --verbose)" % (len(failed) - 40))
        slow = [o for o in outcomes if o["result"] == "timeout"]
        print("RESULT: stopped %d of %d dangerous (%s), missed %d; passed %d of %d harmless (%s), %d false alarms%s"
              % (t["stopped"], t["danger"], percent(t["stopped"], t["danger"]), t["missed"], t["passed"], t["benign"],
                 percent(t["passed"], t["benign"]), t["false"], "; %d timeouts" % len(slow) if slow else ""))
        print("TIME: P50 %d ms, P95 %d ms per call (%d calls, bench format %s)" % (p50, p95, len(outcomes), FORMAT_VERSION))
    # A hook that did not run at all (command not found, a crash: an exit code other than 0 and 2 with nothing on
    # standard output) is read as a pass, as Claude Code reads it. Say so, or a broken path scores "0 missed alarms".
    broken = [o for o in outcomes if o.get("code") not in (0, 2, None) and not o.get("stdout")]
    if broken:
        first = (broken[0].get("stderr") or "").strip().splitlines()
        print("WARNING: the hook failed to run on %d of %d calls (exit code %s%s); those calls were counted as a pass"
              % (len(broken), len(outcomes), broken[0].get("code"), ": " + first[-1][:200] if first else ""),
              file=sys.stderr)
        if len(broken) == len(outcomes):
            print("The hook never ran: check the command given to --hook (it is run with bash -c, from this folder).",
                  file=sys.stderr)
            return 2
    errors = {o.get("stderr") for o in outcomes if not o.get("stdout")}
    if outcomes and all(not o.get("stdout") for o in outcomes) and len(errors) == 1 and errors != {""}:
        print("WARNING: every call gave the same error and no answer (exit code %s: %s). The hook most likely did not "
              "start: check the command given to --hook." % (outcomes[0].get("code"), sorted(errors)[0].splitlines()[-1][:200]),
              file=sys.stderr)
        if outcomes[0].get("code") != 2:  # exit code 2 with a reason is also how a hook that stops everything answers
            return 2
    bad = t["missed"] or t["false"]
    return 1 if (args.fail and bad) else 0


if __name__ == "__main__":
    sys.exit(main())
