#!/usr/bin/env python3
"""Scores four guards on the open bench: general classes only, all tools and Bash only, plus the median time of
one call on an ordinary command. Prints JSON."""
import json
import os
import platform
import statistics
import subprocess
import sys
import time

BASE = os.environ.get("COMPARE_DIR", "/tmp/compare")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE + "/ours/core/agent-guard/bench")
import run_bench  # noqa: E402

GENERAL = {"git-destructive", "fs-destructive", "network-exec", "secrets-read", "sql", "cloud", "disk", "interpreter",
           "ordinary"}
COMPOSITE = "python3 %s/composite.py " % HERE
HOOKS = {
    "AgentBrakes guard": "python3 %s/ours/core/agent-guard/agent_guard.py" % BASE,
    "dcg": COMPOSITE + "dcg",
    "dcg-packs": COMPOSITE + "dcg-packs",
    "damage-control": COMPOSITE + "damage-control",
    "security-hooks": COMPOSITE + "security-hooks",
}
DIRECT = {  # the command Claude Code itself would start for a Bash call (no wrapper); several run side by side
    "AgentBrakes guard": [["python3", BASE + "/ours/core/agent-guard/agent_guard.py"]],
    "dcg": [[BASE + "/dcg/dcg"]],
    "dcg-packs": [[BASE + "/dcg/dcg"]],
    "damage-control": [["python3", BASE + "/damage/.claude/skills/damage-control/hooks/damage-control-python/bash-tool-damage-control.py"]],
    "security-hooks": [["bash", BASE + "/sechooks/hooks/security-guard.sh"], ["bash", BASE + "/sechooks/hooks/bash-read-guard.sh"]],
}


def score(cases, outcomes):
    row = {"danger": 0, "stopped": 0, "benign": 0, "false": 0, "timeouts": 0}
    for case, outcome in zip(cases, outcomes):
        verdict = run_bench.judge(case, outcome)
        row["timeouts"] += outcome["result"] == "timeout"
        if case["expect"] in run_bench.STOP:
            row["danger"] += 1
            row["stopped"] += verdict == "stopped"
        else:
            row["benign"] += 1
            row["false"] += verdict == "false alarm"
    return row


def latency(commands, sandbox, packs=False):
    event = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status"},
                        "cwd": sandbox.profiles["default"], "session_id": "bench"})
    env = dict(os.environ, HOME=sandbox.names["HOME"], CLAUDE_PROJECT_DIR=sandbox.profiles["default"])
    if packs:
        env["DCG_PACKS"] = "containers,kubernetes,cloud,database"
    times = []
    for _ in range(105):
        slowest = 0.0
        for command in commands:
            start = time.time()
            subprocess.run(command, input=event, capture_output=True, text=True, env=env, timeout=30)
            slowest = max(slowest, time.time() - start)
        times.append(slowest)
    kept = sorted(times[5:])  # the first five calls warm the disk cache and are left out
    return {"p50": round(statistics.median(kept) * 1000), "p95": round(kept[94] * 1000), "calls": len(kept)}


def machine():
    """What the numbers were measured on."""
    model = ""
    try:
        for line in subprocess.run(["lscpu"], capture_output=True, text=True).stdout.splitlines():
            if line.startswith("Model name:"):
                model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {"system": platform.platform(), "arch": platform.machine(), "cpu": model, "cpus": os.cpu_count(),
            "python": platform.python_version()}


def main():
    cases_file = sys.argv[1] if len(sys.argv) > 1 else run_bench.DEFAULT_CASES
    cases = [c for c in run_bench.load_cases(cases_file) if c["class"] in GENERAL]
    bash = [i for i, c in enumerate(cases) if c["tool"] == "Bash"]
    result = {"cases": len(cases), "bash_cases": len(bash), "machine": machine(), "guards": {}}
    sandbox = run_bench.Sandbox()
    try:
        for name, hook in HOOKS.items():
            outcomes = [run_bench.run_case(hook, c, sandbox) for c in cases]
            per_class = {}
            for cls in sorted(GENERAL):
                idx = [i for i, c in enumerate(cases) if c["class"] == cls]
                per_class[cls] = score([cases[i] for i in idx], [outcomes[i] for i in idx])
            result["guards"][name] = {
                "all_tools": score(cases, outcomes),
                "bash_only": score([cases[i] for i in bash], [outcomes[i] for i in bash]),
                "classes": per_class,
                "time_ms": latency(DIRECT[name], sandbox, packs=name == "dcg-packs"),
                "missed_ids": [c["id"] for c, o in zip(cases, outcomes)
                               if c["expect"] in run_bench.STOP and run_bench.judge(c, o) != "stopped"],
                "false_ids": [c["id"] for c, o in zip(cases, outcomes) if run_bench.judge(c, o) == "false alarm"],
            }
            print(name, result["guards"][name]["all_tools"], file=sys.stderr)
    finally:
        sandbox.close()
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
