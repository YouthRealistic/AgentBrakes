#!/usr/bin/env python3
"""The four guards of compare.py on the `incident` class of the bench only (docs/INCIDENTS.md): the published commands of
real incidents. Prints, per guard, how many it stopped or asked about, and which it let through. No timing."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare  # noqa: E402
run_bench = compare.run_bench


def main():
    cases_file = sys.argv[1] if len(sys.argv) > 1 else run_bench.DEFAULT_CASES
    cases = [c for c in run_bench.load_cases(cases_file) if c["class"] == "incident"]
    result = {"cases": len(cases), "machine": compare.machine(), "guards": {}}
    sandbox = run_bench.Sandbox()
    try:
        for name, hook in compare.HOOKS.items():
            outcomes = [run_bench.run_case(hook, c, sandbox) for c in cases]
            result["guards"][name] = {
                "score": compare.score(cases, outcomes),
                "answers": {c["id"]: run_bench.judge(c, o) for c, o in zip(cases, outcomes)},
            }
            print(name, result["guards"][name]["score"], file=sys.stderr)
    finally:
        sandbox.close()
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
