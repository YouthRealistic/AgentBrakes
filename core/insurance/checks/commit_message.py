#!/usr/bin/env python3
"""Commit message format: "type(area): summary". Types and areas are set in steps.commit_message.

  commit_message.py MESSAGE_FILE

Merges, reverts and automatic fixup/squash commits are skipped: git writes their text itself.
"""
import os
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import insurance_config as cfg  # noqa: E402


def main(argv):
    config, _ = cfg.load()
    settings = cfg.step(config, "commit_message")
    types = settings.get("types") or ["feat", "fix", "docs", "chore"]
    areas = settings.get("areas") or []
    require_area = settings.get("require_area", True)
    lines = [l for l in open(argv[1], encoding="utf-8", errors="replace").read().splitlines() if not l.startswith("#")]
    first = lines[0] if lines else ""
    if re.match(r"^(Merge|Revert) ", first) or re.match(r"^(fixup|squash)! ", first):
        print("· [commit_message] skipped: merge, revert or fixup (git writes that text)")
        return 0
    area_rx = "|".join(re.escape(a) for a in areas) if areas else r"[a-zA-Z0-9_/+-]+"
    scope = r"\((?:%s)\)" % area_rx
    rx = r"^(?:%s)%s%s: .+" % ("|".join(re.escape(t) for t in types), scope if require_area else "(?:" + scope + ")?", "")
    if re.match(rx, first):
        print("✓ [commit_message] message format is correct")
        return 0
    example_area = areas[0] if areas else "auth"
    print("✗ [commit_message] the message does not match the format.")
    print("  Got:      %s" % first)
    print("  Expected: type(area): summary%s" % ("" if require_area else "   (the area may be left out)"))
    print("  Types:    %s" % ", ".join(types))
    if areas:
        print("  Areas:    %s" % ", ".join(areas))
    print("  Example:  %s(%s): short description of the change" % (types[0], example_area))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
