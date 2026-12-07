#!/usr/bin/env python3
"""File size ratchet: a big file may not grow, and a new file may not start above the ceiling.

Rule for the code files in the commit (which paths count as code, and the ceiling, are in steps.file_size):
  - a new file longer than the ceiling stops the commit;
  - an existing file above the ceiling that became longer than in the last commit stops the commit;
  - shrinking is always fine, and anything under the ceiling is left alone.
Length is read from the index (what actually goes into the commit), not from the disk.
The package does not ask you to split files that are already big: it only stops them growing.
"""
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import insurance_config as cfg  # noqa: E402


def git_text(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_DIR")}
    done = subprocess.run(["git"] + list(args), capture_output=True, env=env)
    return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None


def count(text):
    return len(text.splitlines())


def check(paths, limit, read_index=lambda p: git_text("show", ":" + p), read_head=lambda p: git_text("show", "HEAD:" + p)):
    errors = []
    for path in paths:
        now_text = read_index(path)
        if now_text is None:
            continue  # deleted
        now = count(now_text)
        if now <= limit:
            continue
        before_text = read_head(path)
        if before_text is None:
            errors.append("%s: new file with %d lines, ceiling is %d" % (path, now, limit))
        elif now > count(before_text):
            errors.append("%s: %d -> %d lines, ceiling is %d: the file is already big and may not grow"
                          % (path, count(before_text), now, limit))
    return errors


def rename_sources():
    """{new path: old path} for the files the commit renames: a renamed big file is compared with what it was, not with nothing."""
    raw = (git_text("diff", "--cached", "-M", "--name-status", "-z") or "").split("\0")
    found, i = {}, 0
    while i < len(raw):
        status = raw[i]
        if status.startswith(("R", "C")) and i + 2 < len(raw):
            found[raw[i + 2]] = raw[i + 1]
            i += 3
        else:
            i += 2
    return found


def main():
    config, _ = cfg.load()
    settings = cfg.step(config, "file_size")
    limit = int(settings.get("max_lines", 800))
    code = [re.compile(rx) for rx in settings.get("code_paths", [])]
    exempt = [re.compile(rx) for rx in settings.get("exempt_paths", [])]
    names = (git_text("diff", "--cached", "--no-renames", "--name-only", "--diff-filter=d", "-z") or "").split("\0")
    paths = [n for n in names if n and any(rx.search(n) for rx in code) and not any(rx.search(n) for rx in exempt)]
    if not paths:
        print("· [file_size] nothing to check: no code files in this commit (code paths are set in the settings)")
        return 0
    moved = rename_sources()
    errors = check(paths, limit, read_head=lambda p: git_text("show", "HEAD:" + moved.get(p, p)))
    if errors:
        print("✗ [file_size] a file is growing past the ceiling: move the new code into a separate module:")
        for line in errors:
            print("  · " + line)
        print("  The ceiling and the code paths are in steps.file_size in the settings.")
        return 1
    print("✓ [file_size] big files did not grow (ceiling %d lines, code files checked: %d)" % (limit, len(paths)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
