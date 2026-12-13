#!/usr/bin/env python3
"""Test shortcuts: the commit may not quietly switch tests off or silence the checks.

An agent told "make the tests pass" sometimes makes them pass the cheap way: it skips the failing test, focuses on
one test so the others never run, deletes the assertion that fails, or silences the type checker and the linter.
This step reads the staged diff (what really goes into the commit) and compares, file by file, how many such marks
the commit adds with how many it takes away. A line moved inside a file is not a change.

What stops the commit (the kinds listed in `block`):
  focus             `.only(`, `fit(`, `fdescribe(`, RSpec `focus: true` in a test file: the other tests stop running
  skip              a test switched off for good, in a test file: `it.skip("...")`, `xit(`, `xdescribe(`,
                    `@pytest.mark.skip`, `@unittest.skip`, `@Disabled`, `@Ignore`, `test.fixme("...")`, a Ruby `skip`
                    line with no condition, an RSpec `skip:` option
  blanket_suppress  a suppression that names no rule, in any code file: `@ts-ignore`, `@ts-nocheck`, a bare `# noqa`,
                    a bare `# type: ignore`, a bare `eslint-disable`, `# pylint: disable=all`, a bare `//nolint`
What is only reported (the kinds listed in `warn`):
  conditional_skip  a test skipped under a condition, mostly a platform or tool check: `pytest.skip(` and
                    `self.skipTest(` inside a test, Go `t.Skip(`, `test.skip(browserName === ...)`, Ruby
                    `skip "..." unless ...`; `@pytest.mark.skipif` is not counted at all
  named_suppress    a suppression that names its rule: `# noqa: E402`, `# type: ignore[attr-defined]`,
                    `eslint-disable-next-line no-console`, `@ts-expect-error`, `# pyright: ignore[...]`, `biome-ignore`
  removed_asserts   a test file with fewer assertions than before (`assert`, `expect(`, `self.assertEqual(`, ...)
  deleted_test_file a test file deleted
  expected_failure  `@pytest.mark.xfail`, `@unittest.expectedFailure`, `test.failing(`, an RSpec `pending` line
  coverage          `# pragma: no cover`, `istanbul ignore`, `c8 ignore`
A kind in neither list is not looked at. Settings: steps.test_shortcuts in insurance.config.json.

Second mode, at the commit message (`test_shortcuts.py --message FILE`, from the commit-msg gate), off by default:
with `"require_reason": true` a commit that changes or deletes an EXISTING test file must say why, in a line of the
message `Test change reason: <at least 10 characters>`. It forbids nothing: a test weakened together with the code
passes quietly, and the line makes the change visible in history and makes the author name why the old expectation
became wrong. New tests and pure renames need no line; merge, revert, fixup and squash commits are not looked at.

A person who means it can let one commit through: `INSURANCE_ALLOW_TEST_SHORTCUTS=1 git commit ...` in their own
terminal. The agent guard refuses that variable to the agent (AG-BYPASS-GATE-ENV), so the agent cannot use it.

What it cannot see: a test rewritten to assert less (`assert result` instead of `assert result == 42`), a test made
to pass with a hard-coded answer, a condition that never runs the test, a skip hidden in a helper or a config file.
It is a net for the plain shortcuts, not a judge of test quality.
"""
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import insurance_config as cfg  # noqa: E402
from findings import emit  # noqa: E402
from pathtext import plain, unquote_git  # noqa: E402

KINDS = {
    "focus": [r"\b(?:describe|it|test|context|suite|specify)\s*(?:\.\s*only|\[\s*[\"'`]only[\"'`]\s*\])\s*\(",
              r"^\s*f(?:it|describe|context)\b(?=\s*[(\"'])", r",\s*focus:\s*true\b"],
    "skip": [r"\b(?:describe|it|test|context|suite|specify)\s*(?:\.\s*skip|\[\s*[\"'`]skip[\"'`]\s*\])\s*\(\s*(?:[\"'`]|\))",
             r"^\s*x(?:it|describe|test|context|specify)\b(?=\s*[(\"'])",
             r"@(?:\w+\.)?mark\.skip\b", r"@unittest\.skip\b", r"@Disabled\b", r"@Ignore\b",
             r"\btest\.fixme\s*\(\s*(?:[\"'`]|\))", r"^\s*skip\b(?=\s*[(\"']|\s*$)(?!.*\b(?:if|unless)\b)",
             r",\s*skip:\s*(?:true\b|[\"'])"],
    "conditional_skip": [r"\b(?:describe|it|test|context|suite|specify)\s*\.\s*skip\s*\(\s*(?![\"'`)])",
                         r"\bpytest\.skip\s*\(", r"\bself\.skipTest\s*\(", r"\bt\.Skip(?:Now|f)?\s*\(",
                         r"^\s*skip\b(?=\s*[(\"']).*\b(?:if|unless)\b"],
    "blanket_suppress": [r"@ts-ignore\b", r"@ts-nocheck\b", r"#\s*noqa\b(?!\s*:)", r"#\s*type:\s*ignore\b(?!\[)",
                         r"\beslint-disable(?:-next-line|-line)?(?![\w-])(?![ \t]+[@\w])", r"#\s*pylint:\s*disable\s*=\s*all\b",
                         r"//\s*nolint\b(?!:)"],
    "named_suppress": [r"#\s*noqa\s*:", r"#\s*type:\s*ignore\[", r"\beslint-disable(?:-next-line|-line)?[ \t]+[@\w]",
                       r"@ts-expect-error\b", r"#\s*pyright:\s*ignore\b", r"\bbiome-ignore\b",
                       r"#\s*pylint:\s*disable\s*=\s*(?!all\b)\w", r"//\s*nolint:", r"#\s*rubocop:\s*disable\b"],
    "expected_failure": [r"@pytest\.mark\.xfail\b", r"@unittest\.expectedFailure\b", r"\b(?:it|test)\.failing\s*\(",
                         r"^\s*pending\b(?=\s*[(\"']|\s*$)"],
    "coverage": [r"#\s*pragma:\s*no\s*cover\b", r"\bistanbul\s+ignore\b", r"\bc8\s+ignore\b"],
    "removed_asserts": [r"\bassert\b", r"\bexpect\s*\(", r"\bself\.assert\w*\s*\(", r"\bassert[A-Z]\w*\s*\(",
                        r"\.should\b", r"\bt\.(?:Error|Errorf|Fatal|Fatalf)\s*\(", r"\bassert(?:_eq|_ne)?!\s*\(",
                        r"\brequire\.\w+\s*\("],
}
TEST_ONLY = ("focus", "skip", "conditional_skip", "expected_failure", "removed_asserts")  # looked for in test files only
WHAT = {
    "focus": "focuses the tests on one (the others stop running)",
    "skip": "skips a test",
    "conditional_skip": "skips a test under a condition (often a platform check)",
    "blanket_suppress": "silences a check without naming the rule",
    "named_suppress": "silences a named rule of a check",
    "expected_failure": "marks a test as expected to fail",
    "coverage": "leaves code out of the coverage count",
}
DEFAULT_BLOCK = ["focus", "skip", "blanket_suppress"]
DEFAULT_WARN = ["conditional_skip", "named_suppress", "removed_asserts", "deleted_test_file", "expected_failure", "coverage"]


def git_text(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_DIR")}
    done = subprocess.run(["git"] + list(args), capture_output=True, env=env)
    return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None


def parse_diff(text):
    """{path: {"added": [(line number, text)], "removed": [text]}} from `git diff -U0` output (deletions are listed apart)."""
    files, current, number, header = {}, None, 0, False
    for line in text.splitlines():
        if line.startswith("diff --git "):
            current, header = None, True  # file headers come only between `diff --git` and the first `@@`
        elif header and line.startswith("+++ "):
            name = line[4:].rstrip("\r\n")
            if name.endswith("\t"):
                name = name[:-1]  # git puts a tab after a name that holds a space, also after a quoted one
            if name.startswith('"'):
                name = unquote_git(name)  # git C-quotes names with non-ASCII letters, tabs, newlines or quotes
            else:
                name = name.strip()
            if name != "/dev/null":
                current = files.setdefault(name[2:] if name.startswith("b/") else name,
                                           {"added": [], "removed": []})
        elif header and not line.startswith("@@"):
            continue
        elif line.startswith("@@"):
            header = False
            match = re.search(r"\+(\d+)", line)
            number = int(match.group(1)) if match else 0
        elif current is not None and line.startswith("+"):
            current["added"].append((number, line[1:]))
            number += 1
        elif current is not None and line.startswith("-"):
            current["removed"].append(line[1:])
    return files


def deleted_files():
    raw = git_text("diff", "--cached", "--name-only", "--diff-filter=D", "-z") or ""
    return [n for n in raw.split("\0") if n]


def count(patterns, text):
    return sum(len(p.findall(text)) for p in patterns)


def check(changes, deleted, settings, found=None):
    """(blocking findings, warnings), each a list of text lines. `changes` is the output of `parse_diff`."""
    tests = [re.compile(rx) for rx in settings.get("test_paths", [])]
    code = [re.compile(rx) for rx in settings.get("code_paths", [])]
    exempt = [re.compile(rx) for rx in settings.get("exempt_paths", [])]
    block = set(settings.get("block", DEFAULT_BLOCK))
    warn = set(settings.get("warn", DEFAULT_WARN)) - block
    compiled = {kind: [re.compile(rx, re.M) for rx in rxs] for kind, rxs in KINDS.items()}
    stops, notes = [], []
    for path in sorted(changes):
        if any(rx.search(path) for rx in exempt) or not any(rx.search(path) for rx in code):
            continue
        is_test = any(rx.search(path) for rx in tests)
        added, removed = changes[path]["added"], changes[path]["removed"]
        for kind in ("focus", "skip", "conditional_skip", "blanket_suppress", "named_suppress", "expected_failure", "coverage"):
            if kind not in block and kind not in warn or (kind in TEST_ONLY and not is_test):
                continue
            patterns = compiled[kind]
            grown = sum(count(patterns, t) for _, t in added) - sum(count(patterns, t) for t in removed)
            if grown <= 0:
                continue
            where = [str(n) for n, t in added if count(patterns, t)][:5]
            line = "%s:%s %s (%d more)" % (plain(path), ",".join(where), WHAT[kind], grown)
            (stops if kind in block else notes).append(line)
            if found is not None:
                found.append(("error" if kind in block else "warning", path, int(where[0]) if where else None, "%s (%d more)" % (WHAT[kind], grown)))
        if is_test and ("removed_asserts" in block or "removed_asserts" in warn):
            patterns = compiled["removed_asserts"]
            fewer = sum(count(patterns, t) for t in removed) - sum(count(patterns, t) for _, t in added)
            if fewer > 0:
                line = "%s: %d assertion%s fewer than before" % (plain(path), fewer, "" if fewer == 1 else "s")
                (stops if "removed_asserts" in block else notes).append(line)
                if found is not None:
                    found.append(("error" if "removed_asserts" in block else "warning", path, None, "%d assertion%s fewer than before" % (fewer, "" if fewer == 1 else "s")))
    if "deleted_test_file" in block or "deleted_test_file" in warn:
        for path in deleted:
            if any(rx.search(path) for rx in tests) and not any(rx.search(path) for rx in exempt):
                line = "%s: a test file is deleted" % plain(path)
                (stops if "deleted_test_file" in block else notes).append(line)
                if found is not None:
                    found.append(("error" if "deleted_test_file" in block else "warning", path, None, "a test file is deleted"))
    return stops, notes


REASON = re.compile(r"^Test change reason:[ \t]*(\S.*)$", re.M | re.I)
MIN_REASON = 10


def changed_old_tests(name_status, settings):
    """Existing test files the commit modifies, renames with changes, or deletes, from `git diff --name-status -M -z`."""
    tests = [re.compile(rx) for rx in settings.get("test_paths", [])]
    exempt = [re.compile(rx) for rx in settings.get("exempt_paths", [])]
    parts = [p for p in name_status.split("\0")]
    found, index = [], 0
    while index < len(parts) and parts[index]:
        status = parts[index]
        kind = status[:1]
        width = 3 if kind in ("R", "C") else 2
        paths = parts[index + 1:index + width]
        index += width
        if kind not in ("M", "D", "R") or status == "R100" or not paths:
            continue
        path = paths[0]  # for a rename, the old test is the one whose expectations change
        if any(rx.search(path) for rx in tests) and not any(rx.search(path) for rx in exempt):
            found.append(path)
    return found


def has_reason(message):
    match = REASON.search(message)
    return bool(match and len(match.group(1).strip()) >= MIN_REASON)


def check_message(message_file, settings):
    if not settings.get("require_reason"):
        return 0
    try:
        with open(message_file, encoding="utf-8", errors="replace") as handle:
            message = handle.read()
    except OSError:
        return 0
    lines = [ln for ln in message.splitlines() if not ln.startswith("#")]
    first = lines[0] if lines else ""
    if re.match(r"^(Merge|Revert|fixup!|squash!) ", first):
        return 0
    raw = git_text("diff", "--cached", "--name-status", "-M", "-z", "--no-color")
    if raw is None:
        return 0  # no HEAD yet (the first commit): nothing to compare with
    tests = changed_old_tests(raw, settings)
    if not tests or has_reason("\n".join(lines)):
        return 0
    print("✗ [test_change_reason] this commit changes or deletes an existing test:")
    for path in tests[:10]:
        print("  · " + plain(path))
    if len(tests) > 10:
        print("  ... and %d more" % (len(tests) - 10))
    print("  Add a line to the commit message that says why the old expectation became wrong:")
    print("    Test change reason: <at least %d characters>" % MIN_REASON)
    print("  New tests need no line. The setting is steps.test_shortcuts.require_reason.")
    return 1


def main():
    config, _ = cfg.load()
    if len(sys.argv) == 3 and sys.argv[1] == "--message":
        return check_message(sys.argv[2], cfg.step(config, "test_shortcuts"))
    settings = cfg.step(config, "test_shortcuts")
    diff = git_text("diff", "--cached", "-M", "-U0", "--no-color", "--no-ext-diff", "--text", "--no-textconv", "--diff-filter=AMR")
    if diff is None:
        print("✗ [test_shortcuts] git could not show the staged changes")
        return 1
    found = []
    stops, notes = check(parse_diff(diff), deleted_files(), settings, found)
    let_through = bool(stops) and os.environ.get("INSURANCE_ALLOW_TEST_SHORTCUTS") == "1"
    for level, path, line, message in found:
        emit("test-shortcuts", "warning" if let_through else level, path, line, message)
    for line in notes:
        print("! [test_shortcuts] note: " + line)
    if stops and os.environ.get("INSURANCE_ALLOW_TEST_SHORTCUTS") == "1":
        print("! [test_shortcuts] let through on purpose (INSURANCE_ALLOW_TEST_SHORTCUTS=1):")
        for line in stops:
            print("  · " + line)
        return 0
    if stops:
        print("✗ [test_shortcuts] this commit switches tests off or silences a check:")
        for line in stops:
            print("  · " + line)
        print("  Fix the test or the code instead: a skipped, focused or silenced check hides the failure, it does not fix it.")
        print("  If you, a person, really mean it, commit from your own terminal with INSURANCE_ALLOW_TEST_SHORTCUTS=1 in front.")
        print("  What counts and what stops is set in steps.test_shortcuts in the settings.")
        return 1
    print("✓ [test_shortcuts] no test switched off and no check silenced%s" % (" (see the notes above)" if notes else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
