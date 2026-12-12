#!/usr/bin/env python3
"""Test shortcuts in single edits: the marks the history scan counts in past Edit, MultiEdit and Write calls.

A test shortcut is a cheap way to make a check go green: a test skipped or focused, a type checker or a linter
silenced. The commit gate has a step for them (`core/insurance/checks/test_shortcuts.py`), which reads the staged
diff. The history scan cannot read a diff: a session log keeps single edits, so this module answers a smaller
question for one edit: did its new text hold more such marks than the text it replaced?

The patterns and the path lists below are a COPY of the ones the commit gate uses (its `KINDS` and the
`steps.test_shortcuts` section of `insurance.config.json`). They are copied, not imported, because the two parts are
installed apart: the guard is shipped alone as a package and as a plugin, and the gate must work in a repository that
has no guard. The guard's self-test compares the two copies and fails when they differ, so change both together.

Not counted here, though the gate reports them: assertions removed from a test file and a deleted test file. One edit
that drops an assertion is too often half of a rewrite to mean anything alone. Standard library only.
"""
import os
import re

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
}
TEST_ONLY = ("focus", "skip", "conditional_skip", "expected_failure")  # looked for in test files only
TEST_PATHS = [r"(^|/)(tests?|__tests__|spec|specs)/", r"\.(test|spec)\.[cm]?[jt]sx?$", r"(^|/)test_[^/]*\.py$",
              r"_test\.(py|go|rb)$", r"_spec\.rb$", r"(^|/)[^/]*Tests?\.(java|kt|cs|swift)$"]
CODE_PATHS = [r"\.(py|js|jsx|ts|tsx|mjs|cjs|mts|cts|go|rb|java|kt|rs|swift|php|cs|vue|svelte)$"]
EXEMPT_PATHS = [r"^\.agent-(brakes|core)/", r"(^|/)(vendor|node_modules|third_party)/"]
GATE_STOPS = ("focus", "skip", "blanket_suppress")  # the kinds the commit gate stops with its default settings
ORDER = ("focus", "skip", "blanket_suppress", "conditional_skip", "named_suppress", "expected_failure", "coverage")
WHAT = {
    "focus": "focuses the tests on one (the others stop running)",
    "skip": "skips a test",
    "conditional_skip": "skips a test under a condition (often a platform check)",
    "blanket_suppress": "silences a check without naming the rule",
    "named_suppress": "silences a named rule of a check",
    "expected_failure": "marks a test as expected to fail",
    "coverage": "leaves code out of the coverage count",
}

COMPILED = {kind: [re.compile(rx, re.M) for rx in rxs] for kind, rxs in KINDS.items()}
TESTS = [re.compile(rx) for rx in TEST_PATHS]
CODE = [re.compile(rx) for rx in CODE_PATHS]
EXEMPT = [re.compile(rx) for rx in EXEMPT_PATHS]
# Every pattern needs one of these words in the text; most edits hold none, and are answered without a pattern run.
HINT = re.compile(r"only|skip|Skip|\bf(?:it|describe|context)\b|\bx(?:it|describe|test|context|specify)\b|focus|"
                  r"Disabled|Ignore|ignore|fixme|nocheck|noqa|disable|nolint|expect-error|xfail|expectedFailure|"
                  r"failing|pending|no\s*cover")


def project_path(file_path, cwd):
    """The path as the gate would see it: with forward slashes and, when the file lies in the session's folder,
    relative to it (a folder named `test` above the project must not make every file a test file)."""
    path = str(file_path or "").replace("\\", "/")
    base = str(cwd or "").replace("\\", "/").rstrip("/")
    if base and path.startswith(base + "/"):
        path = path[len(base) + 1:]
    return path


def file_kind(path):
    """`test`, `code` or None (not a code file, or a folder the gate leaves alone)."""
    if any(rx.search(path) for rx in EXEMPT) or not any(rx.search(path) for rx in CODE):
        return None
    return "test" if any(rx.search(path) for rx in TESTS) else "code"


def count(kind, text):
    return sum(len(rx.findall(text)) for rx in COMPILED[kind])


def added_kinds(kind_of_file, pairs):
    """The kinds of shortcut that the new texts hold more of than the old ones. `pairs` is a list of (old text,
    new text): one pair for an Edit, several for a MultiEdit, an empty old text for a Write. The counts are summed
    over the pairs first, so a mark moved from one place of the file to another is not a change."""
    if not kind_of_file:
        return []
    new_all = "\n".join(new for _, new in pairs)
    if not HINT.search(new_all):
        return []
    old_all = "\n".join(old for old, _ in pairs)
    found = []
    for kind in ORDER:
        if kind in TEST_ONLY and kind_of_file != "test":
            continue
        if count(kind, new_all) > count(kind, old_all):
            found.append(kind)
    return found


def first_line(kind, pairs):
    """One line of the new text that holds a mark of this kind, for `--show-commands`."""
    for _, new in pairs:
        for line in new.splitlines():
            if count(kind, line):
                return line.strip()
    return ""


def pairs_of(tool, tool_input):
    """(file path, [(old text, new text)], previous text known) for a call that changes a file, else None."""
    path = tool_input.get("file_path")
    if not isinstance(path, str):
        return None
    if tool == "Edit":
        old, new = tool_input.get("old_string"), tool_input.get("new_string")
        if isinstance(old, str) and isinstance(new, str):
            return path, [(old, new)], True
    elif tool == "MultiEdit":
        edits = tool_input.get("edits")
        if isinstance(edits, list):
            pairs = [(e.get("old_string"), e.get("new_string")) for e in edits if isinstance(e, dict)]
            pairs = [(old, new) for old, new in pairs if isinstance(old, str) and isinstance(new, str)]
            if pairs:
                return path, pairs, True
    elif tool == "Write":
        content = tool_input.get("content")
        if isinstance(content, str):
            return path, [("", content)], False
    return None


def inspect(tool, tool_input, cwd):
    """None if the call changes no code file, else (`test` or `code`, previous text known, kinds added, pairs)."""
    found = pairs_of(tool, tool_input)
    if not found:
        return None
    path, pairs, known = found
    kind_of_file = file_kind(project_path(path, cwd))
    if not kind_of_file:
        return None
    return kind_of_file, known, added_kinds(kind_of_file, pairs), pairs


if __name__ == "__main__":
    print(__doc__)
