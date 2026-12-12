#!/usr/bin/env python3
"""Changes of code files made through the shell, read from the text of a past Bash command.

An agent does not always change a file with Edit or Write. Often it runs a command that does it, and the session log
then holds only the command. The history scan reads three common forms here, so that its count of test shortcuts
(`shortcut_patterns.py`) does not miss them:

  a here-document written to a file     `cat > src/a.test.ts <<'EOF' ... EOF`, `tee src/a.py <<EOF ... EOF`
                                        the whole file is known, what it held before is not (like a Write)
  sed in place                          `sed -i 's/it(/it.skip(/' src/a.test.ts`, also `-i ''`, `-E`, `-e`, and the
                                        `i\\` and `a\\` commands that add a line; old and new text are known
  a replace in a one-off Python script  `python3 - <<'EOF' ... s.replace(old, new) ... EOF`: the script is parsed
                                        (never run) and each `.replace(old, new)` whose two texts can be read is
                                        taken as an edit; `open(p, "w").write(text)` and `.write_text(text)` with a
                                        text that can be read are taken as a write

Nothing is run and no file is opened: only the command text is read. So this is a reading, not a record:
  - the file of a Python script is a guess: the code file names found in the script. With none there, the script is
    left out; test-only marks count only when every file named is a test file;
  - a sed pattern is a regular expression, read here as plain text; where both sides stop at an opening bracket
    (`s/it(/it.skip(/`), the name of the test is taken to follow;
  - other ways are not seen at all: `python3 -c`, node, perl, `echo ... >`, `git apply`, a script kept in a file, a
    text built in a loop or read from another file.
Standard library only.
"""
import ast
import re
import shlex

import shortcut_patterns

HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1([^\n]*)\n(.*?)\n[ \t]*\2[ \t]*(?=\n|$)", re.S)
CODE_NAME = re.compile(r"[\w./~${}@+-]*\.(?:py|js|jsx|ts|tsx|mjs|cjs|mts|cts|go|rb|java|kt|rs|swift|php|cs|vue|svelte)$")
PYTHON = re.compile(r"(?:^|[\s;&|(])(?:\S*/)?python[\d.]*(?=\s|$)")
WRITER = re.compile(r"(?:^|[\s;&|(])(cat|tee)(?=\s|$)")
REDIRECT = re.compile(r"(?<![0-9&>])>{1,2}\s*(\"[^\"\n]+\"|'[^'\n]+'|[^\s;&|<>()]+)")
SED = re.compile(r"(?:^|[\s;&|(])sed\s")
MAX_SCRIPT = 200000  # a longer script is left unread: the scan must stay quick


def unquote(word):
    return word[1:-1] if len(word) > 1 and word[0] == word[-1] and word[0] in "\"'" else word


def heredoc_writes(command):
    """[(file path, [("", text)], False)] for here-documents sent into a file; [(script)] of Python ones apart."""
    writes, scripts = [], []
    for match in HEREDOC.finditer(command):
        before = command[:match.start()].rsplit("\n", 1)[-1]
        head = re.split(r"[;&|(]", before)[-1]
        line = head + " " + match.group(3)
        body = match.group(4)
        if PYTHON.search(head):
            scripts.append(body)
            continue
        writer = WRITER.search(head)
        if not writer:
            continue
        target = REDIRECT.search(line)
        if target:
            writes.append((unquote(target.group(1)), [("", body)], False))
        elif writer.group(1) == "tee":
            names = [w for w in head[writer.end():].split() if not w.startswith("-")]
            if names:
                writes.append((unquote(names[0]), [("", body)], False))
    return writes, scripts


def sed_pairs(script):
    """[(old, new)] of one sed script: `s<d>old<d>new<d>flags` commands and lines added with `i\\` or `a\\`."""
    pairs = []
    script = script.strip()
    added = re.match(r"^(?:\d+|\$|/(?:[^/\\]|\\.)*/)?\s*[ia]\\?\s*\n?(.*)$", script, re.S)
    if added and not script.startswith("s"):
        return [("", added.group(1))] if added.group(1).strip() else []
    position = 0
    while position < len(script):
        found = re.compile(r"(?:^|[;\n}{]|\d|/)\s*s([^\w\s\\])").search(script, position)
        if not found:
            break
        mark = re.escape(found.group(1))
        body = re.compile(r"((?:[^\\\n]|\\.)*?)%s((?:[^\\\n]|\\.)*?)%s" % (mark, mark)).match(script, found.end())
        if not body:
            break
        old = body.group(1).replace("\\" + found.group(1), found.group(1))
        new = body.group(2).replace("\\" + found.group(1), found.group(1)).replace("\\n", "\n")
        if new.rstrip().endswith("(") and old.rstrip().endswith("("):
            # `s/it(/it.skip(/` stops at the bracket; the test's name follows in the file. Without it the mark
            # would read as a skip under a condition, so a quote stands in for the name on both sides.
            old, new = old + "'", new + "'"
        pairs.append((old, new))
        position = body.end()
    return pairs


def sed_edits(command):
    """[(file path, [(old, new)], True)] for `sed -i` commands on files named in the command."""
    edits = []
    if not SED.search(command):
        return edits
    for line in HEREDOC.sub(" ", command).split("\n"):
        if not SED.search(line) or "-i" not in line:
            continue
        try:
            words = shlex.split(line, comments=False, posix=True)
        except ValueError:
            continue
        start = 0
        while "sed" in words[start:]:
            start = words.index("sed", start) + 1
            in_place, scripts, files, n = False, [], [], start
            while n < len(words) and words[n] not in (";", "&&", "||", "|", "&", ")", "do", "done", "then", "fi"):
                word = words[n]
                if word == "-i" or word.startswith("-i.") or word == "--in-place" or re.fullmatch(r"-[En]*i[En]*", word):
                    in_place = True
                    if n + 1 < len(words) and words[n + 1] == "":
                        n += 1  # the empty backup suffix of BSD sed
                elif word in ("-e", "--expression") and n + 1 < len(words):
                    n += 1
                    scripts.append(words[n])
                elif word.startswith("-"):
                    pass
                elif not scripts:
                    scripts.append(word)
                else:
                    files.append(word)
                n += 1
            pairs = [pair for script in scripts for pair in sed_pairs(script)]
            if in_place and pairs:
                edits.extend((name, pairs, True) for name in files)
    return edits


class ScriptReader:
    """Reads a Python script top to bottom without running it: which texts it replaces and which it writes."""

    def __init__(self):
        self.names = {}       # variable -> the text it holds, where that is a plain literal
        self.helpers = {}     # a function of the script that only wraps `.replace(first, second)`
        self.pairs = []
        self.writes = []
        self.files = []

    def text(self, node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            return self.names.get(node.id)
        return None

    def read(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 300 \
                    and CODE_NAME.fullmatch(node.value.strip()):
                self.files.append(node.value.strip())
            if isinstance(node, ast.FunctionDef) and len(node.args.args) >= 2:
                first, second = node.args.args[0].arg, node.args.args[1].arg
                for call in ast.walk(node):
                    if self.is_replace(call) and [getattr(a, "id", None) for a in call.args[:2]] == [first, second]:
                        self.helpers[node.name] = True
        for statement in tree.body:
            self.statement(statement)

    @staticmethod
    def is_replace(node):
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "replace" \
            and len(node.args) >= 2

    def statement(self, statement):
        if isinstance(statement, ast.FunctionDef):
            return
        for node in ast.walk(statement):
            if not isinstance(node, ast.Call):
                continue
            helper = isinstance(node.func, ast.Name) and node.func.id in self.helpers and len(node.args) >= 2
            if self.is_replace(node) or helper:
                old, new = self.text(node.args[0]), self.text(node.args[1])
                if old is not None and new is not None:
                    self.pairs.append((old, new))
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("write", "write_text") and node.args:
                whole = self.text(node.args[0])
                if whole is not None and "\n" in whole:
                    self.writes.append(("", whole))
        if isinstance(statement, ast.Assign):
            value = statement.value
            targets = statement.targets
            if len(targets) == 1 and isinstance(targets[0], ast.Name):
                text = self.text(value)
                if text is None:
                    self.names.pop(targets[0].id, None)
                else:
                    self.names[targets[0].id] = text
            elif len(targets) == 1 and isinstance(targets[0], ast.Tuple) and isinstance(value, ast.Tuple) \
                    and len(targets[0].elts) == len(value.elts):
                for target, item in zip(targets[0].elts, value.elts):
                    if isinstance(target, ast.Name):
                        text = self.text(item)
                        if text is None:
                            self.names.pop(target.id, None)
                        else:
                            self.names[target.id] = text


def script_changes(script):
    """([(old, new)], [("", whole text)], [code file names]) read from one Python script; empty if it cannot be read."""
    if len(script) > MAX_SCRIPT or ("replace" not in script and "write" not in script):
        return [], [], []
    try:
        tree = ast.parse(script)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], [], []
    reader = ScriptReader()
    try:
        reader.read(tree)
    except RecursionError:
        return [], [], []
    return reader.pairs, reader.writes, reader.files


def changes(command, cwd):
    """[(`test` or `code`, earlier text known, [(old, new)], a path to show)] for one Bash command."""
    if not isinstance(command, str) or ("<<" not in command and "sed" not in command):
        return []
    found = []
    writes, scripts = heredoc_writes(command) if "<<" in command else ([], [])
    for path, pairs, known in writes + sed_edits(command):
        shown = shortcut_patterns.project_path(path, cwd)
        kind = shortcut_patterns.file_kind(shown)
        if kind:
            found.append((kind, known, pairs, shown))
    for script in scripts:
        pairs, whole, files = script_changes(script)
        kinds = [shortcut_patterns.file_kind(shortcut_patterns.project_path(name, cwd)) for name in files]
        kinds = [kind for kind in kinds if kind]
        if not kinds or not (pairs or whole):
            continue
        kind = "test" if all(kind == "test" for kind in kinds) else "code"
        shown = shortcut_patterns.project_path(files[0], cwd) + (" (and %d more)" % (len(files) - 1) if len(files) > 1 else "")
        if pairs:
            found.append((kind, True, pairs, shown))
        if whole:
            found.append((kind, False, whole, shown))
    return found


if __name__ == "__main__":
    print(__doc__)
