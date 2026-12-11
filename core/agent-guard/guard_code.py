"""Reading the code of a one-line or here-document script: does it delete something, and which paths does it name.

Kept apart from guard_checks.py, which is at the size ceiling. Only the standard library: the hook must start fast.
"""
import re

CODE_DELETE = re.compile(
    r"shutil\.rmtree|\brmtree\b|\bos\.(?:remove|unlink|rmdir|removedirs)\b|\.unlink\(|\.rmdir\(|"
    r"\.(?:rm|rmSync|rmdirSync|unlinkSync)\(|\brimraf\b|\bunlink\b|"
    r"FileUtils\.(?:rm|rm_rf|rm_r|rm_f|remove)|File\.delete|\b[rR][mM](?:\.[eE][xX][eE])?\s+-[A-Za-z]*[rR]|"
    # the name of a delete call as a string, for a call looked up at run time (`fs["rmSync"]`); only names that mean
    # nothing else, so a plain "remove" key stays text
    r"""['"](?:rmSync|rmdirSync|unlinkSync|rmtree|rm_rf|rm_r|removedirs|unlink|rmdir)['"]""")


# Text in quotes: Python's triple quotes first, then plain quotes, then (for JavaScript) template strings.
CODE_STRINGS = re.compile(r"'''.*?'''|\"\"\".*?\"\"\"|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`", re.S)
# A call that hands a string to a shell or back to the language: then a deletion written in that string runs.
SHELL_RUN = re.compile(r"\b(?:system|popen|Popen|subprocess|spawn\w*|exec\w*|eval|check_output|check_call|Open3|qx|"
                       r"child_process|shell_exec|passthru|run_command)\b")
LINE_COMMENT = {"python": re.compile(r"#[^\n]*"), "ruby": re.compile(r"(?<![$?])#(?!\{)[^\n]*"),
                "node": re.compile(r"(?<![:\\])//[^\n]*")}


def code_kind(name):
    for kind in ("python", "node", "ruby", "perl"):
        if name.startswith(kind):
            return kind
    return name


def string_is_text(kind, code, match):
    """The quoted text cannot run anything: no f-string field in Python, no `#{}` in Ruby, no `${}` in a JavaScript
    template or a Perl string, and backticks are text only in JavaScript (in Ruby and Perl they run a command)."""
    text = match.group(0)
    if text.startswith("`"):
        return kind == "node" and "${" not in text
    if kind == "python":
        prefix = code[max(0, match.start() - 2):match.start()].lower()
        return not ("f" in prefix and re.search(r"(?<![a-z_])[rb]?f[rb]?$", prefix) and "{" in text)
    if kind in ("ruby", "perl") and text.startswith('"'):
        return not re.search(r"#\{|\$\{|@\{\[", text)
    return True


def python_outside_strings(code):
    """Python code with its plain strings and comments taken out, read by Python's own tokenizer. An f-string with a
    field stays (its field runs). None when the code cannot be tokenized: the caller then counts it as deleting."""
    import io
    import tokenize
    reader = io.StringIO(code)
    starts, offset = [0], 0
    for line in iter(io.StringIO(code).readline, ""):  # the same lines the tokenizer reads (only "\n" ends one)
        offset += len(line)
        starts.append(offset)
    cuts = []  # (from, to, put in) over the original text, so the rest keeps its spacing (`os.remove`)
    try:
        for tok in tokenize.generate_tokens(reader.readline):
            if tok.type not in (tokenize.COMMENT, tokenize.STRING):
                continue
            prefix = re.match(r"[A-Za-z]*", tok.string).group(0).lower()
            if tok.type == tokenize.STRING and "f" in prefix and "{" in tok.string:
                continue  # an f-string with a field: its field runs
            begin = starts[tok.start[0] - 1] + tok.start[1]
            end = starts[tok.end[0] - 1] + tok.end[1]
            if code[begin:end] != tok.string or begin < (cuts[-1][1] if cuts else 0):
                return None  # the cut would not fall exactly on the token: do not guess, count it as deleting
            cuts.append((begin, end, "" if tok.type == tokenize.COMMENT else "''"))
    except (tokenize.TokenError, IndentationError, SyntaxError, ValueError, IndexError):
        return None
    out, last = [], 0
    for begin, end, put in cuts:
        out.append(code[last:begin] + put)
        last = end
    return "".join(out) + code[last:]


def code_outside_strings(kind, code):
    if kind == "python":
        return python_outside_strings(code)
    out = CODE_STRINGS.sub(lambda m: "''" if string_is_text(kind, code, m) else m.group(0), code)
    comment = LINE_COMMENT.get(kind)
    return comment.sub("", out) if comment else out


# `perl -pi -e 's/old/new/'`: a pure substitution, without the `e` flag that would run its right side as code.
PERL_SUBSTITUTION = re.compile(r"\s*s([^\w\s])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1([a-z]*)\s*;?\s*", re.S)
PERL_RUNS_IN_TEXT = re.compile(r"\(\?\??\{|@\{\[|\$\{")  # `(?{ code })` in a pattern, `@{[ code ]}`, `${\ code}`
# A name looked up at run time: the name of a delete call can then be a string (`getattr(shutil, "rmtree")`,
# `fs["rmSync"]`, `FileUtils.send("rm_rf")`), so a delete word in quotes counts. `['']` is an index by a string that
# was taken out above.
DYNAMIC_CALL = re.compile(r"\bgetattr\b|__import__|\bimportlib\b|\bglobals\b|\blocals\b|\bvars\b|__dict__|__builtins__|"
                          r"methodcaller|attrgetter|\bcompile\b|\[\s*''\s*\]|\bReflect\b|\bFunction\b|globalThis|"
                          r"\bsend\b|public_send|__send__|\bmethod\b|instance_eval|class_eval|const_get|->\s*can\b|"
                          r"&\s*\{|\*\s*\{|\bno\s+strict\b")


def deletes(name, code):
    """The script deletes something: a delete call in its code, not only in text it carries (a script that pastes a
    block containing `rm -rf` or `os.remove` into a file edits that file; it deletes nothing). Text in quotes still
    counts when it can run: handed to a shell or back to the language (`os.system("rm -rf x")`, `exec`), or as the
    name of a call looked up at run time (`getattr`). Code that cannot be read counts as deleting."""
    if not CODE_DELETE.search(code):
        return False
    kind = code_kind(name)
    if kind == "perl":
        found = PERL_SUBSTITUTION.fullmatch(code)
        if found and "e" not in found.group(2) and not PERL_RUNS_IN_TEXT.search(code):
            return False
    outside = code_outside_strings(kind, code)
    if outside is None or CODE_DELETE.search(outside):
        return True
    runs = SHELL_RUN.search(outside) or DYNAMIC_CALL.search(outside) or (
        kind in ("ruby", "perl") and re.search(r"`|%x|\bqx\b", outside))
    return bool(runs)


DELETE_ARGUMENT = re.compile(r"(?:rmtree|remove|unlink|rmdir|removedirs|rm_rf|rm_r|rm_f|rmSync|rmdirSync|unlinkSync|"
                             r"\brm|delete)\(\s*(\\?['\"])(.*?)\1")


def code_literals(code):
    """Quoted text in the code, and quoted text inside that, two levels down (`exec('shutil.rmtree("src")')`,
    `f'{os.remove("a")}'`), with escaped quotes undone at each level."""
    found, todo = [], [code]
    for _ in range(3):
        inner = []
        for text in todo:
            for match in re.finditer(r"""(['"`])(.*?)\1""", text):
                found.append(match.group(2))
                inner.append(match.group(2).replace('\\"', '"').replace("\\'", "'"))
        todo = inner
    return found
