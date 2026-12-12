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


def code_kind(name):
    for kind in ("python", "node", "ruby", "perl"):
        if name.startswith(kind):
            return kind
    return name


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


# `perl -pi -e 's/old/new/'`: a pure substitution, without the `e` flag that would run its right side as code.
PERL_SUBSTITUTION = re.compile(r"\s*s([^\w\s])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1([a-z]*)\s*;?\s*", re.S)
PERL_RUNS_IN_TEXT = re.compile(r"\(\?\??\{|@\{\[|\$\{")  # `(?{ code })` in a pattern, `@{[ code ]}`, `${\ code}`
def deletes(name, code):
    """The script deletes something. Only a Python script that plainly reads and writes text can carry a delete word
    in its text without deleting (a script that pastes a block containing a delete call into a file): its syntax tree
    is read, and every call in it must be one of a short list of plain text and file calls (PLAIN_CALLS), every import
    one of PLAIN_MODULES. Anything else (a call that could run a string, a name looked up at run time, a call on a
    computed value, code that cannot be parsed, any other language) counts as deleting when a delete word appears
    anywhere. A `perl -pi -e 's/old/new/'` without the `e` flag edits text."""
    if not CODE_DELETE.search(code):
        return False
    kind = code_kind(name)
    if kind == "perl":
        found = PERL_SUBSTITUTION.fullmatch(code)
        return not (found and "e" not in found.group(2) and not PERL_RUNS_IN_TEXT.search(code))
    if kind != "python":
        return True
    outside = python_outside_strings(code)
    if outside is None or CODE_DELETE.search(outside):
        return True
    return not python_plain_io(code)


# Calls that only handle text, names and files without running anything or deleting. No delete or run call is here
# (system, exec, eval, a bare compile, getattr, __import__ ...), nor `remove`, a name list and os share.
PLAIN_CALLS = frozenset("""
open read write readline readlines writelines close flush seek tell replace sub subn split rsplit splitlines join
strip rstrip lstrip startswith endswith find rfind index rindex count encode decode format format_map upper lower
title capitalize casefold swapcase partition rpartition ljust rjust center zfill expandtabs isdigit isalpha isalnum
isspace isupper islower print len str int float bool bytes list dict set frozenset tuple sorted reversed enumerate
range zip min max sum abs round any all isinstance repr hex chr ord exists isfile isdir is_file is_dir abspath dirname
basename normpath relpath splitext expanduser resolve read_text write_text read_bytes write_bytes Path PurePath
dumps loads dump load get setdefault items keys values append extend insert pop update add copy search match fullmatch
findall finditer escape group groups groupdict span start end glob iglob listdir walk getcwd getenv mkdir makedirs
dedent indent fill wrap Counter defaultdict OrderedDict namedtuple deque unified_diff ndiff chain exit most_common
""".split())
PLAIN_ATTRIBUTE_CALLS = frozenset(["compile"])  # re.compile; a bare compile() makes code
# Attributes read as values, not called: `p.name`, `sys.argv`, `os.path`.
PLAIN_ATTRIBUTES = frozenset("""
path argv stdin stdout stderr environ sep linesep pathsep curdir name stem suffix suffixes parent parents parts
lastindex string pos endpos pattern flags IGNORECASE MULTILINE DOTALL VERBOSE ASCII I M S X A
""".split())
PLAIN_MODULES = frozenset("re sys json io os pathlib textwrap glob collections itertools difflib string".split())
# Names never to be touched, called or not: passed by reference (`sorted(x, key=eval)`) they run code too.
UNSAFE_NAMES = frozenset("""
eval exec compile getattr setattr delattr globals locals vars breakpoint input help memoryview classmethod
staticmethod property super type object
""".split())
# Text that names a way to run something, searched in the code outside strings as a second layer.
RUN_WORDS = re.compile(r"system|popen|subprocess|spawn|exec|eval|getattr|import_module|importlib|pickle|marshal|"
                       r"shelve|cprofile|profile|timeit|runpy|code\.|interact|pty|ctypes|builtins", re.I)


def local_functions(tree):
    """The names of the plain functions a script defines at its top and may call: set(), or None when the script defines
    one in a way that could hide a call. The body of each is walked by the same list as the rest of the script, so a
    local function can only do what the script could do inline. Refused (None): a name that is also a plain call or an
    unsafe name (`def print`, `def open`, `def eval`), a name defined twice or bound again by an assignment, an
    argument with a default value (it runs when the function is defined), a lambda anywhere (a call through it is
    not seen as a call of a name), and an async function."""
    import ast
    names = []
    if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and (n.name in PLAIN_CALLS or n.name in UNSAFE_NAMES)
           for n in ast.walk(tree)):
        return None  # a function or class that takes the name of a plain call, at any depth
    for node in tree.body:
        if isinstance(node, ast.AsyncFunctionDef):
            return None
        if isinstance(node, ast.FunctionDef):
            if node.name in PLAIN_CALLS or node.name in UNSAFE_NAMES or node.name.startswith("__") or node.name in names:
                return None
            args = node.args
            if args.defaults or any(d is not None for d in args.kw_defaults):
                return None
            names.append(node.name)
    if not names:
        return set()
    match_types = tuple(t for t in (getattr(ast, "Match", None),) if t)
    defined = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Lambda):
            return None
        if match_types and isinstance(node, match_types):
            return None  # a `case` pattern binds names without an ast.Name node
        if isinstance(node, ast.ExceptHandler) and node.name in names:
            return None
        if isinstance(node, ast.alias) and (node.asname in names or node.name.split(".")[0] in names):
            return None
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in names:
            defined += 1
            if defined > len(names):
                return None  # the same name defined again deeper in the script
        if isinstance(node, ast.Name) and node.id in names and not isinstance(node.ctx, ast.Load):
            return None
        if isinstance(node, ast.arg) and node.arg in names:
            return None
        if isinstance(node, (ast.Global, ast.Nonlocal)) and any(n in names for n in node.names):
            return None
    return set(names)


def quiet_parse(code):
    """The syntax tree of someone else's Python code, or None. Warnings about that code (an invalid escape such as
    `"\\d"` is a SyntaxWarning in newer Python) are not printed: they belong to the script, not to the guard, and
    `-W error` must not turn them into a refusal to read."""
    import ast
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def python_plain_io(code):
    """Does this Python code only read and write text? Every call must be a plain one (PLAIN_CALLS), every attribute
    read a plain one, every import a plain module under its own name, and no plain name may be bound to anything
    else (`from os import system as print`, `def print`, `print = ...`): see `deletes`."""
    import ast
    tree = quiet_parse(code)
    if tree is None:
        return False
    outside = python_outside_strings(code)
    if outside is None or RUN_WORDS.search(outside):
        return False
    allowed_attributes = PLAIN_CALLS | PLAIN_ATTRIBUTE_CALLS | PLAIN_ATTRIBUTES
    # Imports only at the top, before anything runs: a script that writes `json.py` first and imports json after
    # would run the file it wrote (the script's folder comes first in the module search path).
    first_run = next((n.lineno for n in tree.body if not isinstance(n, (ast.Import, ast.ImportFrom))
                      and not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))), None)
    local = local_functions(tree)
    if local is None:
        return False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)) and first_run is not None and node.lineno > first_run:
            return False
        if isinstance(node, ast.Attribute) and node.attr == "path" and isinstance(node.value, ast.Name) \
                and node.value.id == "sys":
            return False  # the module search path
        if isinstance(node, ast.Import):
            if any(alias.asname or alias.name.split(".")[0] not in PLAIN_MODULES for alias in node.names):
                return False
        elif isinstance(node, ast.ImportFrom):
            if node.level or (node.module or "").split(".")[0] not in PLAIN_MODULES:
                return False
            if any(alias.asname or alias.name not in allowed_attributes for alias in node.names):
                return False  # `from os import system`, or a plain name given to something else
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.decorator_list:
                return False  # a decorator is a call (a body under a plain name is walked like the rest)
            if isinstance(node, ast.ClassDef) and (node.bases or node.keywords):
                return False  # a base or a metaclass can run code
        elif isinstance(node, ast.arg) and node.arg in PLAIN_CALLS:
            return False
        elif isinstance(node, ast.ExceptHandler) and node.name in PLAIN_CALLS:
            return False
        elif isinstance(node, ast.Call):
            if not isinstance(node.func, (ast.Name, ast.Attribute)):
                return False  # a call on a computed value (`x[0]()`, `f()()`)
            if isinstance(node.func, ast.Name) and node.func.id not in PLAIN_CALLS and node.func.id not in local:
                return False  # a function the script defines itself is allowed (see `local_functions`)
        elif isinstance(node, ast.Name):
            if node.id.startswith("__") or node.id in UNSAFE_NAMES:
                return False
            if not isinstance(node.ctx, ast.Load) and node.id in PLAIN_CALLS:
                return False  # `print = os.system`, `for print in ...`, `(print := ...)`
        elif isinstance(node, ast.Attribute):
            if node.attr not in allowed_attributes:
                return False  # `os.system` called or passed (`key=os.system`), `x.__class__`
    return True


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
