"""MCP tool calls. Claude Code names them `mcp__<server>__<tool>`; the arguments can be any JSON. Every decision here is
`ask`, never `deny`: the guard does not know the server, so a person decides. Three readings:

  - destructive SQL in any string argument (`AG-MCP-SQL-DESTRUCTIVE`), read per statement from its start, so a
    sentence that only mentions "drop table" passes;
  - a tool whose name says it destroys or publishes (`AG-MCP-IRREVERSIBLE`): delete, drop, destroy, remove, purge, wipe,
    truncate, reset, archive, publish. A name that starts with a reading verb (get, list, search ...) passes, and so do
    routine tools such as `merge_pull_request` and `push_files`, which carry no such word;
  - a path argument that names a secret file (`AG-SECRET-READ`), and, for a tool that writes, one that names a protected
    path (`AG-MCP-PROTECTED-WRITE`).

SQL is looked for in every string of the call, however deep, in one pass; past two million characters the rest is only
searched for the SQL words. Paths are taken from the first 300 strings, six levels deep. A path argument past that or longer than 1000
characters is not read, and the call is asked about. Standard library only.
"""
import re

from guard_files import classify_read, classify_write_path
from guard_parse import gpath

MAX_DEPTH = 6
MAX_STRINGS = 300
MAX_TOTAL = 2000000       # characters of one call that are read statement by statement
MAX_PATH = 1000

READ_VERBS = {"get", "list", "search", "read", "find", "fetch", "describe", "show", "view", "query", "check", "lookup",
              "count", "is", "has", "preview", "inspect", "download", "browse", "explain", "analyze", "validate",
              "retrieve", "select", "status", "info", "resolve", "compare", "diff", "export", "ls", "cat"}
DESTRUCTIVE_WORDS = {"delete", "drop", "destroy", "remove", "purge", "wipe", "truncate", "reset", "archive", "publish"}
# Routine uses of a destructive word, found in the history of a real machine: archiving a session, thread or message
# hides it and it can be brought back; removing a background or a label from a picture or a ticket loses nothing.
ROUTINE_OBJECTS = {"archive": {"session", "sessions", "thread", "threads", "message", "messages", "email", "emails",
                               "conversation", "conversations", "chat", "chats", "notification", "notifications"},
                   "remove": {"background", "backgrounds", "label", "labels", "tag", "tags", "watermark", "noise"}}
WRITE_WORDS = {"write", "edit", "create", "move", "rename", "delete", "remove", "copy", "save", "append", "replace",
               "patch", "update", "overwrite", "put", "upload", "insert", "apply", "set"}
PATH_KEYS = {"path", "paths", "file", "files", "file_path", "filepath", "filename", "file_name", "source", "destination",
             "src", "dest", "target", "uri", "directory", "dir", "folder", "from", "to", "old_path", "new_path"}

SQL_OBJECT = (r"(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|MATERIALIZED|COLUMN|CONSTRAINT|TRIGGER|FUNCTION|POLICY|ROLE|USER|SEQUENCE|TYPE|"
              r"EXTENSION|PUBLICATION|PROCEDURE|DOMAIN|OWNED|TABLESPACE|KEYSPACE|COLLECTION|AGGREGATE|OPERATOR|COLLATION|"
              r"SYNONYM|PACKAGE|SUBSCRIPTION|STATISTICS|SERVER|FOREIGN|TEMPORARY|EXTERNAL|WAREHOUSE|STAGE|MEASUREMENT)")
SQL_NAME = r"[\"`\[\]\w.]+"
SQL_DROP = re.compile(r"^\(?\s*DROP\s+%s\b" % SQL_OBJECT, re.I)
# DROP of an object the list above does not name: a statement when one to three words are followed by IF EXISTS;
# without it a word after DROP is read as prose ("drop the rest"), and the list above is what is asked about.
SQL_DROP_ANY = re.compile(r"^\(?\s*DROP(?:\s+\w+){1,3}\s+IF\s+EXISTS\b", re.I)
SQL_TRUNCATE = re.compile(r"^\(?\s*TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?%s\s*(?:,|$|CASCADE\b|RESTART\b|CONTINUE\b)" % SQL_NAME, re.I)
# DELETE FROM a table, with an optional alias (`AS x` or a bare `x`), then the end or a clause that is not WHERE.
SQL_DELETE = re.compile(r"^\(?\s*DELETE\s+FROM\s+(?:ONLY\s+)?%s(?:\s+(?:AS\s+)?(?!WHERE\b)\w+)?\s*"
                        r"(?:$|USING\b|RETURNING\b|LIMIT\b|ORDER\s+BY\b|OUTPUT\b)" % SQL_NAME, re.I)
# A statement that opens with WITH: its parts are read apart (see with_parts).
SQL_WITH = re.compile(r"^\(?\s*WITH\b", re.I)
MAX_WITH_PARTS = 64
SQL_RUNS = re.compile(r"(?:DELETE|DROP|TRUNCATE)\b", re.I)
SQL_RUNS_ANYWHERE = re.compile(r"\b(?:DELETE|DROP|TRUNCATE)\b", re.I)
SQL_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_][A-Za-z_0-9]*)?\$")
SQL_RUNS_AFTER_BRACKET = re.compile(r"\s*((?:DELETE|DROP|TRUNCATE)\b)", re.I)
SQL_ALTER_DROP = re.compile(r"^\(?\s*ALTER\s+(?:TABLE|DATABASE|SCHEMA)\b.*\bDROP\b", re.I | re.S)
SQL_WORDS = re.compile(r"\b(?:drop|truncate)\s+\w|\bdelete\s+from\b|\balter\s+(?:table|database|schema)\b", re.I)
SQL_HINT = re.compile(r"drop|truncate|delete", re.I)


def strip_comments(text, mysql=False):
    """The text without `-- ...` and `/* ... */` comments, read left to right: whichever mark comes first opens the
    comment, as a database reads it. A `/*` that is never closed is kept as text. Each mark is looked for again only
    when the reading has passed it, so the cost is the length of the text."""
    out, at = [], 0
    block = line = -2
    runs = False
    while True:
        if block != -1 and block < at:
            block = text.find("/*", at)
        if line != -1 and line < at:
            line = text.find("--", at)
        if block == -1 and line == -1:
            break
        if line != -1 and (block == -1 or line < block):
            out.append(text[at:line])
            end = text.find("\n", line)
            if end < 0:
                return " ".join(out)
            at = end
        elif mysql and text.startswith(("/*!", "/*M!"), block):
            # MySQL and MariaDB RUN what is inside `/*! ... */` and `/*!50000 ... */`: only the mark is taken out
            out.append(text[at:block])
            at = block + (4 if text.startswith("/*M!", block) else 3)
            while at < len(text) and text[at].isdigit():
                at += 1
            runs = True
        else:
            end = text.find("*/", block + 2)
            if end < 0:
                break  # never closed: a database would refuse it; the rest is kept and read
            out.append(text[at:block])
            at = end + 2
    out.append(text[at:])
    return " ".join(out).replace("*/", " ") if runs else " ".join(out)


def with_parts(statement):
    """(start, end) of the parts of a `WITH ...` statement that can change data, each to be read on its own: what follows
    a DELETE, DROP or TRUNCATE word outside all brackets (the statement that runs after the WITH parts: a WHERE inside
    them does not limit it), and what follows such a word right after an opening bracket, up to its closing one
    (PostgreSQL runs `WITH d AS (DELETE FROM t RETURNING *) SELECT ...`). Text in quotes ('...', "...", `...`,
    $tag$...$tag$) is skipped while brackets are counted. When the brackets or quotes do not add up, every such word
    anywhere is a part up to the end: a reading the guard is unsure of is asked about rather than passed."""
    opened, at, size, balanced = [], 0, len(statement), True
    while at < size:
        char = statement[at]
        if char in "'\"`":
            end = statement.find(char, at + 1)
            while end != -1 and char == "'" and statement.startswith("''", end):
                end = statement.find(char, end + 2)  # '' inside a quoted text is a quote
            if end == -1 or "\\" in statement[at:end]:
                balanced = False  # MySQL reads \' as a quote inside the text, PostgreSQL does not: unsure, so asked
                break
            at = end + 1
            continue
        if char == "$" and not (at and (statement[at - 1].isalnum() or statement[at - 1] in "_$")):
            tag = SQL_DOLLAR_TAG.match(statement, at)  # `a$$b` is a name, not a quoted text
            if tag:
                end = statement.find(tag.group(0), tag.end())
                if end == -1:
                    balanced = False
                    break
                at = end + len(tag.group(0))
                continue
        if char == "(":
            word = SQL_RUNS_AFTER_BRACKET.match(statement, at + 1)
            opened.append(word.start(1) if word else -1)
        elif char == ")":
            if not opened:
                balanced = False
                break
            start = opened.pop()
            if start >= 0:
                yield start, at
        elif not opened and char in "dDtT" and SQL_RUNS.match(statement, at) \
                and (at == 0 or not (statement[at - 1].isalnum() or statement[at - 1] == "_")):
            yield at, size  # a statement that runs after the WITH parts (every such word: a quoted name may come first)
        at += 1
    if opened or not balanced:
        for word in SQL_RUNS_ANYWHERE.finditer(statement):
            yield word.start(), size


def stops(statement, with_delete=True):
    statement = statement.strip()
    if SQL_WITH.match(statement):
        for count, (start, end) in enumerate(with_parts(statement)):
            if count >= MAX_WITH_PARTS:
                return True  # dozens of data-changing parts in one WITH: not read one by one, asked about
            if stops(statement[start:end], with_delete):
                return True
        return False
    if SQL_DROP.match(statement) or SQL_DROP_ANY.match(statement) or SQL_TRUNCATE.match(statement) or SQL_ALTER_DROP.match(statement):
        return True
    return bool(with_delete and SQL_DELETE.match(statement) and not re.search(r"\bWHERE\b", statement, re.I))


def destructive_statement(text):
    """True when one of the statements of the text is DROP, TRUNCATE, DELETE with no WHERE, or ALTER ... DROP.

    The guard is not a database, and a comment mark inside a quoted text or a comment inside a comment can make the
    two read a query differently. So a text with a comment mark is read twice: with its comments taken out, and as it
    is: line by line, and for DELETE statement by statement (its WHERE is often on the next line)."""
    if not SQL_HINT.search(text):
        return False
    text = text.replace("\r", "\n")
    if any(stops(statement) for statement in strip_comments(text).split(";")):
        return True
    if "/*!" in text or "/*M!" in text:  # MySQL runs what is inside, other databases skip it: both readings count
        if any(stops(statement) for statement in strip_comments(text, mysql=True).split(";")):
            return True
    if "--" in text or "/*" in text or "#" in text:
        if any(stops(piece, False) for piece in re.split(r"[;\n]|\*/", text)):
            return True
        return any(stops(piece) for piece in re.split(r";|\*/", text))  # DELETE: the statement as written, WHERE and all
    return False


def all_texts(value):
    """Every string of any JSON value, keys too, however deep: a loop, not a recursion."""
    todo = [value]
    while todo:
        item = todo.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            todo.extend(k for k in item.keys() if isinstance(k, str))
            todo.extend(item.values())
        elif isinstance(item, (list, tuple)):
            todo.extend(item)


def destructive_sql(tool_input):
    """'' or what was found. Every string is read statement by statement up to MAX_TOTAL characters for one call; what
    is past that is only searched for the SQL words, which is wider (a sentence with "drop it" is then asked about)."""
    read = 0
    for text in all_texts(tool_input):
        read += len(text)
        if read <= MAX_TOTAL:
            if destructive_statement(text):
                return "destructive SQL in an argument"
        elif SQL_WORDS.search(text):
            return "the arguments are too large to read in full and they hold SQL words"
    return ""


def strings_of(value, depth=0, found=None, key="", cut=None):
    """(key, text) for the strings inside any JSON value, to the limits above: this is what the path arguments are
    taken from. A key is the nearest name above the text. `cut`, a list, gets True when something was left unread."""
    found = [] if found is None else found
    if len(found) >= MAX_STRINGS or depth > MAX_DEPTH:
        if cut is not None and (isinstance(value, str) or value):
            cut.append(True)
        return found
    if isinstance(value, str):
        found.append((key, value[:MAX_PATH + 1]))
    elif isinstance(value, dict):
        for name, item in value.items():
            strings_of(item, depth + 1, found, name if isinstance(name, str) else key, cut)
    elif isinstance(value, (list, tuple)):
        for item in value:
            strings_of(item, depth + 1, found, key, cut)
    return found


def tool_words(name):
    """The words of the tool part of `mcp__server__tool_name` (camelCase and dashes split too), lower case."""
    parts = name.split("__", 2)
    tool = parts[2] if len(parts) == 3 else parts[-1]
    tool = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", tool).lower()
    return [w for w in re.split(r"[^a-z0-9]+", tool) if w]


def irreversible_word(words):
    """The word that makes the tool's name destructive, or ''. A name that starts with a reading verb passes."""
    if not words or words[0] in READ_VERBS:
        return ""
    for word in words:
        if word in DESTRUCTIVE_WORDS and not (ROUTINE_OBJECTS.get(word, set()) & set(words)):
            return word
    return ""


CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def file_url_path(text, cut_query=True):
    """The path of a `file://` address, as the program that opens it reads it: percent codes decoded (`%2Eenv` is
    `.env`), a query or a fragment cut off (with `cut_query`), the host `localhost` dropped, another host kept as a
    network path (`//host/share/...`), and a drive letter read as a drive: `file:///C:/folder`, `file:///C|/folder`,
    and `file://C:/folder` or `file://C:\\folder` with the drive where the host goes."""
    from urllib.parse import unquote
    rest = re.split(r"[?#]", text[7:], 1)[0] if cut_query else text[7:]
    decoded = unquote(rest)
    if re.match(r"[A-Za-z](?::|\|)(?:[\\/]|$)", decoded):
        return decoded[0] + ":" + decoded[2:]  # file://C:/x, file://C:\\x, file://C%3A/x
    host, slash, path = rest.partition("/")
    path = unquote(slash + path)
    host = unquote(host)
    if host and host.lower() != "localhost":
        return "//" + host + path
    if re.match(r"/[A-Za-z]:[\\/]", path) or re.match(r"/[A-Za-z]\|[\\/]", path):
        path = path[1] + ":" + path[3:] if path[2] == "|" else path[1:]  # file:///C|/x is an old spelling of C:/x
    return path


def path_keys_count(value, budget=200000):
    """How many string values under a path-like key the whole value holds: a loop, not a recursion, and at most
    `budget` items are looked at (past that, the answer is infinity: the rest is unknown)."""
    todo, count, seen = [("", value)], 0, 0
    while todo:
        seen += 1
        if seen > budget:
            return float("inf")  # the rest is unknown: counted as an unread path, so the call is asked about
        key, item = todo.pop()
        if isinstance(item, str):
            count += is_path_key(key)
        elif isinstance(item, dict):
            todo.extend((k if isinstance(k, str) else key, v) for k, v in item.items())
        elif isinstance(item, (list, tuple)):
            todo.extend((key, v) for v in item)
    return count


def is_path_key(key):
    low = key.lower()
    return low in PATH_KEYS or low.endswith(("_path", "path", "_file", "filename"))


def path_values(strings):
    for key, text in strings:
        if is_path_key(key):
            if text.lower().startswith("file://"):
                if "?" in text or "#" in text:
                    # `?` and `#` may also be part of a real file name: the address is read both ways
                    whole = file_url_path(text, cut_query=False)
                    if whole and len(whole) <= MAX_PATH and not CONTROL.search(whole):
                        yield whole
                text = file_url_path(text)
                if CONTROL.search(text):
                    # decoded control characters (`%0A`, `%00`): read the name with them taken out and cut at a NUL,
                    # as C programs read it, instead of skipping the address
                    for variant in (CONTROL.sub("", text), text.split("\0")[0]):
                        if variant and len(variant) <= MAX_PATH:
                            yield variant
                    continue
            if text and len(text) <= MAX_PATH and "\n" not in text and "\0" not in text:
                yield text


def check_mcp(g, tool, tool_input):
    """Findings for one MCP call. `g` is the guard; the findings are added to it."""
    words = tool_words(tool)
    sql = destructive_sql(tool_input)
    if sql:
        g.add("AG-MCP-SQL-DESTRUCTIVE", "%s: %s" % (tool[:60], sql))
    cut = []
    strings = strings_of(tool_input, cut=cut)
    word = irreversible_word(words)
    if word:
        g.add("AG-MCP-IRREVERSIBLE", "%s: the name says \"%s\"" % (tool[:60], word))
    writes = bool(WRITE_WORDS & set(words))
    too_long = [key for key, text in strings if is_path_key(key) and len(text) > MAX_PATH]
    if too_long:
        g.add("AG-MCP-PROTECTED-WRITE" if writes else "AG-SECRET-READ",
              "%s: the path in \"%s\" is longer than %d characters and was not read" % (tool[:40], too_long[0][:40], MAX_PATH))
    elif cut and path_keys_count(tool_input) > sum(1 for key, _ in strings if is_path_key(key)):
        g.add("AG-MCP-PROTECTED-WRITE" if writes else "AG-SECRET-READ", "%s: a path argument lies past %d texts or %d levels and was not read"
              % (tool[:40], MAX_STRINGS, MAX_DEPTH))
    for text in path_values(strings):
        path = g.resolve(text, g.cwd) if re.match(r"[~/\\.\w$%-]", text) else None
        if path is None:
            continue
        if classify_read(g, text, g.cwd):
            g.add("AG-SECRET-READ", "%s: %s" % (tool[:40], gpath.basename(path)))
        if writes:
            for rule, detail in classify_write_path(g, path):
                g.add("AG-MCP-PROTECTED-WRITE", "%s: %s (%s)" % (tool[:40], detail, rule))
