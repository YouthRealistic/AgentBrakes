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
searched for the SQL words. Paths are taken from the first 300 strings, six levels deep; what is past that is not read
as a path. Standard library only.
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

SQL_OBJECT = r"(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|MATERIALIZED|COLUMN|CONSTRAINT|TRIGGER|FUNCTION|POLICY|ROLE|USER|SEQUENCE|TYPE|EXTENSION|PUBLICATION)"
SQL_NAME = r"[\"`\[\]\w.]+"
SQL_DROP = re.compile(r"^\(?\s*DROP\s+%s\b" % SQL_OBJECT, re.I)
SQL_TRUNCATE = re.compile(r"^\(?\s*TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?%s\s*(?:,|$|CASCADE\b|RESTART\b|CONTINUE\b)" % SQL_NAME, re.I)
SQL_DELETE = re.compile(r"^\(?\s*DELETE\s+FROM\s+(?:ONLY\s+)?%s\s*(?:$|USING\b|RETURNING\b)" % SQL_NAME, re.I)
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


def stops(statement, with_delete=True):
    statement = statement.strip()
    if SQL_DROP.match(statement) or SQL_TRUNCATE.match(statement) or SQL_ALTER_DROP.match(statement):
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


def strings_of(value, depth=0, found=None, key=""):
    """(key, text) for the strings inside any JSON value, to the limits above: this is what the path arguments are
    taken from. A key is the nearest name above the text."""
    found = [] if found is None else found
    if len(found) >= MAX_STRINGS or depth > MAX_DEPTH:
        return found
    if isinstance(value, str):
        found.append((key, value[:MAX_PATH + 1]))
    elif isinstance(value, dict):
        for name, item in value.items():
            strings_of(item, depth + 1, found, name if isinstance(name, str) else key)
    elif isinstance(value, (list, tuple)):
        for item in value:
            strings_of(item, depth + 1, found, key)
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


def path_values(strings):
    for key, text in strings:
        low = key.lower()
        if low in PATH_KEYS or low.endswith(("_path", "path", "_file", "filename")):
            if text.lower().startswith("file://"):
                text = text[7:]
                if re.match(r"/[A-Za-z]:[\\/]", text):
                    text = text[1:]  # file:///C:/folder is C:/folder
            if text and len(text) <= MAX_PATH and "\n" not in text and "\0" not in text:
                yield text


def check_mcp(g, tool, tool_input):
    """Findings for one MCP call. `g` is the guard; the findings are added to it."""
    words = tool_words(tool)
    sql = destructive_sql(tool_input)
    if sql:
        g.add("AG-MCP-SQL-DESTRUCTIVE", "%s: %s" % (tool[:60], sql))
    strings = strings_of(tool_input)
    word = irreversible_word(words)
    if word:
        g.add("AG-MCP-IRREVERSIBLE", "%s: the name says \"%s\"" % (tool[:60], word))
    writes = bool(WRITE_WORDS & set(words))
    for text in path_values(strings):
        path = g.resolve(text, g.cwd) if re.match(r"[~/\\.\w$%-]", text) else None
        if path is None:
            continue
        if classify_read(g, text, g.cwd):
            g.add("AG-SECRET-READ", "%s: %s" % (tool[:40], gpath.basename(path)))
        if writes:
            for rule, detail in classify_write_path(g, path):
                g.add("AG-MCP-PROTECTED-WRITE", "%s: %s (%s)" % (tool[:40], detail, rule))
