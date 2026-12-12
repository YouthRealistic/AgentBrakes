"""Helpers for file names that come from git: reading them back and printing them safely. Standard library only."""
import re

_ESCAPES = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11, '"': 34, "\\": 92}
_TOKEN = re.compile(r'\\([0-7]{3}|[ntrabfv"\\])|(.)', re.S)


def unquote_git(name):
    """A path as `git diff` writes it: C-quoted (`"b/\\320\\277.js"`) when it holds non-ASCII letters, tabs, newlines or quotes."""
    if not (len(name) >= 2 and name.startswith('"') and name.endswith('"')):
        return name
    data = bytearray()
    for match in _TOKEN.finditer(name[1:-1]):
        code, char = match.groups()
        if char is not None:
            data += char.encode("utf-8")
        elif code.isdigit():
            data.append(int(code, 8) & 255)
        else:
            data.append(_ESCAPES[code])
    return data.decode("utf-8", "replace")


def plain(name):
    """A name safe to print in a log: control characters (a newline in a file name) become a question mark, so a name
    can never start a line of its own (a CI log reads lines that begin with `::` as commands)."""
    return "".join(c if c.isprintable() else "?" for c in name)
