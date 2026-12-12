"""Shell parsing helpers for the agent guard. Standard library only.

These functions turn a command line into words and segments, strip the wrappers that stand in front of a
command (`sudo`, `env`, `timeout`), cut here-documents, and find the git sub-command. They never run anything.
"""
import os
import re
import shlex

# Characters that git/find users escape (`\(`, `\)`, `\;`) are swapped for markers before splitting, so that
# `find . \( -name a \) -delete` is not cut into pieces at the escaped parentheses. Each marker is ONE character from
# the private-use area of Unicode: a longer marker made a run of `\(` three times longer, and the time of splitting a
# long word grows with the square of its length.
ESCAPED = {"(": "\ue001", ")": "\ue002", ";": "\ue003"}
ESCAPED_BACK = {v: k for k, v in ESCAPED.items()}
SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", ";;", "\n"}
SHORT_WITH_VALUE = set("mFCct")  # short `git commit` flags that take a value
SHORT_OPTIONAL_VALUE = set("uS")
WRAPPERS = {"sudo", "env", "command", "nice", "time", "nohup", "exec", "caffeinate", "builtin", "ionice"}
WRAPPER_VALUE_OPTIONS = {"sudo": set("ughpCDRT"), "env": set("uCS"), "nice": set("n"), "ionice": set("cnp"),
                         "exec": set("a")}
SHELLS = ("sh", "bash", "zsh", "dash")
# The folder the installer puts the packages in, and its name in an install made before 1.3.0: both are the guard's own.
INSTALL_FOLDERS = (".agent-brakes", ".agent-core")
ASSIGNMENT = r"[A-Za-z_][A-Za-z0-9_]*=.*"


def fold(path):
    return path.casefold()  # the default disk of a Mac does not tell /A and /a apart


# ---- paths on Windows ---------------------------------------------------------------------------------------
# The guard compares paths as text with forward slashes and a leading slash. On Windows the agent's shell is Git
# Bash, where the same file is `/c/work/app/x`, `C:/work/app/x` or, from a file tool, `C:\work\app\x`. So on Windows
# the guard keeps every path in ONE form, the Git Bash one: `/c/work/app/x`, and the temp folder as `/tmp/...`
# (Git Bash mounts it there). All the text rules then read the same on every system. `gpath` is what the guard
# modules use in place of `os.path`: on other systems it IS `os.path`, so nothing changes there; on Windows it
# works on the guard form and turns a path into the system form only to touch the disk (`to_fs`).
WINDOWS = os.name == "nt"

if not WINDOWS:
    gpath = os.path

    def to_guard(path):
        return path

    def to_fs(path):
        return path

    def share_form(path):
        return path

    def odd_spelling(path):
        return False

    def unplaced(path):
        return False

    def windows_name(text):
        return text
else:
    import posixpath
    import tempfile

    # Other names of this computer in a network path: `\\localhost\C$\x` is `C:\x`.
    _LOCAL_HOSTS = {"localhost", "127.0.0.1", ".", "::1", "--1.ipv6-literal.net",
                    (os.environ.get("COMPUTERNAME") or "localhost").casefold()}
    _SHARE = re.compile(r"^(?P<lead>[\\/]{2}(?:[?.][\\/]UNC[\\/])?)(?P<host>[^\\/]+)(?P<gap>[\\/]+)(?P<drive>[A-Za-z])\$(?=[\\/]|$)",
                        re.I)

    def share_form(path):
        """The drive share of a computer (`\\\\host\\C$\\x`, also behind `\\\\?\\UNC\\`): for this computer the
        drive itself (`C:\\x`); for any other host the same path with the `$` written out, so that it stays a network
        path (which the guard asks about) and is not taken for a shell variable. Called before variables are looked at."""
        found = _SHARE.match(path)
        if not found:
            return path
        rest = path[found.end():]
        if found.group("host").casefold() in _LOCAL_HOSTS:
            return found.group("drive") + ":" + (rest or "/")
        return "//" + found.group("host") + "/" + found.group("drive") + "(drive share)" + rest

    def _drive_form(path):
        """Every spelling of a path on a drive -> `/c/...`: `C:\\x`, `C:/x`, `\\\\?\\C:\\x`, `\\\\.\\C:\\x`, `\\??\\C:\\x`,
        `\\\\?\\UNC\\localhost\\C$\\x`, `\\\\localhost\\C$\\x`, `/cygdrive/c/x`, `/proc/cygdrive/c/x`. A spelling that
        names no drive (`\\\\?\\Volume{...}`, `\\\\?\\GLOBALROOT\\...`, `\\\\server\\share`) is left as a `//...` path."""
        path = share_form(path).replace("\\", "/")
        found = re.match(r"^(?://[?.]|/\?\?)/+(.*)$", path, re.S)
        if found:
            rest = found.group(1)
            if re.match(r"(?i)^UNC(/|$)", rest):
                path = share_form("//" + rest[4:]).replace("\\", "/")
            elif re.match(r"^[A-Za-z]:(?:/|$)", rest):
                path = rest
        found = re.match(r"^/+(?:proc/+)?cygdrive/+([A-Za-z])(?:/+(.*))?$", path, re.S)
        if found:
            path = found.group(1) + ":/" + (found.group(2) or "")
        found = re.match(r"^([A-Za-z]):(?:/|$)", path)
        return "/" + found.group(1).lower() + "/" + path[3:] if found else path

    def odd_spelling(path):
        """True for a spelling Windows reads as ANOTHER file name than the text says, so that no text rule can judge
        it: a path relative to a drive (`C:.git\\config` is `.git\\config` of the folder that drive is in), a name
        with a dot or a space at its end (`.git.` opens `.git`), a data stream (`file::$DATA`, `file:name`)."""
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]+://", path):
            return False  # a web address (`https://host/x`), not a file name: two letters or more before `://`
        path = _drive_form(path)
        if re.match(r"^[A-Za-z]:", path):
            return True  # `C:x`: a drive with no slash after it
        for part in path.split("/"):
            if part in ("", ".", "..") or "{" in part or "}" in part:  # `${NAME:-x}` is a shell variable, not a stream
                continue
            if part.endswith((".", " ")) or ":" in part:
                return True
        return False

    def windows_name(text):
        """A text from inside a script, as Windows opens it when it is used as a file name: every part without the dots
        and spaces at its end and without a data stream (`.env ` is `.env`, `done: ` is `done`, `.git:x` is `.git`).
        Used for the texts of a script, which are mostly not file names at all, so that ordinary words ending in a
        space or holding a colon are not taken for odd spellings. A form with no such plain reading (`C:x`, a network
        or device path, a shell variable) is left as it is and still asked about."""
        if re.match(r"^(?:[A-Za-z]:|[\\/]{2})", text) or "{" in text or "$" in text:
            return text
        parts = re.split(r"([\\/])", text)
        for at in range(0, len(parts), 2):
            part = parts[at]
            if part in ("", ".", ".."):
                continue
            plain = part.split(":", 1)[0].rstrip(". ")
            if not plain:
                return text  # nothing left of the name (`. `, `:x`): left as written, and asked about
            parts[at] = plain
        return "".join(parts)

    def unplaced(path):
        """True for an absolute guard-form path that is neither on a drive (`/c/...`) nor in the temp folder: another
        computer, a volume or device name, or a folder that exists only inside Git Bash (`/usr`, `/etc`). The guard
        cannot say which file on the disk it is, so it asks. Two names stay text on purpose: `/`, which holds every
        drive in that shell (deleting it is stopped, which is stricter than asking), and `/dev/...`, the devices."""
        if not path.startswith("/"):
            return False
        if path == "/" or path == "/dev" or path.startswith("/dev/"):
            return False
        return not (re.match(r"^/[A-Za-z](?:/|$)", path) or path == "/tmp" or path.startswith("/tmp/"))

    _TEMP_FS = os.path.realpath(tempfile.gettempdir())
    _TEMP_GUARD = _drive_form(_TEMP_FS).rstrip("/")

    def to_guard(path):
        """Any spelling of a path (`C:\\a\\b`, `C:/a/b`, `/c/a/b`) in the form the guard keeps: `/c/a/b`."""
        path = _drive_form(path)
        low = path.casefold()
        if low == _TEMP_GUARD.casefold() or low.startswith(_TEMP_GUARD.casefold() + "/"):
            path = "/tmp" + path[len(_TEMP_GUARD):]
        return path

    def to_fs(path):
        """A guard-form path as the system opens it. A path that is no drive and not /tmp is left as it is."""
        path = path.replace("\\", "/")
        found = re.match(r"^/([A-Za-z])(?:/|$)", path)
        if found:
            return found.group(1).upper() + ":/" + path[3:]
        if path == "/tmp" or path.startswith("/tmp/"):
            return _TEMP_FS + path[4:]
        return path

    def _on_disk(path):
        """False for a path that exists only inside Git Bash (`/`, `/usr/bin`, `/etc/gitconfig`): it is compared as
        text and never looked up. `/` then holds every drive, as it does in that shell."""
        path = to_guard(path)
        return not path.startswith("/") or path.startswith("//") or to_fs(path) != path

    class _WindowsPaths:
        sep = "/"
        join = staticmethod(posixpath.join)
        normpath = staticmethod(posixpath.normpath)
        @staticmethod
        def dirname(path):  # also for a raw command word, which may still carry backslashes
            return posixpath.dirname(path.replace("\\", "/"))

        @staticmethod
        def basename(path):
            return posixpath.basename(path.replace("\\", "/"))

        isabs = staticmethod(posixpath.isabs)
        relpath = staticmethod(posixpath.relpath)

        @staticmethod
        def expanduser(path):
            return to_guard(os.path.expanduser(path)) if path.startswith("~") else path

        @staticmethod
        def abspath(path):
            return to_guard(os.path.abspath(to_fs(path))) if _on_disk(path) else posixpath.normpath(to_guard(path))

        @staticmethod
        def realpath(path):
            return to_guard(os.path.realpath(to_fs(path))) if _on_disk(path) else posixpath.normpath(to_guard(path))

        @staticmethod
        def exists(path):
            return _on_disk(path) and os.path.exists(to_fs(path))

        @staticmethod
        def lexists(path):
            return _on_disk(path) and os.path.lexists(to_fs(path))

        @staticmethod
        def isfile(path):
            return _on_disk(path) and os.path.isfile(to_fs(path))

        @staticmethod
        def isdir(path):
            return _on_disk(path) and os.path.isdir(to_fs(path))

        @staticmethod
        def islink(path):
            """A symbolic link or a junction: both lead somewhere else."""
            if not _on_disk(path):
                return False
            real = to_fs(path)
            return os.path.islink(real) or bool(getattr(os.path, "isjunction", lambda p: False)(real))

    gpath = _WindowsPaths()


def protect_escapes(text):
    return re.sub(r"\\([();])", lambda m: ESCAPED[m.group(1)], text)


def program_form(token):
    """`git.exe`, `GIT.EXE` and `C:/tools/Git.exe` name the program `git`: Windows starts the same file for all of them.
    Used ONLY for the word that stands where a program is named (and the wrappers in front of it). Arguments are never
    rewritten: a file called `notes.exe` must reach the path checks under its real name, links and all.
    Plain string work, no pattern: a pattern that looks for the last folder separator tried every place to cut a long
    word, and a word of 20 000 letters took 15 seconds, past the hook's time limit (see the speed check)."""
    if re.fullmatch(ASSIGNMENT, token, re.S):
        return token
    body = token[:-1] if token.endswith("\n") else token  # the old pattern's `$` also matched before a final newline
    if body[-4:].lower() != ".exe":
        return token
    stem = body[:-4]
    cut = max(stem.rfind("/"), stem.rfind("\\")) + 1
    head, name = stem[:cut], stem[cut:]
    if not name or name.startswith("-"):
        return token
    return head + name.lower()


class Words(list):
    """The words of a line. `case_keyword` is True only when every word `case` in it was written bare, in the place
    of a command: then it is the shell's keyword. Quoted or escaped (`"case"`, `\\case`, `ca''se`) it is a plain
    command name, and the quotes are gone from the words, so the raw text decides."""
    case_keyword = False


QUOTED = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\$'(?:\\.|[^'\\])*'")
BARE_CASE = re.compile(r"(?:^|[;&|(){}\n]|\b(?:then|do|else|elif)\b)[ \t]*case[ \t]")


def words(text):
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        found = Words(lex)
    except ValueError:
        found = Words(re.findall(r"[^\s;&|()]+|[;&|()]+", text))
    count = found.count("case")
    found.case_keyword = count > 0 and count == len(BARE_CASE.findall(QUOTED.sub(" q ", text)))
    return found


CASE_END = (";;", ";&", ";;&")


def runs_inside(seg):
    """A word of the segment holds a substitution that the shell runs even inside a case pattern."""
    return any("`" in t or "$(" in t or "<(" in t or ">(" in t for t in seg)


def segments(tokens):
    """The commands of a line. In each one the wrappers and the program name are in their plain form (see program_form).

    The patterns of a `case` (`*)`, `a|b)` after `in` or after `;;`) are not commands and are left out: a bare `*`
    there is not a file glob. Words are left out only when they really are a pattern: each alternative is one word
    with no substitution in it (the shell runs a substitution even there), and a `)` closes them. Anything else, and
    `esac`, which always ends the case, is read as a command, as before. Only for words from `words()` whose every
    `case` is the bare keyword (see Words); in any other list every word is read as a command."""
    keyword = getattr(tokens, "case_keyword", False)
    seg = []
    depth = 0          # how many `case` blocks are open
    pattern = False    # the next words may be a case pattern
    held = []          # alternatives of a pattern read so far (`a|b`), waiting for the `)` that closes them

    def is_word(words):
        return len(words) == 1 and not runs_inside(words) and words[0] != "esac"

    for token in tokens:
        if not (token in SEPARATORS or re.fullmatch(r"[;&|()]+", token)):  # `);` and `)|` are separators too
            seg.append(token)
            continue
        if keyword and seg and seg[0] == "case" and "in" in seg[1:]:
            depth += 1
            cut = seg.index("in", 1) + 1
            yield plain_head(seg[:cut])
            seg, pattern, held = seg[cut:], True, []
            if not seg:
                pattern = token not in ("(", ")", "|")  # `case $x in` then a new line: the pattern comes next
                continue
        if pattern:
            if not seg and not held and token in (";", "\n"):
                continue                  # a new line between `;;` (or `in`) and the next pattern
            if is_word(seg) and token == "|":
                held.append(seg)
                seg = []
                continue
            if is_word(seg) and token == ")":
                seg, held, pattern = [], [], False   # a whole pattern: not a command
                continue
            for words in held:            # not a pattern after all: read the words as commands
                yield plain_head(words)
            held, pattern = [], False
        if seg:
            if seg[0] == "esac" and depth:
                depth -= 1
            yield plain_head(seg)
        seg = []
        if depth and token in CASE_END:
            pattern = True                # after `;;` the next words, up to `)`, are the next pattern
    for words in held:
        yield plain_head(words)
    if seg:
        yield plain_head(seg)


def split_wrappers(seg):
    """(the wrappers in front, the command itself). Wrapper names and the program name are given in their plain form;
    every other word is left exactly as written."""
    seg = list(seg)
    i = 0
    while i < len(seg):
        seg[i] = token = program_form(seg[i])
        if token in WRAPPERS:
            i += 1
            options = WRAPPER_VALUE_OPTIONS.get(token, set())
            while i < len(seg) and seg[i].startswith("-") and len(seg[i]) > 1:
                takes_value = len(seg[i]) == 2 and seg[i][1] in options
                i += 2 if takes_value else 1
        elif re.fullmatch(ASSIGNMENT, token, re.S):
            i += 1
        elif token in ("timeout", "gtimeout") and i + 1 < len(seg):
            i += 2
            while i < len(seg) and seg[i - 1].startswith("-"):
                i += 1
        else:
            break
    return seg[:i], seg[i:]


def strip_wrappers(seg):
    return split_wrappers(seg)[1]


def plain_head(seg):
    head, core = split_wrappers(seg)
    return head + core


def command_name(seg):
    """(basename of the command, its arguments) once wrappers are stripped; ('', []) for an empty segment."""
    core = strip_wrappers(seg)
    if not core:
        return "", []
    return os.path.basename(core[0]), core[1:]


def shell_scripts(arguments):
    """The text a shell is told to run, as a list of one or none: `bash -c "text"`, `bash -xc "text"`,
    `bash -c -- "text"`, `bash -c -o pipefail "text"`. The shell reads all its options first; the text is the first
    word behind `-c` that is not one of them (a lone `-` ends the options like `--`). Every `o` or `O` in a bundle
    of short options takes the next word as its value (`-euo pipefail`), also in the bundle that holds the `c`."""
    at = next((i for i, token in enumerate(arguments) if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", token)), None)
    if at is None:
        return []
    rest = arguments[at + 1:]
    i = len(re.findall(r"[oO]", arguments[at]))
    while i < len(rest):
        if rest[i] in ("--", "-"):
            return rest[i + 1:i + 2]
        if rest[i][:1] not in "-+":
            return [rest[i]]
        long_value = rest[i] in ("--rcfile", "--init-file")
        i += 1 + (1 if long_value else 0 if rest[i].startswith("--") else len(re.findall(r"[oO]", rest[i])))
    return []


def is_git(token):
    return bool(re.search(r"(^|[/\\])git(\.exe)?$", token, re.I if token.lower().endswith(".exe") else 0))


def git_subcommand(seg):
    """('commit', [arguments after it]) for a git segment, else (None, []).

    git is looked for anywhere in the segment: wrappers (`timeout 900`, `env`, variables) may stand in
    front of it, and a wrapper must not be a way around the guard.
    """
    i = next((k for k, t in enumerate(seg) if is_git(t)), None)
    if i is None:
        return None, []
    i += 1
    while i < len(seg) and seg[i].startswith("-"):  # general git options: -C <path>, -c <k=v>, --git-dir=...
        i += 2 if seg[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env") else 1
    if i >= len(seg):
        return None, []
    return seg[i], seg[i + 1:]


# Long `git commit` options whose value may be the next word (`--message "- a line"`).
LONG_WITH_VALUE = ("--message", "--file", "--author", "--date", "--cleanup", "--reuse-message", "--reedit-message",
                   "--fixup", "--squash", "--template", "--trailer", "--pathspec-from-file")


def commit_skips_checks(arguments):
    value_next = False
    for token in arguments:
        if value_next:
            value_next = False  # git takes the next word as the value even when it starts with `-` (`-m "- a line"`)
            continue
        if token == "--":
            return False  # paths follow, not flags
        if token.startswith("--"):
            value_next = token in LONG_WITH_VALUE
            continue
        if not token.startswith("-") or len(token) < 2:
            continue
        for number, letter in enumerate(token[1:], 1):
            if letter == "n":
                return True
            if letter in SHORT_WITH_VALUE:
                value_next = number == len(token) - 1  # `-m` at the end of the bundle: the value is the next word
                break  # the rest of the bundle is a value (`-mn` is the message "n")
            if letter in SHORT_OPTIONAL_VALUE:
                break  # an optional value is only ever joined (`-uno`)
    return False


def strip_heredocs(text):
    """Cut the bodies of here-documents: they are file text, not commands (unless a shell reads them)."""
    def replace(match):
        before = text[:match.start()].rsplit("\n", 1)[-1]
        reader = strip_wrappers(re.split(r"[;&|(]", before)[-1].split())[:1]
        rest = match.group(3)  # the rest of the line (`> .git/hooks/x`) is kept: it is a command part
        if reader and os.path.basename(reader[0]) in SHELLS + ("eval", "source", "."):
            return " " + rest + " ; " + match.group(4) + " ; "
        return " " + rest + " "
    return re.sub(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1([^\n]*)\n(.*?)\n[ \t]*\2[ \t]*(?=\n|$)",
                  replace, text, flags=re.S)


def interpreter_heredocs(text):
    """[(interpreter, code)] for `python3 - <<EOF ... EOF` and the like: the body is a script the interpreter runs."""
    found = []
    for match in re.finditer(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1([^\n]*)\n(.*?)\n[ \t]*\2[ \t]*(?=\n|$)", text, flags=re.S):
        before = text[:match.start()].rsplit("\n", 1)[-1]
        reader = strip_wrappers(re.split(r"[;&|(]", before)[-1].split())[:1]
        if reader and re.fullmatch(r"(python[\d.]*|node|nodejs|perl|ruby)", os.path.basename(reader[0])):
            found.append((os.path.basename(reader[0]), match.group(4)))
    return found


def positional(args):
    """The arguments that are not flags (everything after `--` counts as positional)."""
    out, end = [], False
    for token in args:
        if end:
            out.append(token)
        elif token == "--":
            end = True
        elif token.startswith("-") and len(token) > 1:
            continue
        else:
            out.append(token)
    return out


def has_short_flag(args, letters):
    """True if any short-flag bundle (`-rf`) holds one of the letters; long flags are not looked at."""
    for token in args:
        if token == "--":
            break
        if token.startswith("-") and not token.startswith("--") and len(token) > 1:
            if any(c in token[1:] for c in letters):
                return True
    return False


def restore_escapes(token):
    for marker, char in ESCAPED_BACK.items():
        token = token.replace(marker, char)
    return token


def is_remote_rsync_place(word):
    """`host:path`, `user@host:path` or `rsync://...`; a drive letter (`C:\\x`, `C:/x`) is one letter, so it is local."""
    if re.search(r"[$`~{}]", word):
        return False  # a word the shell still expands (`${X:-dir}`) is not taken for a machine name
    return word.startswith("rsync://") or bool(re.match(r"^(?:[^/\\:@]+@)?[^/\\:@]{2,}:", word))


COMMAND_KEYS = ("command", "cmd", "script")  # where the command text of a shell tool may be (Monitor: not documented)


def command_of(tool_input):
    """The command text of a shell tool's input: `command`, or `cmd` or `script` when that is where a tool keeps it."""
    for key in COMMAND_KEYS:
        if isinstance(tool_input.get(key), str) and tool_input[key].strip():
            return tool_input[key]
    return ""


def is_mcp(tool):
    return isinstance(tool, str) and tool.startswith("mcp__")
