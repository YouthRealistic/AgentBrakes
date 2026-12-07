"""The agent guard for the PowerShell tool: the same mistakes as in a Bash command, written the PowerShell way.

It reads a PowerShell command line by line and statement by statement and looks for what a careless agent does:
a recursive delete of a protected folder (`Remove-Item -Recurse`), git told to skip its gates, a download that is
run without being read (`iwr ... | iex`), a secret file printed (`Get-Content .env`), the script policy of the
machine switched off. A statement that starts with `git` is handed to the checks of the Bash guard: a git command
line reads the same in both shells.

It is not a PowerShell parser. Script blocks and parentheses are read as plain statement borders, a variable is
followed only when it is set to a plain text on the same command, and a command built from pieces is not seen at
all (see THREAT_MODEL.md: the guard is for mistakes, not for a command that hides). Standard library only.
"""
import re
import shlex

from guard_checks import SECRET_VAR
from guard_files import classify_read, classify_write
from guard_parse import fold, gpath

LIST = "\x00"  # stands for an unquoted comma inside one word: `src, docs` is one word that names two folders
REMOVE = ("remove-item", "ri", "rm", "rmdir", "del", "erase", "rd")
READ = ("get-content", "gc", "cat", "type", "select-string", "sls")
WRITE = ("set-content", "add-content", "clear-content", "out-file")
MOVE = ("move-item", "mi", "mv", "move", "rename-item", "rni", "ren")
COPY = ("copy-item", "cpi", "cp", "copy")
LISTING = ("get-childitem", "gci", "ls", "dir", "get-item", "gi")
CHANGE_FOLDER = ("set-location", "sl", "cd", "chdir", "push-location", "pushd")
PRINT = ("write-output", "write-host", "echo", "write")
DOWNLOAD = r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|curl|wget)"
RUN_TEXT = r"(?:iex|invoke-expression)"
# Parameters of Remove-Item that take a value (the word after them is not a folder to delete).
VALUE_PARAMETERS = ("include", "exclude", "filter", "stream", "erroraction", "ea", "warningaction", "wa",
                    "informationaction", "infa", "errorvariable", "ev", "warningvariable", "wv", "outvariable", "ov",
                    "outbuffer", "ob", "pipelinevariable", "pv", "credential", "progressaction", "proga")
PATH_PARAMETERS = ("path", "literalpath", "lp", "pspath", "filepath")
CURLY_QUOTES = {ord(c): "'" for c in "\u2018\u2019\u201a\u201b"}  # PowerShell reads these as quotes too
CURLY_QUOTES.update({ord(c): '"' for c in "\u201c\u201d\u201e"})
HOME_NAMES = ("home", "env:userprofile", "env:home")
PASS_ALONG = ("where-object", "where", "?", "sort-object", "sort", "select-object", "select")  # hand the files on
HOOK_RUNNERS = ("husky", "lefthook")


def split(command):
    """The command as a list of statements; a statement is a list of pipeline stages; a stage is a pair
    (words, raw text). Quotes are removed from the words, a single-quoted part is marked so that `$name` in it
    stays a plain text (the mark is the character \\x01 in front of the dollar sign)."""
    command = command.translate(CURLY_QUOTES)
    statements, stages, tokens, current = [], [], [], None
    start = i = 0
    joined = False  # the last thing read was a comma: the next word belongs to the same list

    def end_word():
        nonlocal current
        if current is not None:
            tokens.append(current)
        current = None

    def end_stage(position, width=1):
        nonlocal tokens, start
        end_word()
        if tokens:
            stages.append((tokens, command[start:position]))
        tokens, start = [], position + width

    def end_statement(position, width=1):
        nonlocal stages
        end_stage(position, width)
        if stages:
            statements.append(stages)
        stages = []

    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "'":
            end_at = i + 1
            text = ""
            while end_at < n:
                if command[end_at] == "'":
                    if end_at + 1 < n and command[end_at + 1] == "'":
                        text += "'"
                        end_at += 2
                        continue
                    break
                text += command[end_at]
                end_at += 1
            current = (current or "") + text.replace("$", "\x01$")
            i, joined = end_at + 1, False
            continue
        if ch == '"':
            end_at = i + 1
            text = ""
            while end_at < n and command[end_at] != '"':
                if command[end_at] == "`" and end_at + 1 < n:
                    end_at += 1
                text += command[end_at]
                end_at += 1
            current = (current or "") + text
            i, joined = end_at + 1, False
            continue
        if ch == "`" and i + 1 < n:  # the escape character; at the end of a line it joins the next line
            if command[i + 1] not in "\r\n":
                current = (current or "") + command[i + 1]
            i += 2
            continue
        if ch == "#" and current is None:  # a comment to the end of the line
            while i < n and command[i] != "\n":
                i += 1
            continue
        if ch in " \t":
            if not joined:
                end_word()
            i += 1
            continue
        if ch == ",":
            current = (current or "") + LIST
            joined = True
            i += 1
            continue
        if ch == "{" and command[i - 1:i] == "$":  # `${name}`: a variable, not a script block
            close = command.find("}", i)
            close = n - 1 if close < 0 else close
            current = (current or "") + command[i:close + 1]
            i = close + 1
            continue
        if ch in ";\n\r{}()":
            end_statement(i)
            joined = False
            i += 1
            continue
        if ch in "&|" and command[i:i + 2] in ("&&", "||"):
            end_statement(i, 2)
            i += 2
            continue
        if ch == "|":
            end_stage(i)
            i += 1
            continue
        if ch == "&" and current is None:  # the call operator in front of a command
            i += 1
            continue
        if ch == ">":
            if current is not None and re.fullmatch(r"[\d*]", current):
                current = None  # `2>`: the number names a stream
            end_word()
            i += 2 if command[i:i + 2] == ">>" else 1
            if command[i:i + 1] == "&":  # `2>&1`: one stream into another, no file
                i += 2
            else:
                tokens.append(">")
            continue
        current = (current or "") + ch
        joined = False
        i += 1
    end_statement(n)
    return statements


def blank_quotes(command):
    """The command with the text inside quotes removed: a pattern then matches commands, not words somebody prints."""
    return re.sub(r"'[^']*'|\"[^\"]*\"", "''", command.translate(CURLY_QUOTES))


class Reader:
    def __init__(self, guard):
        self.g = guard
        self.variables = {}
        self.here = guard.cwd
        self.hook_runner_off = self.git_seen = False

    # ---- words -------------------------------------------------------------------------------
    def value_of(self, word):
        """The word with the variables the guard knows put in; an unknown variable stays (the path is then unknown)."""
        def put(match):
            name = (match.group(1) or match.group(2)).lower()
            if name in HOME_NAMES:
                return self.g.home
            if name == "pwd" and self.here:
                return self.here
            return self.variables.get(name, match.group(0))
        word = re.sub(r"(?<!\x01)\$(?:\{([\w:]+)\}|((?:env:)?\w+))", put, word)
        return word.replace("\x01", "")

    def paths(self, word):
        """The paths one word names (a comma list names several), with forward slashes."""
        # A variable of the environment the guard does not know is written the way the shell checks know an unknown
        # variable (`$TEMP`): left as `$env:TEMP`, its colon reads on Windows as a drive or a data stream.
        return [re.sub(r"\$(?:\{env:(\w+)\}|env:(\w+))", lambda m: "$" + (m.group(1) or m.group(2)),
                       self.value_of(part), flags=re.I).replace("\\", "/") for part in word.split(LIST) if part]

    @staticmethod
    def parameter(word):
        """('name', 'value after a colon' or None) for `-Name` or `-Name:value`; None for a word that is not one."""
        found = re.fullmatch(r"-([A-Za-z][A-Za-z]*)(?::(.*))?", word, re.S)
        return (found.group(1).lower(), found.group(2)) if found else None

    def arguments(self, words, path_names=PATH_PARAMETERS, value_names=VALUE_PARAMETERS):
        """(switch names, path words, values of other parameters by name) of a command's words after its name.
        PowerShell takes any unambiguous beginning of a parameter name (`-Rec` for `-Recurse`)."""
        def full_name(name, names):
            if name in names:
                return name
            return next((full for full in names if len(name) >= 2 and full.startswith(name)), None)
        switches, targets, values = [], [], {}
        i = 0
        while i < len(words):
            word = words[i]
            found = self.parameter(word)
            if found is None:
                if word != ">":
                    targets.append(word)
                else:
                    i += 1  # the file after `>` is looked at on its own
            else:
                name, value = found
                as_path, as_value = full_name(name, path_names), full_name(name, value_names)
                if value is None and (as_path or as_value) and i + 1 < len(words):
                    i += 1
                    value = words[i]
                if as_path and value is not None:
                    targets.append(value)
                elif as_value and value is not None:
                    values[as_value] = value
                else:
                    switches.append(name)
                    if value is not None:
                        values[name] = value  # `-WhatIf:$false`: a switch with a value of its own
            i += 1
        return switches, targets, values

    # ---- checks ------------------------------------------------------------------------------
    def check_remove(self, name, words, piped_from):
        switches, targets, values = self.arguments(words)
        if any("whatif".startswith(s) and len(s) >= 2 and values.get(s, "$true").lower() in ("$true", "true", "1")
               for s in switches):
            return  # a dry run: PowerShell only says what it would delete (`-WhatIf:$false` is not one)
        recursive = any("recurse".startswith(s) for s in switches)
        if not recursive and name in ("rm", "rmdir", "del", "rd"):  # the Unix spelling, where `rm` is the real one
            recursive = any(re.fullmatch(r"[rfvdi]{1,4}", s) and "r" in s for s in switches)
        if not targets and piped_from is not None:
            targets, recursive = piped_from[0], recursive or piped_from[1]
        for word in targets:
            for target in self.paths(word):
                for rule, detail in classify_write(self.g, target, self.here):
                    self.g.add(rule, detail)
                if not recursive:
                    continue
                self.g.folder_rules_used = True
                star = target.rstrip("/").endswith("*") or target in (".", "./")
                stem = re.sub(r"/?\*+$", "", target.rstrip("/")) or ("/" if target.startswith("/") else ".")
                path = self.g.resolve(stem, self.here)
                if path is None:
                    continue
                if star and self.here is not None and fold(path) == fold(gpath.realpath(self.here)) \
                        and not self.g.is_scratch(path):
                    self.g.add("AG-FS-RM-WILDCARD", target)
                elif self.g.is_protected(path):
                    self.g.add("AG-FS-RM-PROTECTED", target)

    def check_read(self, words):
        _, targets, _ = self.arguments(words, value_names=())
        for word in targets:
            for target in self.paths(word):
                for rule, detail in classify_read(self.g, target, self.here):
                    self.g.add(rule, detail)

    def check_write(self, name, words):
        """A file a command writes, moves or renames: the same rules as a write by a file tool."""
        _, targets, values = self.arguments(words, value_names=("value", "encoding", "inputobject", "destination", "newname"))
        if name in COPY:  # the source of a copy is only read
            targets = [values["destination"]] if "destination" in values else targets[1:2]
        elif name in WRITE:
            targets = targets[:1]
        else:
            targets = targets + [values[k] for k in ("destination",) if k in values]
        for word in targets:
            for target in self.paths(word):
                self.g.extend(classify_write(self.g, target, self.here))

    def check_policy(self, words):
        _, targets, values = self.arguments(words, path_names=(), value_names=("executionpolicy", "scope"))
        policy = (values.get("executionpolicy") or " ".join(targets)).lower()
        scope = (values.get("scope") or "").lower()
        if re.search(r"\b(bypass|unrestricted)\b", policy) and scope != "process":
            self.g.add("AG-PS-EXECUTION-POLICY", "Set-ExecutionPolicy %s" % policy.split()[0])

    def check_environment(self, name, words):
        if not self.g.settings.get("protect_secrets_read", True):
            return
        if name in LISTING and any(re.fullmatch(r"env:[\\/*]*", self.value_of(w).lower()) for w in words):
            self.g.add("AG-SECRET-ENV-DUMP", "the whole environment")
            return
        shown = words if name in PRINT else ([name] if not words else [])
        for word in shown:
            for found in re.finditer(r"(?<!\x01)\$\{?env:(\w+)", word, re.I):
                if SECRET_VAR.search(found.group(1)):
                    self.g.add("AG-SECRET-ENV-DUMP", "prints $env:%s" % found.group(1))
                    return

    def assignment(self, words):
        """`$name = 'text'` or `$env:NAME = 0`: remember the text. Returns None when the statement is not an
        assignment, else the words of the command whose result is assigned (empty for a plain text)."""
        found = re.fullmatch(r"\$(?:global:|script:|local:)?((?:env:)?\w+)(?:=(.*))?", words[0], re.S)
        if not found:
            return None
        if found.group(2) is not None:
            rest = ([found.group(2)] if found.group(2) else []) + words[1:]
        elif len(words) > 1 and words[1].startswith("=") and not words[1].startswith("=="):
            rest = ([words[1][1:]] if words[1][1:] else []) + words[2:]
        else:
            return None
        name = found.group(1).lower()
        if len(rest) != 1:
            self.variables.pop(name, None)
            return rest
        value = rest[0]
        if name.startswith("env:") and name[4:] in HOOK_RUNNERS and re.fullmatch(r"0|\$false|false", value, re.I):
            self.hook_runner_off = True
        if "$" not in value and LIST not in value:
            self.variables[name] = value
        else:
            self.variables.pop(name, None)
        return []

    def read(self, command):
        for stages in split(command):
            piped_from = None
            for number, (words, raw) in enumerate(stages):
                if number == 0:
                    assigned = self.assignment(words)
                    if assigned is not None:
                        words = assigned
                        if not words:
                            break
                name = re.sub(r"\.exe$", "", words[0].lower())
                rest = words[1:]
                self.g.safely(self.check_environment, name, rest)
                for k, word in enumerate(rest[:-1]):  # `... > file`
                    if word == ">":
                        for target in self.paths(rest[k + 1]):
                            self.g.extend(classify_write(self.g, target, self.here))
                if gpath.basename(name.replace("\\", "/")) == "git":
                    self.git_seen = True
                    # Rebuilt from the words PowerShell would see (escapes and quotes already taken off), and
                    # checked from the folder this command has stepped into, not the one the session started in.
                    # The program is written `git`: PowerShell takes `GIT` or `Git.EXE` for the same one.
                    line = " ".join(shlex.quote(w.replace(LIST, ",").replace("\x01", "")) for w in ["git"] + rest)
                    self.g.check_bash(line, self.here)
                elif name in REMOVE:
                    self.g.safely(self.check_remove, name, rest, piped_from)
                elif name in READ:
                    self.g.safely(self.check_read, rest)
                elif name in WRITE or name in MOVE or name in COPY:
                    self.g.safely(self.check_write, name, rest)
                elif name == "set-executionpolicy":
                    self.g.safely(self.check_policy, rest)
                elif name in CHANGE_FOLDER:
                    _, targets, _ = self.arguments(rest)
                    where = self.paths(targets[0]) if targets else []
                    if where:
                        moved = self.g.resolve(where[0], self.here)
                        self.here = moved if moved is not None else (None if self.g.is_scratch(self.here) else self.here)
                if name in LISTING:
                    switches, targets, _ = self.arguments(rest)
                    piped_from = (targets, any("recurse".startswith(s) for s in switches)) if targets else None
                elif name not in PASS_ALONG:
                    piped_from = None
        if self.hook_runner_off and self.git_seen:
            self.g.add("AG-BYPASS-HOOKRUNNER", "$env:HUSKY = 0")


def check_download(guard, command):
    """A download that is run without being read: `iwr ... | iex`, `iex (irm ...)`, a script block made from one."""
    text = blank_quotes(command)
    piped = re.search(r"(?i)(?<![\w-])%s(?![\w-])[^;\n]*\|\s*%s(?![\w-])" % (DOWNLOAD, RUN_TEXT), text)
    argument = re.search(r"(?i)(?<![\w-])%s(?![\w-])[^;\n|]*(?<![\w-])%s(?![\w-])" % (RUN_TEXT, DOWNLOAD), text)
    block = re.search(r"(?i)\[scriptblock\]::create\([^;\n]*(?<![\w-])%s(?![\w-])" % DOWNLOAD, text)
    if piped or argument or block:
        guard.add("AG-NET-PIPE-SHELL", "a download run by Invoke-Expression or as a script block")


def check_powershell(guard, command, limit):
    if len(command) > limit:
        guard.add("AG-INPUT-TOO-LONG", "%d characters, the limit is %d" % (len(command), limit))
        return
    guard.safely(Reader(guard).read, command)
    guard.safely(check_download, guard, command)
