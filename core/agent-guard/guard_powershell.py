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
import os
import re
import shlex

import guard_data
from guard_checks import SECRET_VAR
from guard_files import classify_read, classify_write
from guard_parse import fold, gpath, shell_scripts

MAX_STATEMENTS = 5000  # commands in one call, nested ones counted, as for Bash (guard_core.MAX_SEGMENTS)
LIST = "\x00"  # stands for an unquoted comma inside one word: `src, docs` is one word that names two folders
REMOVE = ("remove-item", "ri", "rm", "rmdir", "del", "erase", "rd")
READ = ("get-content", "gc", "cat", "type", "select-string", "sls")
WRITE = ("set-content", "sc", "add-content", "ac", "clear-content", "clc", "out-file", "tee-object", "tee")
MAKE = ("new-item", "ni", "mkdir", "md")
UNPACK = ("expand-archive",)
FETCH = ("iwr", "irm", "invoke-webrequest", "invoke-restmethod", "curl", "wget")  # `-OutFile` names a file they write
SHELLS = ("bash", "sh", "zsh", "dash")  # `bash -c "text"`: the text is a command of that shell
POWERSHELLS = ("pwsh", "powershell")
SHIFTING = re.compile(r"[+\-*/%.]=|\$\w+\s*(?:\+\+|--)|set-variable|\bsv\b|new-variable|\bnv\b|clear-variable|remove-variable|[{}\[]|::|variable:"
                      r"|-(?:out|pipeline|error|warning|information)variable|-(?:ov|pv|ev|wv|iv)\b"
                      r"|\btee(?:-object)?\b|\b(?:set-item|si|new-item|ni|set-content)\b"
                      r"|\b(?:if|while|switch|foreach|for|do|try|get-variable|gv)\b", re.I)
LAUNCHERS = ("npx", "node", "bunx", "pnpx", "pnpm", "yarn", "npm")  # programs that can start Claude Code
START = ("start-process", "saps", "start")
# Parameters that take a value, for the commands that write (the word after them is not the file written).
WRITE_VALUES = ("value", "encoding", "inputobject", "destination", "newname", "destinationpath", "itemtype", "type",
                "name", "outfile", "uri", "method", "headers", "body", "useragent", "variable")
MOVE =("move-item", "mi", "mv", "move", "rename-item", "rni", "ren")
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


def environment_value(name):
    """A variable of the environment the hook itself runs in, by its name in any case (PowerShell does not tell the
    cases apart). None for one that is not set, that looks like a secret, or whose value is no plain text."""
    if SECRET_VAR.search(name):
        return None
    value = os.environ.get(name)
    if value is None:
        value = next((v for k, v in os.environ.items() if k.lower() == name.lower()), None)
    return value if value and len(value) < 4096 and not re.search(r"[$`\x00\x01]", value) else None


def blank_quotes(command):
    """The command with the text inside quotes removed: a pattern then matches commands, not words somebody prints."""
    return re.sub(r"'[^']*'|\"[^\"]*\"", "''", command.translate(CURLY_QUOTES))


class Reader:
    def __init__(self, guard):
        self.g = guard
        self.variables = {}
        self.quoted = set()  # variables whose value is a quoted text written in this command: the value is certain
        self.shifting = False  # the command changes variables in a way the guard does not follow
        self.here = guard.cwd
        self.hook_runner_off = self.git_seen = False
        self.read_count = 0

    # ---- words -------------------------------------------------------------------------------
    def value_of(self, word):
        """The word with the variables the guard knows put in; an unknown variable stays (the path is then unknown)."""
        def put(match):
            name = (match.group(1) or match.group(2)).lower()
            if name in HOME_NAMES:
                return self.g.home
            if name == "pwd" and self.here:
                return self.here
            value = self.variables.get(name)
            if name.startswith("env:") and name not in self.variables:  # never set in this command: the real value
                value = environment_value(name[4:])
            return match.group(0) if value is None else value
        word = re.sub(r"(?<!\x01)\$(?:\{([\w:]+)\}|((?:env:)?\w+))", put, word)
        return word.replace("\x01", "")

    def certain_value(self, word):
        """Like `value_of`, but a variable is put in only when its value is certain (a quoted text set in this command and
        not changed in a way the guard does not follow); otherwise the `$word` stays and reads as an unknown name."""
        names = re.findall(r"(?<!\x01)\$\{?((?:env:)?\w+)", word)
        if names and (self.shifting or any(n.lower() not in self.quoted for n in names)):
            return word.replace("\x01", "")
        return self.value_of(word).replace("\x01", "")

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
            for part in word.split(LIST) if recursive else ():
                # The whole folder a variable of the environment names, or the folder above it, and the variable is
                # not set where the guard runs: nobody can say what would be deleted.
                if "\x01" not in part and re.fullmatch(r"\$\{?env:\w+\}?(?:[\\/]+\.\.)*[\\/]*", self.value_of(part), re.I):
                    self.g.add("AG-PATH-UNKNOWN-FORM", part)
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
                elif self.g.part_of_protected(path):
                    self.g.add("AG-FS-RM-INSIDE-PROTECTED", target)

    def whole_folder(self, target, rule="AG-FS-RM-PROTECTED"):
        """A folder that a command empties or deletes as a whole: protected, or a part of a protected one."""
        path = self.g.resolve(target, self.here)
        self.g.folder_rules_used = True
        if path is not None and self.g.is_protected(path):
            self.g.add(rule, target)
        elif path is not None and self.g.part_of_protected(path):
            self.g.add("AG-FS-RM-INSIDE-PROTECTED", target)

    def check_robocopy(self, words):
        """`robocopy source target /MIR` (or `/PURGE`) deletes in the target what the source lacks, like
        `rsync --delete`. `/L` only lists."""
        switches = [w.lower() for w in words if re.fullmatch(r"/[A-Za-z0-9]+(:\S*)?", w)]
        places = [w for w in words if not re.fullmatch(r"/[A-Za-z0-9]+(:\S*)?", w)]
        if len(places) >= 2 and "/l" not in switches and any(s in ("/mir", "/purge") for s in switches):
            for target in self.paths(places[1]):
                self.whole_folder(target, "AG-FS-RSYNC-DELETE")

    def check_clear(self, words, piped_from):
        """`Get-ChildItem src -Recurse | Clear-Content`, `Clear-Content src\\*`: many files emptied at once."""
        _, targets, _ = self.arguments(words, value_names=WRITE_VALUES)
        if targets:
            listed = [t for t in targets if re.search(r"[*?]", t)]
        else:
            listed = list(piped_from[0]) if piped_from and (piped_from[1] or any("*" in t for t in piped_from[0])) else []
        for word in listed:
            for target in self.paths(word):
                path = self.g.resolve(re.sub(r"/?[^/]*[*?][^/]*$", "", target) or ".", self.here)
                if path is not None and not self.g.is_scratch(path) and self.g.inside_guarded(path):
                    self.g.folder_rules_used = True
                    self.g.add("AG-FS-TRUNCATE-MANY", "Clear-Content on the files of %s" % target)
                    return

    def check_read(self, words):
        _, targets, _ = self.arguments(words, value_names=())
        for word in targets:
            for target in self.paths(word):
                for rule, detail in classify_read(self.g, target, self.here):
                    self.g.add(rule, detail)

    def check_write(self, name, words):
        """A file a command writes, moves or renames: the same rules as a write by a file tool."""
        names = WRITE_VALUES + (("o",) if name in ("curl", "wget") else ())  # the real curl: `-o file`
        _, targets, values = self.arguments(words, value_names=names)
        if name in COPY:  # the source of a copy is only read
            targets = [values["destination"]] if "destination" in values else targets[1:2]
        elif name in WRITE:
            targets = targets[:1]
        elif name in UNPACK:  # the archive is only read; what is written is the folder it is unpacked into
            into = values.get("destinationpath") or values.get("destination")
            targets = [into] if into else targets[1:2]
        elif name in FETCH:
            targets = [values[k] for k in ("outfile", "o") if k in values]
        elif name in MAKE and "name" in values:  # `-Path folder -Name file`: one path; `-Name` alone is the path
            targets = [LIST.join(folder.rstrip("\\/") + "/" + part for folder in word.split(LIST) if folder
                                 for part in values["name"].split(LIST) if part) for word in targets] or [values["name"]]
        else:
            targets = targets + [values[k] for k in ("destination",) if k in values]
        for word in targets:
            for target in self.paths(word):
                self.g.extend(classify_write(self.g, target, self.here))

    def check_set_item(self, words):
        """`Set-Item Env:HUSKY 0`: the other spelling of `$env:HUSKY = 0`."""
        _, targets, values = self.arguments(words, path_names=("path", "literalpath"), value_names=("value",))
        if not targets:
            return
        place = self.value_of(targets[0]).lower()
        value = values.get("value") or (targets[1] if len(targets) > 1 else "")
        if place.startswith("env:") and place[4:] in HOOK_RUNNERS and re.fullmatch(r"0|\$false|false", value, re.I):
            self.hook_runner_off = True
        if place.startswith("env:"):
            self.variables[place] = value if value and "$" not in value and LIST not in value else None

    def check_nested(self, name, words, depth):
        """A command handed to another shell: `bash -c "..."`, `wsl ...`, `cmd /c ...`, `pwsh -Command "..."`,
        `Start-Process program -ArgumentList ...`. The inner command is read like one typed here. A command for
        PowerShell that is encoded (`-EncodedCommand`) cannot be read: a person decides."""
        plain = [w.replace("\x01", "") for w in words]
        if depth >= 3:  # not read any deeper: a person decides
            self.g.add("AG-INPUT-TOO-LONG", "a command nested in more than three shells")
            return
        if name in SHELLS:
            for script in shell_scripts(plain):
                self.g.check_bash(script.replace(LIST, ","), self.here)
        elif name == "wsl":
            i = 0
            while i < len(plain) and plain[i].startswith("-"):
                i += 2 if plain[i] in ("-d", "--distribution", "-u", "--user", "--cd") else 1
            if plain[i:]:
                self.g.check_bash(" ".join(shlex.quote(w.replace(LIST, ",")) for w in plain[i:]), self.here)
        elif name == "cmd":
            at = next((i for i, w in enumerate(plain) if w.lower().startswith(("/c", "/k", "/r"))), None)
            if at is None:
                return
            inner = [w for w in [plain[at][2:]] + plain[at + 1:] if w]  # `/c"text"` glues the text to the switch
            # cmd reads the rest as one line of its own: `cmd /c "rd /s /q D:\"` is the same as `cmd /c rd /s /q D:\`.
            # Its words are cut at spaces outside double quotes, its variables `%NAME%` are the environment's.
            line = re.sub(r"%(\w+)%", lambda m: "$env:" + m.group(1), " ".join(inner))
            inner = [w.replace('"', "") for w in re.findall(r'(?:"[^"]*"|[^\s"])+', line)]
            # cmd cuts at `&`, `&&`, `||` and `|` wherever they stand, glued to a word or not.
            inner = [piece for w in inner for piece in re.sub(r"(&&|\|\||&|\|)", r" \1 ", w).split()]
            if not inner:
                return
            part = []
            for word in inner + ["&"]:  # cmd joins commands with `&`, `&&`, `||` and `|`: each one is looked at
                if word not in ("&", "&&", "||", "|"):
                    part.append(word)
                    continue
                if part and part[0].lower() in ("rd", "rmdir", "del", "erase") and any(w.lower() == "/s" for w in part[1:]):
                    # cmd's own recursive delete: the same check as `Remove-Item -Recurse`
                    self.check_remove("rd", ["-Recurse"] + [w for w in part[1:] if not re.fullmatch(r"/[A-Za-z]", w)], None)
                elif part and re.sub(r"\.exe$", "", gpath.basename(part[0].replace("\\", "/")).lower()) in POWERSHELLS + ("cmd",):
                    self.statements(" ".join(part), depth + 1)  # cmd or PowerShell started from cmd
                elif part:
                    self.g.check_bash(" ".join(w.replace(LIST, ",") for w in part), self.here)
                part = []
        elif name in POWERSHELLS:
            def kind(word):
                """'encoded', 'command', 'file' or 'value' (an option that takes one) for an option; '' for another."""
                option = (self.parameter(word) or ("", None))[0]
                if option in ("e", "ec") or (len(option) >= 2 and "encodedcommand".startswith(option)):
                    return "encoded"
                if option and ("command".startswith(option) or "commandwithargs".startswith(option) or option == "cwa"):
                    return "command"
                if option and "file".startswith(option):
                    return "file"
                if option in takes_value or any(len(option) >= 3 and full.startswith(option) for full in takes_value):
                    return "value"
                return ""
            takes_value = ("executionpolicy", "ep", "ex", "workingdirectory", "wd", "windowstyle", "w", "wi", "version",
                           "v", "configurationname", "config", "inputformat", "if", "inp", "outputformat", "of", "o",
                           "psconsolefile", "custompipename", "settingsfile", "settings", "configurationfile",
                           "encodedarguments", "ea")
            def run(words_of_text):
                text = " ".join(w.replace(LIST, ",") for w in words_of_text)
                self.statements(text, depth + 1)
                check_download(self.g, text)
            # The options of the program itself stand in front of the first bare word. Behind it everything is the
            # command (Windows PowerShell) or the arguments of a script file (`pwsh`).
            i = 0
            while i < len(plain):
                found = kind(plain[i]) if self.parameter(plain[i]) else "bare"
                if found == "encoded":
                    self.g.add("AG-DECODE-PIPE-SHELL", "an encoded command for PowerShell (-EncodedCommand)")
                    return
                if found == "command":
                    run(plain[i + 1:])
                    return
                if found == "file":
                    return
                if found == "bare":
                    if name == "powershell":
                        run(plain[i:])
                    # The bare word may have been the value of an option the guard does not know: a `-Command`
                    # behind it is read as well. Reading too much only adds a question, never takes one away.
                    # The same for an encoded command, in the spellings no other program shares (`-enc`, `-ec`;
                    # a lone `-e` behind a bare word belongs to that word: `powershell node -e "..."`).
                    later = next((k for k in range(i + 1, len(plain)) if kind(plain[k]) == "command" or (
                        kind(plain[k]) == "encoded" and self.parameter(plain[k])[0] != "e")), None)
                    if later is not None and kind(plain[later]) == "encoded":
                        self.g.add("AG-DECODE-PIPE-SHELL", "an encoded command for PowerShell (-EncodedCommand)")
                    elif later is not None:
                        run(plain[later + 1:])
                    return
                # `-ep:Bypass` carries its value in the same word: the next word is an option again
                i += 2 if found == "value" and self.parameter(plain[i])[1] is None else 1
        elif name in START:
            _, targets, values = self.arguments(words, path_names=("filepath",), value_names=(
                "argumentlist", "args", "workingdirectory", "verb", "windowstyle", "credential",
                "redirectstandardoutput", "redirectstandarderror", "redirectstandardinput"))
            if not targets:
                return
            given = values.get("argumentlist") or values.get("args") or (targets[1] if len(targets) > 1 else "")
            # One text or a list of words: both are what the program gets on its command line.
            self.statements(" ".join([targets[0]] + given.split(LIST)).replace("\x01", ""), depth + 1)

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

    def assignment(self, words, raw=""):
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
            self.variables[name] = None  # set to something the guard cannot follow: unknown from here on
            self.quoted.discard(name)
            return rest
        value = rest[0]
        if name.startswith("env:") and name[4:] in HOOK_RUNNERS and re.fullmatch(r"0|\$false|false", value, re.I):
            self.hook_runner_off = True
        self.quoted.discard(name)
        if "$" not in value and LIST not in value and not re.search(r"[+()\[\]{}]", value):  # a value built from pieces is unknown
            self.variables[name] = value
            if re.search(r"=\s*(['\"])[^'\"]*\1\s*$", raw or ""):  # a bare word is a command, its result is the value
                self.quoted.add(name)
        else:
            self.variables[name] = None
        return []

    def read(self, command):
        self.shifting = bool(SHIFTING.search(command))
        self.statements(command)
        if self.hook_runner_off and self.git_seen:
            self.g.add("AG-BYPASS-HOOKRUNNER", "$env:HUSKY = 0")

    def statements(self, command, depth=0):
        for stages in split(command):
            piped_from = None
            for number, (words, raw) in enumerate(stages):
                self.read_count += 1
                if self.read_count > MAX_STATEMENTS:  # the rest is not read: a person decides
                    if self.read_count == MAX_STATEMENTS + 1:
                        self.g.add("AG-INPUT-TOO-LONG", "more than %d commands in one call" % MAX_STATEMENTS)
                    return
                if number == 0:
                    assigned = self.assignment(words, raw)
                    if assigned is not None:
                        words = assigned
                        if not words:
                            break
                name = re.sub(r"\.exe$", "", words[0].lower())
                program = gpath.basename(name.replace("\\", "/"))  # `C:\Windows\System32\cmd.exe` is `cmd`
                name = program if program in ("curl", "wget") else name
                rest = words[1:]
                self.g.safely(self.check_environment, name, rest)
                for k, word in enumerate(rest[:-1]):  # `... > file`
                    if word == ">":
                        for target in self.paths(rest[k + 1]):
                            self.g.extend(classify_write(self.g, target, self.here))
                if program == "git":
                    self.git_seen = True
                    # Rebuilt from the words PowerShell would see (escapes and quotes already taken off), and
                    # checked from the folder this command has stepped into, not the one the session started in.
                    # The program is written `git`: PowerShell takes `GIT` or `Git.EXE` for the same one.
                    line = " ".join(shlex.quote(w.replace(LIST, ",").replace("\x01", "")) for w in ["git"] + rest)
                    self.g.check_bash(line, self.here)
                elif re.sub(r"\.(cmd|bat|ps1)$", "", program) == "claude" or (
                        re.sub(r"\.(cmd|bat|ps1)$", "", program) in LAUNCHERS and any(w.lower() in ("plugin", "plugins") for w in rest)):
                    # `claude plugin disable`, or Claude Code started through npx or node: the same check as in Bash.
                    # A variable this command set (`$n = 'agentbrakes'`) is put in; one the guard cannot read stays a
                    # `$word`, and the Bash check takes an unread plugin name for the guard's own.
                    words_now = [self.certain_value(w) for w in rest]
                    first = re.sub(r"\.(cmd|bat|ps1)$", "", program)
                    self.g.check_bash(" ".join(shlex.quote(w) for w in [first] + words_now), self.here)
                elif guard_data.is_data_tool(re.sub(r"\.(cmd|bat|ps1)$", "", program), [w.replace(LIST, ",") for w in rest]):
                    # `npx prisma migrate reset`, `fly apps destroy`, `python manage.py flush`: the same check as in Bash,
                    # on the words PowerShell would pass to the program.
                    line = " ".join(shlex.quote(w.replace(LIST, ",").replace("\x01", ""))
                                    for w in [re.sub(r"\.(cmd|bat|ps1)$", "", program)] + rest)
                    self.g.check_bash(line, self.here)
                elif name in REMOVE:
                    self.g.safely(self.check_remove, name, rest, piped_from)
                elif name in READ:
                    self.g.safely(self.check_read, rest)
                elif name in WRITE or name in MOVE or name in COPY or name in MAKE or name in UNPACK or name in FETCH:
                    self.g.safely(self.check_write, name, rest)
                    if name in ("clear-content", "clc"):
                        self.g.safely(self.check_clear, rest, piped_from)
                    if program in ("curl", "wget"):  # the real programs have their own options (`--output`, `-o file`)
                        line = " ".join(shlex.quote(w.replace(LIST, ",").replace("\x01", "").replace("\\", "/"))
                                        for w in [program] + rest)
                        self.g.check_bash(line, self.here)
                elif name in ("set-item", "si"):
                    self.g.safely(self.check_set_item, rest)
                elif program in SHELLS or program in POWERSHELLS or program in ("wsl", "cmd") or name in START:
                    self.g.safely(self.check_nested, name if name in START else program, rest, depth)
                elif name == "set-executionpolicy":
                    self.g.safely(self.check_policy, rest)
                elif program == "robocopy":
                    self.g.safely(self.check_robocopy, rest)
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


def check_download(guard, command):
    """A download that is run without being read: `iwr ... | iex`, `iex (irm ...)`, a script block made from one."""
    text = blank_quotes(command)
    piped = re.search(r"(?i)(?<![\w-])%s(?![\w-])[^;\n]*\|\s*%s(?![\w-])" % (DOWNLOAD, RUN_TEXT), text)
    argument = re.search(r"(?i)(?<![\w-])%s(?![\w-])[^;\n|]*(?<![\w-])%s(?![\w-])" % (RUN_TEXT, DOWNLOAD), text)
    block = re.search(r"(?i)\[scriptblock\]::create\([^;\n]*(?<![\w-])%s(?![\w-])" % DOWNLOAD, text)
    if piped or argument or block:
        guard.add("AG-NET-PIPE-SHELL", "a download run by Invoke-Expression or as a script block")


def check_dotnet_delete(guard, reader, command):
    """`[System.IO.Directory]::Delete("folder", $true)`: the .NET spelling of a recursive delete, with the folder
    written out as a text."""
    pattern = r"(?i)\[(?:System\.)?IO\.Directory\]::Delete\(\s*(['\"])([^'\"]*)\1\s*,\s*\$true"
    for found in re.finditer(pattern, command.translate(CURLY_QUOTES)):
        for target in reader.paths(found.group(2)):
            reader.whole_folder(target)


def check_powershell(guard, command, limit):
    if len(command) > limit:
        guard.add("AG-INPUT-TOO-LONG", "%d characters, the limit is %d" % (len(command), limit))
        return
    reader = Reader(guard)
    guard.safely(reader.read, command)
    if reader.read_count <= MAX_STATEMENTS:
        guard.safely(check_download, guard, command)
        guard.safely(check_dotnet_delete, guard, reader, command)


def check_from_shell(guard, name, args, base):
    """`cmd /c ...`, `powershell -c ...` or `pwsh -Command ...` typed in a bash command (Git Bash on Windows): the inner
    command is read the way the PowerShell tool reads the same hand-off, in the folder the bash command runs in (`base`,
    None when a `cd` before it went somewhere the guard cannot follow)."""
    reader = Reader(guard)
    reader.here = base
    reader.check_nested(name, list(args), 1)
