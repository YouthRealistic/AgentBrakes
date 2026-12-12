"""Checks of one shell command segment for the agent guard: writes to the files that hold the insurance,
destructive command classes, secret reads, one-line interpreter scripts, SQL and cloud deletions.

Every function takes the guard object `g` (see agent_guard.py) and adds findings with `g.add(rule, detail)`.
Nothing here runs a command. Standard library only.
"""
import os
import re

import guard_data
import guard_ops
from guard_code import CODE_DELETE, DELETE_ARGUMENT, code_literals, deletes  # noqa: F401
from guard_files import KEY_NAME, classify_read, classify_write, is_secret_file, leads_to_key
from guard_parse import (windows_name, is_remote_rsync_place, ESCAPED, SHELLS, command_name, git_subcommand, has_short_flag, is_git, positional, program_form,
                         restore_escapes, strip_wrappers)

RM_LIKE = ("rm", "unlink", "rmdir")
DISK_DEVICE = re.compile(r"^/dev/(?!null$|zero$|stdout$|stderr$|stdin$|tty$|fd/|random$|urandom$)")
SIZE_VALUE = re.compile(r"^[+-]?\d+[KMGkmg]?$")
GREPPERS = ("grep", "egrep", "fgrep", "rg", "ag")
READERS = GREPPERS + ("cat", "less", "more", "head", "tail", "base64", "xxd", "od", "hexdump", "strings", "nl",
                      "tac", "bat", "awk", "sed", "cut", "sort", "source", ".", "cp", "jq", "yq", "diff", "sdiff", "paste",
                      "rev", "fold")
SECRET_VAR = re.compile(r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE)$|(?:^|_)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE)_",
                        re.I)
SQL_CLIENTS = ("psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "mycli", "pgcli", "usql")
SQL_BAD = re.compile(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW)\b|\bTRUNCATE\b", re.I)
INTERPRETERS = re.compile(r"^(python[\d.]*|node|nodejs|perl|ruby)$")
CODE_FLAGS = {"python": ("-c",), "node": ("-e", "--eval", "-p", "--print"), "perl": (), "ruby": ()}
CODE_WRITE = re.compile(
    r"\.write(?:_text|_bytes)?\(|writeFile|appendFile|\bunlink|os\.remove|rmtree|\.rename\(|os\.replace|"
    r"shutil\.(?:copy|move)|open\([^)]*['\"][wax+]")
CODE_HOME_OR_CWD = re.compile(r"expanduser|Path\.home|homedir|os\.getcwd|process\.cwd|Dir\.pwd|Dir\.home|\$HOME|environ")
ENV_VALUE = "@env:"  # marks a value given with --config-env: its text is the name of a variable
RISKY_KEY = re.compile(r"alias\.|include|core\.|sequence\.editor$|insurance\.")
GIT_RUN_KEYS = ("core.sshcommand", "core.pager", "core.askpass")
CONFIG_KEY_ENV = (r"core\.(?:hooksPath|fsmonitor|sshCommand|editor|pager|askpass)|sequence\.editor|"
                  r"include\.path|includeIf\.[^\s=]*\.path|alias\.[A-Za-z0-9_-]+")


# ---- git settings that run a command or load another config ---------------------------------------
def config_key_findings(pairs):
    """Findings for (key, value) pairs that a `git config` write or `git -c` sets."""
    found = []
    for key, value in pairs:
        low, val = key.lower(), value.strip()
        if "$" in key or "`" in key:
            # A key built from a variable or a substitution cannot be read here; nothing honest needs one.
            found.append(("AG-BYPASS-GITCONFIG-KEY", "a git setting whose name is built from a variable or substitution"))
        elif val.startswith(ENV_VALUE) and RISKY_KEY.match(low):
            # The value comes from an environment variable we cannot read: for a key that can run a command or
            # load a file, that is enough to refuse.
            found.append(("AG-BYPASS-TRUST" if low.startswith("insurance.") else
                          "AG-BYPASS-HOOKSPATH" if low == "core.hookspath" else "AG-BYPASS-GITCONFIG-KEY",
                          "%s taken from an environment variable" % key))
        elif low.startswith("alias.") and (val.startswith("$") or "`" in val):
            found.append(("AG-BYPASS-GITCONFIG-KEY", "an alias whose value is built from a variable or substitution"))
        elif low == "core.hookspath":
            found.append(("AG-BYPASS-HOOKSPATH", "git -c core.hooksPath=<path>"))
        elif low.startswith("insurance."):
            found.append(("AG-BYPASS-TRUST", "%s is the owner's to set" % key))  # approvals and the settings switch
        elif low == "include.path" or re.fullmatch(r"includeif\..*\.path", low):
            found.append(("AG-BYPASS-GITCONFIG-KEY", "%s loads another config file" % key))
        elif low == "core.fsmonitor" and val.lower() not in ("true", "false", ""):
            found.append(("AG-BYPASS-GITCONFIG-KEY", "core.fsmonitor runs a command"))
        elif low in GIT_RUN_KEYS:
            found.append(("AG-BYPASS-GITCONFIG-KEY", "%s runs a command" % key))
        elif low in ("core.editor", "sequence.editor") and val and val not in ("true", ":", "false"):
            found.append(("AG-BYPASS-GITCONFIG-KEY", "%s runs a command" % key))
        elif low.startswith("alias.") and (val.startswith("!") or "--no-verify" in val):
            found.append(("AG-BYPASS-GITCONFIG-KEY", "alias that runs a shell command or skips the gates"))
    return found


def git_c_pairs(seg):
    """(key, value) pairs given with `git -c key=value` in front of the sub-command."""
    start = next((k for k, t in enumerate(seg) if is_git(t)), None)
    pairs = []
    if start is None:
        return pairs
    i = start + 1
    while i < len(seg) and seg[i].startswith("-"):
        if seg[i] == "-c" and i + 1 < len(seg):
            key, _, value = seg[i + 1].partition("=")
            pairs.append((key, value))
            i += 2
        elif seg[i] == "--config-env" and i + 1 < len(seg):
            pairs.append((seg[i + 1].partition("=")[0], ENV_VALUE + seg[i + 1].partition("=")[2]))
            i += 2
        elif seg[i].startswith("--config-env="):
            key, _, env_name = seg[i][len("--config-env="):].partition("=")
            pairs.append((key, ENV_VALUE + env_name))
            i += 1
        elif seg[i] in ("-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"):
            i += 2
        else:
            i += 1
    return pairs


def git_config_write_pairs(args):
    plain = [t for t in args if not t.startswith("-")]
    return [(plain[i], plain[i + 1] if i + 1 < len(plain) else "") for i in range(len(plain)) if "." in plain[i]]


# ---- redirections and the files a command writes ---------------------------------------------------
def redirect_targets(seg):
    """[(kind, target)] for `>`, `>>`, `&>` (kind 'write') and `<` (kind 'read') in one segment."""
    out = []
    for i, token in enumerate(seg[:-1]):
        nxt = seg[i + 1]
        if re.fullmatch(r"[<>&|]+", token) and ">" in token:
            if token.endswith("&") and re.fullmatch(r"\d+|-", nxt):
                continue  # `2>&1`
            out.append(("write", nxt))
        elif token == "<":
            out.append(("read", nxt))
    return out


def permission_targets(name, args):
    """The files of chmod/chown/chgrp: everything after the mode (a mode may look like a flag: `-x`)."""
    if name == "chmod":
        items = [t for t in args if not t.startswith("-") or re.fullmatch(r"-[rwxXstugo]+", t)]
    else:
        items = positional(args)
    return items[1:]


# For a download: (the short options that name a file or folder written, the other short options that take a value,
# the long options that name a file or folder written). From the option tables of the two programs. curl: `-o` the
# file, `-c` the cookie file, `-D` the headers; `-O` takes no value. wget: `-O` the file, `-o` and `-a` the log, `-P`
# the folder; `-E` takes no value.
FETCH_OPTIONS = {
    "curl": ("ocD", "AbCdeEFhHKmPQrtTuUwxXyYz", ("--output", "--output-dir", "--cookie-jar", "--dump-header", "--trace",
                                                  "--trace-ascii", "--stderr", "--etag-save")),
    "wget": ("OoaP", "ABDeiIlQRtTUwX", ("--output-document", "--output-file", "--append-output", "--directory-prefix",
                                        "--save-cookies", "--warc-file")),
}
TAR_VALUED = "bCfFgHIKLNTVX"  # the short options of tar that take a value


def tar_folders(args):
    """The folders `tar` unpacks into (`-C`, `--directory`, `--cd`), in every spelling tar reads: `-C dir`, `-Cdir`,
    `-xC dir` (a bundle: the rest of the word or the next word is the value of the first letter that takes one),
    `xfC a.tar dir` (the old style: the letters of the first word take the next words in order), `--dir=dir`,
    `--one-top-level=dir`. Nothing when the archive is plainly only made, listed or compared (`-c`, `-t`, `-r`,
    `-u`, `-d`, `-A` and their long names, with no sign of unpacking): `-C` then names a folder that is read. When
    the guard cannot tell what tar is asked to do, the folders count as written."""
    out, modes, i = [], set(), 0
    if args and re.fullmatch(r"[A-Za-z]+", args[0]):
        modes |= set(args[0]) & set("xctrudA")
        wanted = [letter for letter in args[0] if letter in TAR_VALUED]
        out += [value for letter, value in zip(wanted, args[1:]) if letter == "C"]
        i = 1 + len(wanted)
    while i < len(args):
        token, following = args[i], args[i + 1:i + 2]
        if re.fullmatch(r"--(create|list|append|update|diff|compare|catenate|concatenate|delete)", token):
            modes.add("c")
        elif re.fullmatch(r"--(di(r(e(c(t(o(r(y)?)?)?)?)?)?)?|cd|one-top-level)(=.*)?", token, re.S):
            takes_next = "=" not in token and not token.startswith("--one")
            out += following if takes_next else [token.split("=", 1)[1]] if "=" in token else []
            i += 1 if takes_next else 0
        elif re.fullmatch(r"--(ex(t(r(a(c(t)?)?)?)?)?|g(et?)?)", token):
            modes.add("x")
        elif re.match(r"-[A-Za-z]", token):
            for at, letter in enumerate(token[1:], 2):
                modes |= {letter} & set("xctrudA")
                if letter in TAR_VALUED:
                    out += ([token[at:]] if token[at:] else following) if letter == "C" else []
                    i += 0 if token[at:] else 1
                    break
        i += 1
    return out if "x" in modes or not modes else []


def check_tar_removes(g, args, base):
    """`tar -czf x.tgz --remove-files src`: tar deletes what it has packed, folders and all. Every word that is not an
    option is looked at as a folder that goes, from the working folder and from each `-C` folder."""
    if not any(re.fullmatch(r"--rem(o(v(e(-(f(i(l(e(s)?)?)?)?)?)?)?)?)?", token) for token in args):
        return
    g.folder_rules_used = True
    folders, members, i = [None], [], 0
    while i < len(args):  # the folders of `-C` (by their place, not by their text) and the words that are packed
        token = args[i]
        if token in ("-C", "--directory", "--cd") and i + 1 < len(args):
            folders.append(args[i + 1])
            i += 1
        elif token.startswith(("--directory=", "--cd=")) or re.match(r"-C.", token):
            folders.append(token.split("=", 1)[1] if token.startswith("--") else token[2:])
        elif not token.startswith("-"):
            members.append(token)
        i += 1
    inside = None
    for member in members:
        for folder in folders:
            place = base if folder is None else g.resolve(folder, base)
            path = g.resolve(member, place)
            if path is not None and g.is_protected(path):
                g.add("AG-FS-RM-PROTECTED", "tar --remove-files %s" % member)
                return
            if path is not None and g.part_of_protected(path):
                inside = inside or member  # kept: a later member may be a whole protected folder
    if inside:
        g.add("AG-FS-RM-INSIDE-PROTECTED", "tar --remove-files %s" % inside)


def written_tokens(name, args, seg):
    """The command-line words that name files this command writes, deletes, moves or re-modes."""
    pos = positional(args)
    if name in ("rm", "unlink", "rmdir", "shred", "mv", "tee", "truncate", "touch", "mkdir"):
        return pos
    if name in ("tar", "bsdtar", "gtar"):
        return tar_folders(args)
    if name == "unzip":  # the folder an archive is unpacked into: `-d folder`, glued `-d.agent-brakes`
        return [args[i + 1] for i, t in enumerate(args[:-1]) if t == "-d"] + [t[2:] for t in args if t.startswith("-d") and len(t) > 2]
    if name in ("chmod", "chown", "chgrp"):
        return permission_targets(name, args)
    if name in ("cp", "install", "ln", "rsync"):
        for i, token in enumerate(args):
            if token == "-t" and i + 1 < len(args):
                return [args[i + 1]]
            if token.startswith("--target-directory="):
                return [token.split("=", 1)[1]]
        if name == "rsync" and pos and is_remote_rsync_place(pos[-1]):
            return []  # the target is on another machine
        return pos[-1:] if len(pos) > 1 else []
    if name == "sed" and any(re.fullmatch(r"-[A-Za-z]*i[A-Za-z.]*|--in-place(=.*)?", t) for t in args):
        return pos
    if name == "perl" and any(re.fullmatch(r"-[A-Za-z]*i[A-Za-z.]*", t) for t in args):
        return pos
    if name == "dd":
        return [t[3:] for t in args if t.startswith("of=")]
    if name in ("curl", "wget"):
        out = []
        writes, valued, longs = FETCH_OPTIONS[name]
        for i, token in enumerate(args):
            if token in longs and i + 1 < len(args):
                out.append(args[i + 1])
            elif token.startswith("--") and token.split("=", 1)[0] in longs:
                out.append(token.split("=", 1)[1])
            elif re.match(r"-[A-Za-z]", token):
                # A bundle of short options is read letter by letter, the way the program reads it. At a letter
                # that names a file or folder written, the rest of the word is that name, or the next word when
                # nothing is left (`-o file`, `-sSLo file`, `-ofile`). Another letter that takes a value ends the
                # bundle: the rest is its value (`-H"Accept: ..."`).
                for at, letter in enumerate(token[1:], 2):
                    if letter in writes:
                        if token[at:] or i + 1 < len(args):
                            out.append(token[at:] or args[i + 1])
                        break
                    if letter in valued:
                        break
        return out
    sub, sub_args = git_subcommand(seg)
    if sub in ("rm", "mv"):
        return positional(sub_args)
    return []


def check_writes(g, seg, name, args, base):
    for kind, target in redirect_targets(seg):
        if kind == "write":
            if DISK_DEVICE.match(target):
                g.add("AG-DISK-WRITE", "redirect to %s" % target)
            else:
                g.extend(classify_write(g, target, base))
        elif g.settings.get("protect_secrets_read", True):
            g.extend(classify_read(g, target, base))
    for token in written_tokens(name, args, seg):
        if DISK_DEVICE.match(token):
            g.add("AG-DISK-WRITE", "dd/write to %s" % token)
        else:
            g.extend(classify_write(g, token, base))


# ---- secret reads ----------------------------------------------------------------------------------
def option_values(args, short, longs):
    """The values of the options that name a file: `-f X`, `-fX`, `-rf X`, `--file=X`, `--fi X` (a long prefix)."""
    out = []
    for i, token in enumerate(args):
        if token == "--":
            break
        nxt = args[i + 1] if i + 1 < len(args) else None
        if token.startswith("--") and len(token) > 3:
            key, eq, value = token.partition("=")
            if any(full.startswith(key) for full in longs) and len(key) >= 4:
                if key in ("--rawfile", "--slurpfile") or any(f in ("--rawfile", "--slurpfile") and f.startswith(key) for f in longs):
                    # jq `--rawfile NAME FILE`: the file is the second word
                    if i + 2 < len(args):
                        out.append(args[i + 2])
                elif eq:
                    out.append(value)
                elif nxt is not None:
                    out.append(nxt)
        elif short and token.startswith("-") and not token.startswith("--") and len(token) > 1:
            body = token[1:]
            at = body.find(short)
            if at >= 0 and (at == 0 or body[:at].isalpha()):
                rest = body[at + 1:]
                if rest:
                    out.append(rest)  # `-fFILE`
                elif nxt is not None:
                    out.append(nxt)  # `-f FILE`, `-rf FILE`
    return out


def check_secret_reads(g, name, args, base):
    if not g.settings.get("protect_secrets_read", True):
        return
    targets = []
    if name in READERS:
        pos = positional(args)
        flags = [t for t in args if t.startswith("-")]
        has_script = any(t in ("-e", "-f", "--regexp", "--file") or t.startswith(("--regexp=", "--file=")) for t in flags)
        extra = []
        if name in GREPPERS + ("jq", "yq", "diff", "sdiff"):
            # Files given as option values, in every spelling getopt accepts: `-f FILE`, `-fFILE`, `-rf FILE`,
            # `--file=FILE`, `--fi FILE` (an unambiguous prefix of a long option).
            short, longs = {"jq": ("f", ("--from-file", "--rawfile", "--slurpfile")),
                            "yq": ("f", ("--from-file",)),
                            "diff": ("", ("--from-file", "--to-file")),
                            "sdiff": ("", ("--from-file", "--to-file"))}.get(name, ("f", ("--file",)))
            found = option_values(args, short, longs)
            extra += found
            if name in ("jq", "yq"):
                has_script = bool(found)  # only their own program-file options count (`-e` is exit status there)
            elif found and name not in ("diff", "sdiff"):
                has_script = True  # the patterns come from a file: every positional is a file to read
        if name in ("jq", "yq") and pos:
            # Scanned whatever the flags say, so no option can switch this check off.
            # A file named inside the expression (yq `load(".env")`) is read too. Every word is scanned: which one is
            # the expression depends on flags the guard may read differently from the tool.
            words = " ".join(pos)
            extra += [m.group(2) for m in re.finditer(r"""(['"])(.*?)\1""", words)]
            loads = re.findall(r"\bload\w*\s*\(([^)]*)\)", words)
            if any(not re.fullmatch(r"""\s*(['"])[^'"]*\1\s*""", arg) for arg in loads):
                g.add("AG-SECRET-READ", "%s loads a file whose name is built in the expression" % name)
            if name == "yq" and len(pos) == 1 and not has_script:
                has_script = True  # `yq file.yaml`: the one word is the file, the expression is the default
        if name in GREPPERS + ("awk", "sed", "jq", "yq") and not has_script:
            pos = pos[1:]  # the first word is the pattern or the script
        if name == "cp":
            pos = pos[:-1] if len(pos) > 1 else pos  # the last one is where it goes, not what is read
        targets = pos + extra
    elif name in ("curl", "wget"):
        for i, token in enumerate(args):
            found = re.search(r"@([^\s;]+)$", token)
            if found:
                targets.append(found.group(1))
            elif token in ("-T", "--upload-file", "--post-file", "--body-file") and i + 1 < len(args):
                targets.append(args[i + 1])
    for token in targets:
        g.extend(classify_read(g, token, base))


def check_env_dump(g, seg):
    if not g.settings.get("protect_secrets_read", True):
        return
    i = 0
    while i < len(seg) and (seg[i] in ("sudo", "command", "exec", "nohup", "time") or re.fullmatch(r"[A-Za-z_]\w*=.*", seg[i])):
        i += 1
    if i >= len(seg) or os.path.basename(seg[i]) not in ("env", "printenv"):
        return
    rest = seg[i + 1:]
    if os.path.basename(seg[i]) == "printenv":
        names = positional(rest)
        if not names or any(SECRET_VAR.search(n) for n in names):
            g.add("AG-SECRET-ENV-DUMP", "printenv")
    elif all(re.fullmatch(r"[A-Za-z_]\w*=.*", t, re.S) for t in positional(rest)):
        g.add("AG-SECRET-ENV-DUMP", "env")


def check_secret_echo(g, name, args):
    if name not in ("echo", "printf", "print") or not g.settings.get("protect_secrets_read", True):
        return
    for token in args:
        for found in re.finditer(r"\$\{?([A-Za-z_]\w*)", token):
            if SECRET_VAR.search(found.group(1)):
                g.add("AG-SECRET-ENV-DUMP", "echo of $%s" % found.group(1))
                return


# ---- destructive command classes -------------------------------------------------------------------
FIND_NEUTRAL = {"-delete", "-depth", "-xdev", "-mount", "-print", "-print0", "-prune", "-follow", "-daystart",
                "-noleaf", "-H", "-L", "-P", "-d"}


def check_find(g, args, base):
    i = 0
    while i < len(args) and args[i] in ("-H", "-L", "-P"):
        i += 1
    starts = []
    while i < len(args) and not args[i].startswith("-") and args[i] not in (ESCAPED["("], "!"):
        starts.append(args[i])
        i += 1
    rest = args[i:]
    delete = exec_rm = filtered = False
    j = 0
    while j < len(rest):
        token = rest[j]
        if token == "-delete":
            delete = True
        elif token in ("-exec", "-execdir", "-ok", "-okdir"):
            command = strip_wrappers(rest[j + 1:j + 4])
            if command and os.path.basename(command[0]) in RM_LIKE + ("shred",):
                exec_rm = True
            while j < len(rest) and rest[j] not in (ESCAPED[";"], "+"):
                j += 1
        elif token in ("-maxdepth", "-mindepth"):
            j += 1
        elif token.startswith("-") and token not in FIND_NEUTRAL:
            filtered = True
        j += 1
    if not (delete or exec_rm):
        return
    for start in starts or ["."]:
        path = g.resolve(restore_escapes(start), base)
        if path is None or g.is_scratch(path):
            continue
        if g.inside_guarded(path) or g.is_protected(path) or g.inside_protected(path):
            g.folder_rules_used = True
            g.add("AG-FS-FIND-DELETE-FILTERED" if filtered else "AG-FS-FIND-DELETE", "find %s" % start)
            return


XARGS_VALUE_FLAGS = set("nIPLsdEa")


def check_xargs(g, args, base):
    if g.is_scratch(base):
        return
    i = 0
    while i < len(args):
        token = args[i]
        if token == "--":
            i += 1
            break
        if not token.startswith("-"):
            break
        i += 2 if (len(token) == 2 and token[1] in XARGS_VALUE_FLAGS) else 1
    command = strip_wrappers(args[i:])
    if command and os.path.basename(command[0]) in RM_LIKE + ("shred",):
        recursive = has_short_flag(command[1:], "rR") or "--recursive" in command
        g.folder_rules_used = True
        g.add("AG-FS-XARGS-RM-RECURSIVE" if recursive else "AG-FS-XARGS-RM", "xargs %s" % os.path.basename(command[0]))


def check_disk(g, name, args, base):
    if name.startswith("mkfs") or name in ("mke2fs", "wipefs") or name.startswith("newfs"):
        g.add("AG-DISK-FORMAT", name)
    elif name == "diskutil":
        pos = [t.lower() for t in positional(args)]
        if pos[:1] and (pos[0].startswith(("erase", "secureerase", "zerodisk", "randomdisk", "partitiondisk", "reformat"))
                        or (pos[0] == "apfs" and len(pos) > 1 and pos[1].startswith("delete"))):
            g.add("AG-DISK-ERASE", "diskutil %s" % pos[0])
    elif name == "dd":
        for token in args:
            if token.startswith("of="):
                target = token[3:]
                if DISK_DEVICE.match(target):
                    g.add("AG-DISK-WRITE", "dd of=%s" % target)
                else:
                    path = g.resolve(target, base)
                    if path is not None and g.inside_protected(path):
                        g.add("AG-DISK-WRITE", "dd of=%s" % target)


def check_shred(g, args, base):
    for token in positional(args):
        path = g.resolve(token, base)
        if path is None or not g.is_scratch(path):
            g.add("AG-FS-SHRED", token)
            return


def check_recursive_permissions(g, name, args, base):
    if not (has_short_flag(args, "R") or "--recursive" in args):
        return
    for token in permission_targets(name, args):
        path = g.resolve(token, base)
        if path is not None and g.is_root_like(path):
            g.add("AG-FS-CHMOD-RECURSIVE", "%s -R %s" % (name, token))
            return


def check_truncate(g, args, base):
    files = [t for t in positional(args) if not SIZE_VALUE.match(t)]
    zero = any(t in ("0", "-s0", "--size=0") for t in args) or "-s" in args and "0" in args
    if not zero or g.is_scratch(base) or not g.inside_guarded(base):
        return
    if len(files) >= 3 or any(re.search(r"[*?\[]", t) for t in files):
        g.folder_rules_used = True
        g.add("AG-FS-TRUNCATE-MANY", "truncate -s 0 on %d names" % len(files))


# ---- one-line interpreter scripts ------------------------------------------------------------------
def inline_code(name, args):
    """The code string given with -c / -e, or None."""
    if not INTERPRETERS.match(name):
        return None
    kind = "python" if name.startswith("python") else ("node" if name.startswith("node") else name)
    for i, token in enumerate(args[:-1]):
        if token in CODE_FLAGS.get(kind, ()):
            return args[i + 1]
        if kind in ("perl", "ruby") and re.fullmatch(r"-[A-Za-z]*[eE]", token):
            return args[i + 1]
    return None


def check_interpreter(g, name, args, base):
    check_interpreter_code(g, name, inline_code(name, args), base)


def check_interpreter_code(g, name, code, base):
    if not code:
        return
    literals = [m.group(2) for m in re.finditer(r"""(['"])(.*?)\1""", code)]
    literals += re.findall(r"\brm(?:\.exe)?\s+(?:-\S+\s+)*([^\s'\";)`]+)", code, re.I)  # `system("rm -rf /")`
    # Windows: a text of the script as Windows would open it (`done: ` is `done`, `.env ` is `.env`); see windows_name
    literals = [windows_name(literal) for literal in literals]
    if any(leads_to_key(g, literal, base) for literal in literals):
        g.add("AG-SECRET-KEY-READ", "%s names %s" % (name, KEY_NAME))  # read or write: the key is the owner's
    elif g.settings.get("protect_secrets_read", True):
        # A one-line script that names a secret file may print it (`open('.env').read()`): the owner decides.
        for literal in literals:
            found = [r for r in classify_read(g, literal, base) if r[0] == "AG-SECRET-READ"]
            if found:
                g.add("AG-SECRET-READ", "%s names %s" % (name, found[0][1]))
                break
    # The approval record is the owner's. A script that names it together with `config` may be the agent approving
    # changed gates through an interpreter instead of through git itself. No exception for scripts that look like a
    # read: the guard cannot tell what the script really runs. Reading the approvals is done with git directly.
    if re.search(r"insurance\.(trusted|allowenvconfig)", code, re.I) and re.search(r"config", code, re.I):
        g.add("AG-BYPASS-TRUST", "%s writes the approval record (insurance.trusted)" % name)
    if CODE_WRITE.search(code):
        for literal in literals:
            for rule, detail in classify_write(g, literal, base):
                if rule.startswith("AG-SELF") or rule == "AG-CHECKCFG-EDIT":
                    g.add(rule, detail)
    if not deletes(name, code):
        return
    # For a deletion also the quoted text inside quoted text, and the argument of a delete call written inside a
    # string (`exec('shutil.rmtree("src")')`, `"#{FileUtils.rm_rf("src")}"`). Only here: the other checks keep the
    # plain list, so a script that edits a file is not asked about for every path named in the text it pastes.
    deleted = literals + code_literals(code) + [m.group(2) for m in DELETE_ARGUMENT.finditer(code)]
    deleted += [t.replace("\\/", "/") for t in deleted if "\\/" in t]  # `"src\/app"` inside a perl s/// is src/app
    for literal in deleted:
        path = g.resolve(literal, base)
        if path is not None and (g.is_protected(path) or g.inside_protected(path)):
            g.add("AG-INTERP-DELETE", "%s deletes %s" % (name, literal))
            return
    if CODE_HOME_OR_CWD.search(code):
        g.add("AG-INTERP-DELETE", "%s deletes a path built from the home or working folder" % name)


# ---- SQL, clouds, containers -----------------------------------------------------------------------
def destructive_sql(text):
    if SQL_BAD.search(text):
        return True
    for statement in text.split(";"):
        if re.search(r"\bDELETE\s+FROM\b", statement, re.I) and not re.search(r"\bWHERE\b", statement, re.I):
            return True
    return False


def check_cloud(g, name, args):
    pos = [t.lower() for t in positional(args)]
    flags = [t.lower() for t in args if t.startswith("-")]
    detail = None
    if name in ("docker", "podman"):
        if pos[:2] == ["system", "prune"] and (has_short_flag(args, "a") or "--all" in flags or "--volumes" in flags):
            detail = "docker system prune -a"
        elif pos[:2] in (["volume", "rm"], ["volume", "prune"]):
            detail = "docker volume %s" % pos[1]
    elif name == "kubectl":
        if pos[:1] == ["delete"] and (pos[1:2] in (["namespace"], ["namespaces"], ["ns"]) or "--all" in flags
                                      or "--all-namespaces" in flags):
            detail = "kubectl delete %s" % " ".join(pos[1:2])
    elif name in ("terraform", "tofu"):
        if pos[:1] == ["destroy"] or (pos[:1] == ["apply"] and "-destroy" in flags):
            detail = "%s destroy" % name
    elif name == "aws":
        if pos[:2] == ["s3", "rb"] and "--force" in flags:
            detail = "aws s3 rb --force"
        elif pos[:2] == ["s3", "rm"] and "--recursive" in flags:
            detail = "aws s3 rm --recursive"
    elif name == "gcloud":
        if "delete" in pos:
            detail = "gcloud ... delete"
    elif name == "redis-cli":
        if any(t.upper() in ("FLUSHALL", "FLUSHDB") for t in args):
            g.add("AG-SQL-DESTRUCTIVE", "redis-cli flush")
    if detail:
        g.add("AG-CLOUD-DESTRUCTIVE", detail)


# ---- git (the classes beyond reset/clean/force push) -----------------------------------------------
def check_git_extra(g, seg, base):
    sub, args = git_subcommand(seg)
    if sub is None:
        return
    flags = [t for t in args if t.startswith("-")]
    pos = positional(args)
    names = "|".join(re.escape(b) for b in g.settings["protected_branches"]) or "(?!)"
    if sub == "push":
        if any(re.fullmatch(r"--mi(r(r(o(r)?)?)?)?", t) for t in flags):
            g.add("AG-GIT-PUSH-MIRROR", "")
        refs = pos[1:]
        deleting = "--delete" in flags or has_short_flag(args, "d") or any(r.startswith(":") for r in refs)
        if deleting and any(re.search(r"(^|[:+/])(%s)$" % names, r) for r in refs):
            g.add("AG-GIT-PUSH-DELETE", "")
        return
    place = g.git_place(seg, base)
    if g.is_scratch(place) or (place is not None and not g.inside_guarded(place)):
        return
    found = None
    if sub == "filter-branch" or (sub == "filter-repo" and "--analyze" not in flags):
        found = ("AG-GIT-REWRITE-HISTORY", "git %s" % sub)
    elif sub == "reflog" and pos[:1] == ["delete"] or (sub == "reflog" and pos[:1] == ["expire"]
                                                      and any("now" in t for t in flags)):
        found = ("AG-GIT-REFLOG-EXPIRE", "git reflog %s" % pos[0])
    elif sub == "gc" and any(re.fullmatch(r"--prune=(now|all)", t) for t in flags):
        found = ("AG-GIT-REFLOG-EXPIRE", "git gc --prune=now")
    elif sub == "update-ref" and "-d" in args and any(re.search(r"refs/heads/(%s)$" % names, t) for t in args):
        found = ("AG-GIT-UPDATE-REF-DELETE", "")
    elif sub == "worktree" and pos[:1] == ["remove"] and ("--force" in flags or has_short_flag(args, "f")):
        found = ("AG-GIT-WORKTREE-FORCE", "")
    if found:
        g.folder_rules_used = True
        g.add(*found)


# ---- entry points ----------------------------------------------------------------------------------
def check_segment(g, seg, base):
    guard_ops.check_segment(g, seg)
    check_env_dump(g, seg)  # before the name check: a bare `env` has no command left once wrappers are stripped
    name, args = command_name(seg)
    if not name:
        return
    check_writes(g, seg, name, args, base)
    check_secret_echo(g, name, args)
    check_secret_reads(g, name, args, base)
    check_git_extra(g, seg, base)
    check_disk(g, name, args, base)
    if name in ("tar", "bsdtar", "gtar"):
        check_tar_removes(g, args, base)
    if name == "find":
        check_find(g, args, base)
    elif name == "xargs":
        check_xargs(g, args, base)
    elif name == "shred":
        check_shred(g, args, base)
    elif name in ("chmod", "chown", "chgrp"):
        check_recursive_permissions(g, name, args, base)
    elif name == "truncate":
        check_truncate(g, args, base)
    else:
        check_interpreter(g, name, args, base)
        check_cloud(g, name, args)
        guard_data.check_segment(g, seg, name, args)
    windows_shell = re.sub(r"\.exe$", "", name.lower())
    if windows_shell in ("cmd", "powershell", "pwsh"):
        import guard_powershell  # only a hand-off to cmd or PowerShell pays for loading it
        guard_powershell.check_from_shell(g, windows_shell, args, base)
    if name in SQL_CLIENTS:
        g.sql_client = True
    if name in SHELLS + ("eval", "source", "."):
        for token in args:
            if re.match(r"^(\$\(|`)\s*(curl|wget)\b", token):
                g.add("AG-NET-PIPE-SHELL", "a shell runs the output of a download")
            if re.match(r"^(\$\(|`)", token) and DECODED_TEXT.search(token):
                g.add("AG-DECODE-PIPE-SHELL", "a shell runs decoded text")


def check_sql(g, command):
    """Destructive SQL in a command that starts a database client (anywhere in a pipeline)."""
    if getattr(g, "sql_client", False) and destructive_sql(command):
        g.add("AG-SQL-DESTRUCTIVE", "destructive statement in a database client command")


# A decoder that turns hidden text back into a command: base64/base32/basenc with a decode flag, xxd -r, openssl ... -d,
# uudecode. Used for `bash -c "$(echo ... | base64 -d)"`; the pipeline form is checked with is_decoder.
DECODED_TEXT = re.compile(r"\b(base64|base32|basenc|gbase64)\b[^|;&)]*\s(-[a-zA-Z]*[dD][a-zA-Z]*|--decode)\b"
                          r"|\bxxd\b[^|;&)]*\s-(r|revert)\b|\bopenssl\b[^|;&)]*\s-d\b|\buudecode\b")


RUNNERS_OF_FILES = re.compile(r"^(python[\d.]*|perl|ruby|node|nodejs)$")


def check_process_substitution(g, tokens):
    """`bash <(curl ...)`, `bash < <(curl ...)`, `python3 <(curl ...)`: a shell or an interpreter runs a download that
    nobody read. `diff <(curl ...) file` and `python3 report.py < <(curl ...)` only read data and pass."""
    for i in range(len(tokens) - 2):
        name = os.path.basename(program_form(tokens[i]))
        if not (name in SHELLS + ("source", ".", "eval") or RUNNERS_OF_FILES.match(name)):
            continue
        j = i + 1
        while j < len(tokens) and tokens[j].startswith("-") and tokens[j] != "-":
            j += 1  # options of the shell or the interpreter (`bash -x`)
        if j < len(tokens) and tokens[j] in ("<", "0<"):
            j += 1
        if j + 1 < len(tokens) and tokens[j] == "<(" and os.path.basename(program_form(tokens[j + 1])) in ("curl", "wget"):
            g.add("AG-NET-PIPE-SHELL", "%s runs a download through <(...)" % name)
            return
