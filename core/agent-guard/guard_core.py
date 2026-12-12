"""Core of the agent guard: reads one hook event, runs the checks, answers.

Use `agent_guard.py` as the hook (a thin launcher that also answers when this module cannot be loaded).
The answer is a JSON object with `permissionDecision` "deny" or "ask" and a plain reason, or nothing at all
(the command goes on to the normal permission flow). Standard library only.
"""
import json
import os
import re
import sys

import guard_checks  # noqa: E402
from guard_parse import INSTALL_FOLDERS, is_remote_rsync_place  # noqa: E402
import guard_insurance  # noqa: E402
import guard_log  # noqa: E402
from guard_files import (DEFAULT_CHECK_CONFIGS, DEFAULT_SECRET_FILES, FILE_TOOLS, SECRET_FILES_ALLOW,  # noqa: E402
                         check_file_tool)
from guard_parse import (ASSIGNMENT, command_of, is_mcp, SEPARATORS, SHELLS, shell_scripts, commit_skips_checks, fold, git_subcommand,  # noqa: E402
                         gpath, interpreter_heredocs, is_git, odd_spelling, protect_escapes, segments, share_form,
                         strip_heredocs, strip_wrappers, to_fs, to_guard, unplaced, words)
from guard_rules import UNCONFIGURED_TEXT, build_decision, rule_info  # noqa: E402

TEMP_PREFIXES = ("/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/")
HOME_FOLDERS = (".ssh", ".gnupg", ".claude", "Library", "Documents", "Desktop", "Downloads", "Pictures")
REBUILT_FOLDERS = {"__pycache__", "node_modules", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".cache"}
# A command longer than this is not read at all: the guard asks a person instead (AG-INPUT-TOO-LONG). A hook that runs
# out of time lets the command through, so the time of an answer must not depend on what the agent writes. Most of the
# reading is linear, but a few patterns are not (many here-documents that never end), and a linear reading is still
# too slow on a slow machine when a command is made of thousands of commands. The limits keep the worst known shape
# near half a second on a Mac. Long text for a file belongs in the Write tool, which this limit does not touch.
MAX_COMMAND_CHARS = 50000
MAX_SEGMENTS = 5000  # commands in one call, nested ones counted; each is checked a dozen ways, so the time grows with them
MAX_HEREDOCS = 100  # here-documents in one command; each one that never ends is searched for to the end of the text
SHELL_TOOLS = ("Bash", "PowerShell", "Monitor")  # Monitor runs a background shell command: judged like Bash
HOOK_DISABLE_VARIABLES = ("HUSKY", "LEFTHOOK")  # `NAME=0` in front of git turns the hook runner off
DEFAULTS = {
    "protected_paths": [],
    "guarded_roots": [],
    "scratch_dirs": ["worktrees", ".claude/worktrees"],
    "protected_branches": ["main", "master"],
    "block_git_add_all": False,
    "on_error": "ask",
    "strictness": "normal",
    "journal": True,
    "journal_command_chars": 200,
    "log_input": "masked",
    "protect_guard_files": True,
    "check_config_files": DEFAULT_CHECK_CONFIGS,
    "protect_secrets_read": True,
    "secret_files": DEFAULT_SECRET_FILES,
    "secret_files_allow": SECRET_FILES_ALLOW,
}
CHOICES = {"on_error": ("ask", "allow", "deny"), "strictness": ("normal", "strict"),
           "log_input": ("masked", "hash", "none")}
INTERPRETER_SINK = re.compile(r"^(python[\d.]*|perl|ruby|node|nodejs)$")
STDIN_NAMES = ("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0")


def is_decoder(stage):
    """A pipeline stage that turns hidden text back into a command: `base64 -d` (also `--decode`, `-D`, base32, basenc),
    `xxd -r`, `openssl ... -d`, `uudecode`."""
    core = strip_wrappers(stage)
    if not core:
        return False
    name, args = gpath.basename(core[0]).lower(), core[1:]
    if name.endswith(".exe"):
        name = name[:-4]
    if name in ("base64", "base32", "basenc", "gbase64"):
        return any(a == "--decode" or re.fullmatch(r"-[a-zA-Z]*[dD][a-zA-Z]*", a) for a in args)
    if name == "xxd":
        return any(a in ("-r", "-revert") or re.fullmatch(r"-[a-zA-Z]*r[a-zA-Z]*", a) for a in args)
    if name == "openssl":
        return "-d" in args
    return name == "uudecode"


HERE = gpath.dirname(gpath.abspath(__file__))


def project_folder():
    """The project folder: $CLAUDE_PROJECT_DIR, else the folder above `.agent-brakes` (or the older `.agent-core`)
    that holds this guard, else ''.

    The folder the agent's command runs in is NOT used: an agent could plant a settings file in a sub-folder.
    """
    env = os.environ.get("CLAUDE_PROJECT_DIR", "")
    if env:
        return to_guard(env)
    parts = gpath.realpath(to_guard(HERE)).split(gpath.sep)
    for folder in INSTALL_FOLDERS:
        if folder in parts:
            return gpath.sep.join(parts[:len(parts) - 1 - parts[::-1].index(folder)]) or gpath.sep
    return ""


def find_settings_file(project_dir):
    """`$INSURANCE_CONFIG`, else `insurance.config.json` in the project folder. Never the working folder."""
    candidates = [to_guard(os.environ.get("INSURANCE_CONFIG", ""))]
    if project_dir:
        candidates.append(gpath.join(to_guard(project_dir), "insurance.config.json"))
    return next((p for p in candidates if p and gpath.isfile(p)), None)


def load_settings(project_dir, cwd):
    """Returns (settings dict with defaults, section_found, project root).

    The settings file is `insurance.config.json`: the path in $INSURANCE_CONFIG, else the project folder.
    The project root is the folder that holds the file, else the project folder, else the working folder.
    A `project_root` setting may only name the project folder or a folder inside it; one that points
    outside is ignored and `settings["_notes"]` says so.
    """
    project_dir, cwd = to_guard(project_dir or ""), to_guard(cwd or "")
    path = find_settings_file(project_dir)
    section, root, notes = None, project_dir or cwd, []
    if path:
        try:
            with open(to_fs(path), encoding="utf-8") as handle:
                section = json.load(handle).get("agent_guard")
        except (OSError, ValueError, AttributeError):
            section = None  # unreadable settings: behave as "not configured", say so
        root = gpath.dirname(gpath.abspath(path))
    settings = dict(DEFAULTS)
    if isinstance(section, dict):
        settings.update({k: v for k, v in section.items() if k in DEFAULTS})
        wanted = section.get("project_root")
        if isinstance(wanted, str) and wanted:
            fence = gpath.realpath(project_dir or root)
            target = gpath.realpath(gpath.join(root, gpath.expanduser(to_guard(wanted))))
            if target == fence or (target + "/").startswith(fence.rstrip("/") + "/"):
                root = target
            else:
                notes.append("the `project_root` setting points outside the project folder and is ignored")
    for key, allowed in CHOICES.items():
        if settings[key] not in allowed:
            settings[key] = DEFAULTS[key]
    for key in ("protected_paths", "guarded_roots", "scratch_dirs", "protected_branches", "check_config_files",
                "secret_files", "secret_files_allow"):
        if not isinstance(settings[key], list):
            settings[key] = DEFAULTS[key]
    settings["_notes"] = notes
    return settings, isinstance(section, dict) and bool(settings["protected_paths"]), root


RSYNC_SHORT_VALUE = ("-e", "-f", "-T", "-B", "-M")
RSYNC_LONG_VALUE = ("--rsh", "--exclude", "--include", "--filter", "--exclude-from", "--include-from", "--files-from",
                    "--backup-dir", "--suffix", "--log-file", "--temp-dir", "--partial-dir", "--link-dest",
                    "--compare-dest", "--copy-dest", "--rsync-path", "--chmod", "--chown", "--usermap", "--groupmap",
                    "--password-file", "--out-format", "--log-file-format", "--max-size", "--min-size", "--timeout",
                    "--contimeout", "--port", "--bwlimit", "--remote-option", "--info", "--debug", "--skip-compress")


class Guard:
    def __init__(self, cwd, project_dir):
        self.cwd = gpath.realpath(gpath.normpath(to_guard(cwd)))
        self.settings, self.configured, root = load_settings(project_dir, self.cwd)
        self.home = gpath.realpath(gpath.expanduser("~"))
        self.root = gpath.realpath(root)
        self.variables = {}
        self.segments_read = 0
        self.made_links = []
        self.gate_env_set = self.gate_env_export = self.gate_env_bare = self.allexport = self.git_seen = False
        self.findings = []
        self.errors = []
        self.sql_client = False
        self.folder_rules_used = False
        self.guarded_roots = [self.root] + [self.resolve(r, self.root) or "" for r in self.settings["guarded_roots"]]
        self.guarded_roots = [r for r in self.guarded_roots if r]
        self.protected_exact = {self.root + "/.git"}
        for item in self.settings["protected_paths"]:
            resolved = self.resolve(str(item), self.root)
            if resolved:
                self.protected_exact.add(resolved)
        self.protected_named = sorted(self.protected_exact - {self.root + "/.git"})  # the folders of the settings
        self.protected_exact |= {gpath.join(self.home, name) for name in HOME_FOLDERS}
        self.git_dirs = self.find_git_dirs()
        self.ready = True  # from here on a path that cannot be placed is a finding, not a note about the settings

    def add(self, rule, detail=""):
        self.findings.append((rule, detail))

    def extend(self, items):
        for rule, detail in items:
            self.add(rule, detail)

    def safely(self, function, *arguments):
        """Run one check; a failure is recorded as an internal error, never swallowed."""
        try:
            function(*arguments)
        except Exception as exc:
            self.errors.append("%s in %s" % (type(exc).__name__, getattr(function, "__name__", "check")))

    def find_git_dirs(self):
        found = []
        for root in self.guarded_roots:
            git_dir = guard_log.find_git_dir(to_fs(root))  # the journal module works on system paths
            if not git_dir:
                continue
            git_dir = to_guard(git_dir)
            found.append(gpath.realpath(git_dir))
            try:  # a worktree keeps its hooks and config in the main git folder
                with open(to_fs(gpath.join(git_dir, "commondir")), encoding="utf-8") as handle:
                    common = to_guard(handle.read().strip())
                found.append(gpath.realpath(gpath.join(git_dir, common)))
            except OSError:
                pass
        return found

    # ---- paths -------------------------------------------------------------------------------
    def resolve(self, token, base):
        """Absolute path, or None when the path holds a variable or substitution (we cannot know where it leads)."""
        def substitute(match):
            name, tail = match.group(1) or match.group(3), match.group(2) or match.group(4) or ""
            value = self.variables.get(name)
            if value is None or "$" in value or "`" in value:
                return match.group(0)
            for _ in range(tail.count(":h")):  # zsh modifier: the folder above
                value = gpath.dirname(value.rstrip("/")) or ("/" if value.startswith("/") else ".")
            return value
        written = token
        token = share_form(token)  # Windows: the `$` of `\\host\C$` is a share name, not a variable
        if odd_spelling(token):
            return self.cannot_place(written)
        token = re.sub(r"\$(?:\{([A-Za-z_]\w*)((?::h)*)\}|([A-Za-z_]\w*)((?::h)*)(?![\w{\[]|:[A-Za-z&]))",
                       substitute, token)
        token = re.sub(r"^\$\{?HOME\}?(?=/|$)", "~", token)
        if "$" in token or "`" in token:
            return None
        token = gpath.expanduser(to_guard(token))
        if odd_spelling(token):  # again: a variable may have brought the spelling in
            return self.cannot_place(written)
        if not gpath.isabs(token):
            if base is None:
                return None
            token = gpath.join(base, token)
        token = gpath.normpath(token)
        if unplaced(token):
            return self.cannot_place(written)
        return gpath.realpath(token)

    def cannot_place(self, written):
        """Windows: a path in a spelling the guard cannot tie to a file on a disk (another computer, a volume or
        device name, a data stream, a folder of Git Bash alone). It may be another name of a protected file, so it
        is never compared as text: a person decides. While the settings are being read, the entry is ignored and the
        answer says so. Returns None, like a path with an unknown variable."""
        if getattr(self, "ready", False):
            self.add("AG-PATH-UNKNOWN-FORM", written)
        else:
            self.settings["_notes"] = list(self.settings.get("_notes", [])) + [
                "the path %r in the settings is written in a form the guard cannot place on a disk and is ignored" % written]
        return None

    def related_to_roots(self, path):
        """True if the path is, holds, or lies inside the home folder or the project root."""
        low = fold(path).rstrip("/") + "/"
        for root in [self.home, self.root] + self.guarded_roots:
            r = fold(root).rstrip("/") + "/"
            if low.startswith(r) or r.startswith(low):
                return True
        return False

    def is_temporary(self, path):
        return (fold(path) + "/").startswith(TEMP_PREFIXES) and not self.related_to_roots(path)

    def is_scratch(self, path):
        """A place that holds only this session's work: a temp folder or an own working copy."""
        if path is None:
            return False
        if self.is_temporary(path):
            return True
        low = fold(path) + "/"
        return any(low.startswith(fold(root).rstrip("/") + "/") for root in self.scratch_roots())

    def scratch_roots(self):
        """The folders named in `scratch_dirs`, from the literal path (links are NOT followed): a path from the project
        root, `~/...` or an absolute path. Never a bare name matched anywhere inside a path. An entry that would make
        something protected "temporary" is ignored and the answer says so: the project root or a folder above it, the
        home folder or a folder that holds it, a protected folder or one that holds it, or a path with a link in it."""
        if getattr(self, "_scratch", None) is not None:
            return self._scratch
        roots = []
        protected = [self.home, self.root] + self.guarded_roots + sorted(self.protected_exact)
        for name in self.settings["scratch_dirs"]:
            path = gpath.expanduser(to_guard(str(name)))
            literal = gpath.normpath(path if gpath.isabs(path) else gpath.join(self.root, path))
            why = None
            inside = [p for p in sorted(self.protected_exact) if fold(literal).startswith(fold(p).rstrip("/") + "/")]
            if inside or ".git" in literal.split(gpath.sep):
                why = "it lies inside a protected folder or a .git folder"
            elif any(fold(p) == fold(literal) or fold(p).startswith(fold(literal).rstrip("/") + "/") for p in protected):
                why = "it is, or holds, the project root, the home folder or a protected folder"
            else:
                walked = gpath.sep
                for part in literal.split(gpath.sep):
                    walked = gpath.join(walked, part)
                    if gpath.islink(walked):
                        why = "a part of the path is a link"
                        break
            if why:
                self.settings["_notes"] = list(self.settings.get("_notes", [])) + [
                    "the `scratch_dirs` entry %r is ignored: %s" % (str(name), why)]
            else:
                roots.append(literal)
        self._scratch = roots
        return roots

    def is_protected(self, path):
        if self.is_temporary(path):
            return False
        low = fold(path)
        roots = [fold(r) for r in [self.home, self.root] + self.guarded_roots]
        if any(r == low or r.startswith(low.rstrip("/") + "/") for r in roots):
            return True  # the root itself, or something that holds it: deleting it deletes everything
        exact = {fold(p) for p in self.protected_exact}
        if low in exact or any(p.startswith(low.rstrip("/") + "/") for p in exact):
            return True
        return gpath.basename(low) == ".git" and "/node_modules/" not in low

    def is_root_like(self, path):
        """The project root, the home folder, a folder that holds them, or a `.git` folder (not other protected folders)."""
        if self.is_temporary(path):
            return False
        low = fold(path)
        roots = [fold(r) for r in [self.home, self.root] + self.guarded_roots]
        return any(r == low or r.startswith(low.rstrip("/") + "/") for r in roots) or gpath.basename(low) == ".git"

    def inside_protected(self, path):
        """True if the path lies inside a protected folder (not only when it is one)."""
        if self.is_temporary(path):
            return False
        low = fold(path) + "/"
        return any(low.startswith(fold(p).rstrip("/") + "/") for p in self.protected_exact)

    def part_of_protected(self, path):
        """True for a folder that is there and lies inside a folder the settings protect: deleting `docs/img` deletes
        a part of `docs`. Not for the folders the guard protects on its own (a project may lie inside `~/Documents`),
        and not for a cache that is built again (`src/__pycache__`)."""
        if self.is_temporary(path) or not gpath.isdir(path):
            return False
        low = fold(path)
        inside = [low[len(fold(p).rstrip("/")) + 1:] for p in self.protected_named
                  if low.startswith(fold(p).rstrip("/") + "/")]
        return any(not set(rest.split("/")) & REBUILT_FOLDERS for rest in inside)

    def inside_guarded(self, path):
        return any((fold(path) + "/").startswith(fold(r).rstrip("/") + "/") for r in self.guarded_roots)

    # ---- destructive commands ----------------------------------------------------------------
    def check_rm(self, seg, base):
        s = strip_wrappers(seg)
        if not s or gpath.basename(s[0]) != "rm":
            return
        flags, targets, end = "", [], False
        for token in s[1:]:
            if not end and token == "--":
                end = True
            elif not end and token.startswith("--"):
                flags += "r" if token == "--recursive" else ""
            elif not end and token.startswith("-") and len(token) > 1:
                flags += token[1:]
            else:
                targets.append(token)
        if not re.search(r"[rR]", flags):
            return
        self.folder_rules_used = True
        for target in targets:
            star = target.rstrip("/").endswith("*") or target in (".", "./")
            stem = re.sub(r"/?\*+$", "", target.rstrip("/")) or ("/" if target.startswith("/") else ".")
            path = self.resolve(stem, base)
            if path is None:
                continue
            if any(fold(path + "/").startswith(fold(link).rstrip("/") + "/") for link in self.made_links):
                self.add("AG-FS-RM-PROTECTED", "%s: through a link made earlier in the same command" % target)
                continue
            if star and base is not None and fold(path) == fold(gpath.realpath(base)) and not self.is_scratch(path):
                self.add("AG-FS-RM-WILDCARD", target)
            elif self.is_protected(path):
                self.add("AG-FS-RM-PROTECTED", target)
            elif self.part_of_protected(path):
                self.add("AG-FS-RM-INSIDE-PROTECTED", target)

    def check_rsync_delete(self, seg, base):
        """`rsync --delete SRC DEST` deletes in DEST everything SRC lacks: an empty or wrong source wipes DEST."""
        s = strip_wrappers(seg)
        if not s or gpath.basename(s[0]) != "rsync":
            return
        places, flags, end, skip = [], [], False, False
        for token in s[1:]:
            if skip:
                skip = False
            elif end or token == "-" or not token.startswith("-"):
                places.append(token)
            elif token == "--":
                end = True
            else:
                flags.append(token)
                # an option that takes its value as the next word: `-e ssh`, `--exclude .keep`
                skip = token in RSYNC_SHORT_VALUE or token in RSYNC_LONG_VALUE
        if not any(re.fullmatch(r"--del(ete(-[a-z]+)?)?", t) for t in flags):
            return
        if any(t == "--dry-run" or re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", t) for t in flags):
            return
        if len(places) < 2:
            return
        self.folder_rules_used = True
        dest = places[-1]
        if is_remote_rsync_place(dest):
            return  # another machine
        path = self.resolve(dest.rstrip("/") or "/", base)
        if path is not None and self.is_protected(path):
            self.add("AG-FS-RSYNC-DELETE", dest)
        elif path is not None and self.part_of_protected(path):
            self.add("AG-FS-RM-INSIDE-PROTECTED", "rsync --delete into %s" % dest)

    def git_place(self, seg, base):
        """The folder git will act in: `-C path`, `--work-tree`, `GIT_DIR` or the current one."""
        i = next((k for k, t in enumerate(seg) if is_git(t)), None)
        if i is None:
            return base
        place = base

        def take(value, place):
            where = self.resolve(re.sub(r"/\.git/?$", "", value), place)
            in_guarded = place is not None and not self.is_scratch(place) and self.inside_guarded(place)
            return place if in_guarded else where  # from a guarded place a flag cannot lead out of it

        for name in ("GIT_WORK_TREE", "GIT_DIR"):
            if name in self.variables:
                place = take(self.variables[name], place)
        for token in seg[:i]:
            found = re.fullmatch(r"GIT_(WORK_TREE|DIR)=(.*)", token)
            if found:
                place = take(found.group(2), place)
        i += 1
        while i + 1 < len(seg) and seg[i].startswith("-"):
            if seg[i] == "-C":
                place = self.resolve(seg[i + 1], place) or place
                i += 2
            elif seg[i] in ("--work-tree", "--git-dir"):
                place = take(seg[i + 1], place)
                i += 2
            elif re.match(r"--(work-tree|git-dir)=", seg[i]):
                place = take(seg[i].split("=", 1)[1], place)
                i += 1
            elif seg[i] in ("-c", "--namespace", "--exec-path", "--config-env"):
                i += 2
            else:
                i += 1
        return place

    def check_git_danger(self, seg, base):
        sub, args = git_subcommand(seg)
        if sub is None:
            return
        flags = [t for t in args if t.startswith("-")]
        short = "".join(t[1:] for t in flags if not t.startswith("--"))
        if sub == "push":
            force = any(re.fullmatch(r"--f(o(r(c(e(-with-lease|-if-includes|-w[a-z-]*|-i[a-z-]*)?)?)?)?)?(=.*)?", t)
                        for t in flags) or "f" in short
            branches = [t for t in args if not t.startswith("-")][1:]
            names = "|".join(re.escape(b) for b in self.settings["protected_branches"]) or "(?!)"
            on_protected = any(re.search(r"(^|[:+/])(%s)$" % names, b) for b in branches)
            plus = any(b.startswith("+") for b in branches)
            if (force and (on_protected or not branches)) or (plus and on_protected):
                self.add("AG-GIT-FORCE-PUSH", "")
            return
        place = self.git_place(seg, base)
        if self.is_scratch(place):
            return
        if place is not None and not self.inside_guarded(place):
            return  # a clone elsewhere is not ours to guard
        # The note "folder protection is not set up" is for commands the folder rules are about
        # (reset, clean, whole-tree checkout/restore, stash clear, branch deletion), not for `git status`.
        wipes = (sub in ("reset", "clean")
                 or (sub in ("checkout", "restore") and any(t in (".", ":/", "./") for t in args if not t.startswith("-")))
                 or (sub == "stash" and args[:1] in (["clear"], ["drop"]))
                 or (sub == "branch" and ("d" in short or "D" in short or any(t.startswith("--d") for t in flags))))
        if wipes:
            self.folder_rules_used = True
        if sub == "reset" and any(re.fullmatch(r"--h(a(r(d)?)?)?", t) for t in flags):
            self.add("AG-GIT-RESET-HARD", "")
        elif sub == "clean":
            forced = "f" in short or any(re.fullmatch(r"--f(o(r(c(e)?)?)?)?", t) for t in flags)
            dry = "n" in short or any(re.fullmatch(r"--d(r(y(-(r(u(n)?)?)?)?)?)?", t) for t in flags)
            if forced and not dry:
                self.add("AG-GIT-CLEAN", "")
        elif sub in ("checkout", "restore") and any(t in (".", ":/", "./") for t in args if not t.startswith("-")):
            only_index = sub == "restore" and any(t in ("--staged", "-S") for t in flags) \
                and not any(t in ("--worktree", "-W") for t in flags)
            if not only_index:
                self.add("AG-GIT-DISCARD-ALL", "git %s ." % sub)
        elif sub == "stash" and args[:1] == ["clear"]:
            self.add("AG-GIT-STASH-CLEAR", "")
        elif sub == "stash" and args[:1] == ["drop"]:
            self.add("AG-GIT-STASH-DROP", " ".join(args[1:2]))
        elif sub == "branch":
            delete = "d" in short or "D" in short or any(re.fullmatch(r"--d(e(l(e(t(e)?)?)?)?)?", t) for t in flags)
            force = "f" in short or "D" in short or any(re.fullmatch(r"--f(o(r(c(e)?)?)?)?", t) for t in flags)
            if delete and force:
                self.add("AG-GIT-BRANCH-FORCE-DELETE", "")
        elif sub == "add" and self.settings["block_git_add_all"]:
            paths = [t for t in args if not t.startswith("-")]
            all_flag = any(re.fullmatch(r"-A|--al?l?", t) for t in flags) or "A" in short
            if any(t in (".", ":/", "./") for t in paths) or (all_flag and not paths):
                self.add("AG-GIT-ADD-ALL", "")

    def check_download_pipe(self, text):
        """`curl ... | sh`: a download fed straight into a shell or an interpreter that reads its input. The same for
        text that was decoded first (`base64 -d | sh`): nobody can read what runs, so a person is asked."""
        chain, stage = [], []
        for token in words(text) + [";"]:
            if token == "|":
                chain.append(stage)
                stage = []
            elif token in SEPARATORS:
                chain.append(stage)
                names = [gpath.basename(e[0]) if e else "" for e in map(strip_wrappers, chain)]
                for k, name in enumerate(names):
                    # The sink reads its program from the pipe: no script word, or the script named as standard input.
                    args = [x for x in strip_wrappers(chain[k])[1:] if not x.startswith("-") or x == "-"]
                    reads_pipe = not args or re.sub(r"/+", "/", args[0]) in STDIN_NAMES \
                        or bool(re.fullmatch(r"/+(dev/fd|proc/[^/]+/fd)/+0", args[0]))
                    if name in SHELLS and any(re.fullmatch(r"-[a-zA-Z]*s[a-zA-Z]*", x) for x in strip_wrappers(chain[k])[1:]):
                        reads_pipe = True  # `sh -s arg`: the script still comes from the pipe, the words are its arguments
                    if (name in SHELLS or INTERPRETER_SINK.match(name)) and any(x in ("curl", "wget") for x in names[:k]):
                        if reads_pipe:
                            self.add("AG-NET-PIPE-SHELL", "curl/wget piped into %s" % name)
                    if (name in SHELLS or INTERPRETER_SINK.match(name)) and any(map(is_decoder, chain[:k])):
                        if reads_pipe:
                            self.add("AG-DECODE-PIPE-SHELL", "decoded text piped into %s" % name)
                chain, stage = [], []
            else:
                stage.append(token)

    @staticmethod
    def inner_scripts(core):
        """The text a shell (`bash -c "..."`) or `eval` is told to run."""
        name = gpath.basename(core[0])
        if name == "eval":
            return [" ".join(core[1:])]
        return shell_scripts(core[1:])

    def walk(self, text, base, depth=0):
        here = base
        for seg in segments(words(text)):
            self.segments_read += 1
            if self.segments_read > MAX_SEGMENTS:  # the rest is not read: a person decides
                if self.segments_read == MAX_SEGMENTS + 1:
                    self.add("AG-INPUT-TOO-LONG", "more than %d commands in one call" % MAX_SEGMENTS)
                return
            guard_insurance.note_gate_env(self, seg)
            guard_insurance.note_git(self, seg)
            if all(re.fullmatch(ASSIGNMENT, t, re.S) for t in seg):
                for t in seg:
                    name, value = t.split("=", 1)
                    self.variables[name] = value
                continue
            if seg[0] in ("export", "declare", "typeset", "local", "readonly") and len(seg) > 1:
                for t in seg[1:]:
                    if re.fullmatch(ASSIGNMENT, t, re.S):
                        self.variables[t.split("=", 1)[0]] = t.split("=", 1)[1]
                continue
            if seg[0] == "cd" and len(seg) > 1:
                where = next((t for t in seg[1:] if not t.startswith("-") or t == "-"), None)
                if where is not None:
                    moved = self.resolve(where, here) if where != "-" else None
                    # unknown target: from a scratch place we could be anywhere (unknown); from a shared one stay put (stricter)
                    here = moved if moved is not None else (None if self.is_scratch(here) else here)
                continue
            self.safely(self.check_rm, seg, here)
            self.safely(self.check_rsync_delete, seg, here)
            self.safely(self.check_git_danger, seg, here)
            self.safely(guard_checks.check_segment, self, seg, here)
            self.safely(guard_insurance.check_segment, self, seg, here)
            core = strip_wrappers(seg)
            if core and gpath.basename(core[0]) in SHELLS + ("eval",):
                for script in self.inner_scripts(core):
                    if depth >= 3:  # not read any deeper: a person decides
                        self.add("AG-INPUT-TOO-LONG", "a command nested in more than three shells")
                    else:
                        self.walk(protect_escapes(script).replace("\n", " ; "), here, depth + 1)

    # ---- gate bypass -------------------------------------------------------------------------
    def check_bypass_segment(self, seg):
        sub, args = git_subcommand(seg)
        self.extend(guard_checks.config_key_findings(guard_checks.git_c_pairs(seg)))
        if sub in ("commit", "push", "merge", "rebase", "cherry-pick", "am", "revert"):
            if any(re.fullmatch(r"--no-veri(f|fy)?(=.*)?", t) for t in args):
                self.add("AG-BYPASS-NOVERIFY", "--no-verify")
            if sub == "commit" and commit_skips_checks(args):
                self.add("AG-BYPASS-COMMIT-N", "")
        if sub == "config":
            # The key may stand anywhere (`git config set KEY`, `git config -f FILE KEY`, ...), so look for
            # it among all the arguments. Only a plain read passes: a read word with no write word beside it.
            lowered = [t.lower() for t in args]
            read_words = ("--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list", "get", "list")
            write_words = ("--add", "--replace-all", "set", "--unset", "--unset-all", "unset", "--rename-section",
                           "rename-section", "--remove-section", "remove-section", "-e", "--edit", "edit")
            # A read is decided by the action, not by a read word standing somewhere: either the first plain
            # word is `get`/`list`, or a read flag comes with at most one plain word (the key). Anything else
            # counts as a write; a rare unusual read is refused, which is the safe side.
            plain = [t for t in lowered if not t.startswith("-")]
            new_style_read = plain[:1] in (["get"], ["list"]) and len(plain) <= 2
            # git stops reading options at the first plain word, so a read flag counts only before the key,
            # and the key must be the last thing on the line.
            first_plain = next((i for i, t in enumerate(lowered) if not t.startswith("-")), len(lowered))
            old_style_read = any(t in read_words for t in lowered[:first_plain]) and first_plain >= len(lowered) - 1
            # `git config KEY` alone prints the value: one plain word can name a key but cannot set it.
            # Nothing may follow the key: after the first plain word git reads everything as the value.
            # Every flag beside it must be a known harmless one: git accepts shortened long options, so an
            # unknown flag may be a write in disguise.
            harmless = ("--global", "--system", "--local", "--worktree", "--show-origin", "--show-scope", "-z", "--null",
                        "--name-only", "--includes", "--no-includes")
            bare_read = (len(plain) == 1 and first_plain == len(lowered) - 1
                         and plain[0] not in ("set", "unset", "edit", "rename-section", "remove-section")
                         and all(t in harmless for t in lowered[:first_plain]))
            reading = (new_style_read or old_style_read or bare_read) and not any(t in write_words for t in lowered)
            removing = any(t in ("--unset", "--unset-all", "unset") for t in lowered)
            sections = any(t in ("--rename-section", "rename-section", "--remove-section", "remove-section")
                           for t in lowered)
            if not reading:
                hooks_key = any("hookspath" in t for t in lowered) or (sections and "core" in lowered)
                if hooks_key and not (removing and not sections):
                    self.add("AG-BYPASS-HOOKSPATH", "git config core.hooksPath <path>")
                # The list of approved gate fingerprints: approving is the owner's decision, not the agent's.
                if any(t.startswith("insurance") for t in lowered):
                    self.add("AG-BYPASS-TRUST", "git config insurance.trusted")
                self.extend(guard_checks.config_key_findings(guard_checks.git_config_write_pairs(args)))

    def check_bypass(self, text, depth=0):
        # Text that is only printed runs nothing: `echo "never use git commit -n"`. It counts as printed only
        # when nothing on the line could carry it further (a pipe, a redirect, a substitution, eval).
        only_printed = no_carrier(text)
        for seg in segments(words(protect_escapes(text))):
            self.check_bypass_segment(seg)
            if only_printed and only_prints(seg):
                continue
            if depth < 2:  # `bash -c "git commit --no-verify"`, `eval '...'`
                for token in seg:
                    if " " in token and re.search(r"(^|[\s;&|(/\\])git(\.exe)?\s", token, re.I):
                        self.check_bypass(token, depth + 1)
                        self.check_bypass_text(token)

    def check_bypass_text(self, text):
        if re.search(r"core\.hooksPath\s*=", text, re.I):
            self.add("AG-BYPASS-HOOKSPATH", "core.hooksPath=")
        if re.search(r"GIT_CONFIG_KEY_\d+\s*=\s*['\"]?core\.hooksPath", text, re.I) or re.search(
                r"GIT_CONFIG_PARAMETERS\s*=.*core\.hooksPath", text, re.I):
            self.add("AG-BYPASS-HOOKSPATH", "core.hooksPath through the environment")
        if re.search(r"(^|[\s;&|(])(export\s+|env(\.exe)?\s+)?GIT_CONFIG(_GLOBAL|_SYSTEM)?\s*=", text):
            # another file read as the user-level or machine-level git settings: it can carry a hooks folder
            self.add("AG-BYPASS-GITCONFIG-FILE", "GIT_CONFIG_GLOBAL / GIT_CONFIG_SYSTEM / GIT_CONFIG names another settings file")
        if re.search(r"GIT_CONFIG_KEY_\d+\s*=\s*['\"]?(%s)" % guard_checks.CONFIG_KEY_ENV, text, re.I):
            self.add("AG-BYPASS-GITCONFIG-KEY", "a git setting given through the environment")
        if re.search(r"insurance\.trusted\s*=", text, re.I) or re.search(
                r"GIT_CONFIG_(KEY_\d+|PARAMETERS)\s*=.*insurance\.trusted", text, re.I):
            self.add("AG-BYPASS-TRUST", "insurance.trusted set outside git config")
        names = "|".join(HOOK_DISABLE_VARIABLES)
        if re.search(r"(^|[\s;&|(])(export\s+)?(%s)\s*=\s*['\"]?0\b" % names, text) and \
                re.search(r"(^|[\s;&|(/])git(\.exe)?\s", text, re.I) and not printed_only(text):
            self.add("AG-BYPASS-HOOKRUNNER", "HUSKY=0")

    def check_bash(self, command, base=False):
        """`base`: the folder the command runs in when it is not the folder of the session (a PowerShell command that
        stepped elsewhere first); None when that folder is unknown."""
        base = self.cwd if base is False else base
        self.raw_command = command  # guard_ops reads it: where a variable gets its value
        if len(command) > MAX_COMMAND_CHARS:
            self.add("AG-INPUT-TOO-LONG", "%d characters, the limit is %d" % (len(command), MAX_COMMAND_CHARS))
            return
        heredocs = len(re.findall(r"<<-?\s*['\"]?[A-Za-z_]", command))
        if heredocs > MAX_HEREDOCS:
            self.add("AG-INPUT-TOO-LONG", "%d here-documents, the limit is %d" % (heredocs, MAX_HEREDOCS))
            return
        plain = protect_escapes(strip_heredocs(command)).replace("\n", " ; ")  # shlex treats a newline as a space
        self.safely(self.walk, plain, base)
        if self.segments_read > MAX_SEGMENTS:  # already asked about; the other readers would only spend the time
            return
        for name, code in interpreter_heredocs(command):
            self.safely(guard_checks.check_interpreter_code, self, name, code, base)
        self.safely(guard_insurance.check_gate_env, self)
        self.safely(guard_insurance.check_scan_text, self, plain)
        self.safely(self.check_download_pipe, plain)
        self.safely(self.check_bypass, command)
        self.safely(self.check_bypass_text, command)
        self.safely(guard_checks.check_sql, self, command)
        self.safely(guard_checks.check_process_substitution, self, words(plain))


def no_carrier(text):
    """Nothing on the line can carry printed text further: no pipe, redirect, substitution or variable, no second
    line, no eval, source or xargs, no `printf -v` (which stores the text in a variable)."""
    return not re.search(r"[|<>`$\n\r]|\beval\b|\bsource\b|\bxargs\b|(^|\s)-v\b", text)


def only_prints(seg):
    """The command is echo, or printf with no argument that starts with -v (in any quoting: the words are already
    unquoted here), so the text cannot land in a variable."""
    if not seg:
        return False
    name = gpath.basename(seg[0])
    return name == "echo" or (name == "printf" and not any(t.startswith("-v") for t in seg[1:]))


def printed_only(text):
    """The whole line only prints: every command on it is echo or printf, and nothing carries the text further."""
    try:
        segs = [seg for seg in segments(words(protect_escapes(text))) if seg]
    except Exception:
        return False
    return bool(segs) and no_carrier(text) and all(only_prints(seg) for seg in segs)


def input_text(tool, tool_input):
    if tool in SHELL_TOOLS:
        return command_of(tool_input)
    if is_mcp(tool):
        return tool
    if tool == "Grep":
        return " ".join("%s=%s" % (k, tool_input[k]) for k in ("path", "glob") if isinstance(tool_input.get(k), str))
    return tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path") or ""


def answer_for(decision, reason):
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": reason}}


def finish(guard, tool, text, record, extra_findings=()):
    """Turns the findings into an answer (a dict) or None; writes the journal and the call counter."""
    findings = list(guard.findings) + list(extra_findings)
    if guard.errors:
        findings.append(("AG-ERROR-INTERNAL", "; ".join(sorted(set(guard.errors)))))
    settings = guard.settings
    decision, reason, ids = build_decision(findings, settings["strictness"], settings["on_error"], not guard.configured)
    if record:
        if decision and settings["journal"]:
            guard_log.write_entry(to_fs(guard.root), {
                "id": ids[0], "ids": ids, "rule": rule_info(ids[0])["summary"], "decision": decision, "tool": tool,
                "strictness": settings["strictness"], "input": text}, int(settings["journal_command_chars"] or 200),
                settings["log_input"])
        guard_log.count_call(to_fs(guard.root), stopped=decision in ("deny", "ask"))
    if decision in ("deny", "ask"):
        return answer_for(decision, reason)
    notes = " ".join("Agent guard: %s." % n for n in settings.get("_notes", []))
    if (guard.folder_rules_used and not guard.configured) or notes:
        # No opinion on the command, but do not stay silent about the missing folder list or a rejected setting.
        text = " ".join(t for t in (UNCONFIGURED_TEXT if guard.folder_rules_used and not guard.configured else "", notes) if t)
        return {"systemMessage": text,
                "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": text}}
    return None  # nothing found, or an internal error that the settings say to let through


def run(event, record=True):
    """Returns the JSON answer (a dict) or None for 'no opinion'."""
    tool_input = event.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    tool = event.get("tool_name") or ("Bash" if tool_input.get("command") else "")
    if tool not in SHELL_TOOLS and tool not in FILE_TOOLS and not is_mcp(tool):
        return None
    if tool in SHELL_TOOLS and not command_of(tool_input):
        return None
    guard = Guard(event.get("cwd") or os.getcwd(), project_folder())
    if tool in ("Bash", "Monitor"):
        guard.check_bash(command_of(tool_input))
    elif tool == "PowerShell":
        import guard_powershell  # only a PowerShell call pays for loading it
        guard_powershell.check_powershell(guard, command_of(tool_input), MAX_COMMAND_CHARS)
    elif is_mcp(tool):
        import guard_mcp  # only an MCP call pays for loading it
        guard.safely(guard_mcp.check_mcp, guard, tool, tool_input)
    else:
        guard.safely(check_file_tool, guard, tool, tool_input, guard.cwd)
    return finish(guard, tool, input_text(tool, tool_input), record)


def error_answer(message, record=True):
    """The answer for an event the guard could not read or evaluate: the `on_error` setting decides."""
    guard = Guard(os.getcwd(), project_folder())
    guard.errors.append(message)
    return finish(guard, "unknown", "", record)


def main(raw):
    record = not os.environ.get("AGENT_GUARD_NO_RECORD")  # set only by `guard_cli.py doctor` for its planted probe
    try:
        try:
            event = json.loads(raw)
        except ValueError:
            event = None
        answer = run(event, record) if isinstance(event, dict) else error_answer("the hook input is not a JSON object", record)
    except Exception as exc:
        try:
            answer = error_answer("%s while checking" % type(exc).__name__, record)
        except Exception:
            answer = answer_for("ask", "[AG-ERROR-INTERNAL] the agent guard failed and cannot check this command")
    if answer:
        print(json.dumps(answer, ensure_ascii=False))
    return 0
