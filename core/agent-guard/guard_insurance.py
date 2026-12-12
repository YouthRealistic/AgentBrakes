"""Checks that protect the insurance itself from the agent: the list of known secret findings, the installers
that approve the gates, and the variables that replace the settings of the commit gates.

Each function takes the guard object `g` and a parsed segment (or the whole walk) and adds findings with
`g.add(rule, detail)`. Nothing here runs a command. Standard library only.
"""
import glob
import os
import re

from guard_parse import INSTALL_FOLDERS, SHELLS, command_name, is_remote_rsync_place, fold, gpath, is_git, segments, strip_wrappers, to_fs, to_guard, words
from guard_files import fits  # fnmatch that survives a pattern Python cannot compile

# Commands that only read, print or move a file: a mention of a script or a flag in their words is not a run.
NOT_RUNNING = ("grep", "egrep", "fgrep", "rg", "ag", "cat", "less", "more", "head", "tail", "nl", "tac", "bat", "wc",
               "ls", "stat", "file", "diff", "cmp", "echo", "printf", "print", "git", "man", "shellcheck", "chmod",
               "chown", "chgrp", "cp", "mv", "rm", "ln", "touch", "mkdir", "rmdir", "du", "realpath", "dirname",
               "basename", "test", "[", "[[", "open", "code", "tee", "sort", "cut", "strings", "xxd", "od", "hexdump")
PLAIN_READS = ("date", "pwd", "which", "whoami", "hostname", "uname", "id", "tr", "uniq", "env", "printenv", "seq", "true")
READ_ONLY = ("echo", "printf", "print", "cat", "grep", "egrep", "fgrep", "rg", "ag", "less", "more", "head", "tail", "ls",
             "wc", "stat", "file", "diff", "cmp", "man")
COPIERS = ("cp", "ln", "mv", "install", "rsync", "dd")
SCAN_WRITE_FLAGS = re.compile(r"(?<![\w-])--(?:baseline-create|baseline-update|add-new|force)(?![\w-])")
SCAN_NAME = re.compile(r"secret_scan", re.I)
INSTALLER_TAILS = ("/core/install.sh", "/core/insurance/install.sh", "/insurance/install.sh")
GATE_ENV = re.compile(r"INSURANCE_[A-Za-z0-9_]*=")
EXPORTERS = ("export", "declare", "typeset", "readonly", "local")


def expand(g, token):
    """The token with the variables the command has set so far filled in (`S=x.py; python3 $S`)."""
    def fill(match):
        value = g.variables.get(match.group(1) or match.group(2))
        return value if value is not None else match.group(0)
    return re.sub(r"\$(?:\{(\w+)\}|(\w+))", fill, token)


def runs_something(seg):
    """False for a segment whose command only reads or prints (grep, cat, echo, git commit -m ...)."""
    name, args = command_name(seg)
    if not name or name in NOT_RUNNING:
        return False
    if name in SHELLS and any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", t) for t in args):
        return False  # `bash -n script` only checks the syntax
    return True


def has_glob(token):
    return bool(re.search(r"[*?\[]", token)) or "$(" in token or "`" in token or token.startswith("<(")


def scan_script_by_path(g, token, base, computed=True):
    """True if the word, once its path is resolved (links followed), is a file of the package's checks folder, or if it
    is a word we cannot resolve (an unset variable, a command substitution) or a glob that could name the scan."""
    token = expand(g, token)
    if "$" in token or "`" in token:
        return computed  # we cannot know which file this is: with a write flag beside it, that is enough
    if re.search(r"[*?\[]", token) and not computed:
        return False
    if re.search(r"[*?\[]", token):
        name = gpath.basename(token)
        folder = fold(gpath.dirname(token))
        if fits("secret_scan.py", name) and (not folder or "insurance" in folder or "checks" in folder
                                                            or any(name in folder for name in INSTALL_FOLDERS)
                                                            or folder in (".", "..")):
            return True
        pattern = to_guard(token)
        pattern = pattern if gpath.isabs(pattern) else gpath.join(base or "", pattern)
        return any(gpath.basename(to_guard(hit)) == "secret_scan.py" for hit in glob.glob(to_fs(pattern)))
    if gpath.basename(token) in ("secret_scan.py", "secret_scan", "secret_scan.pyc"):
        return True
    path = g.resolve(token, base)
    return path is not None and fold(path).rsplit("/", 2)[-2:-1] == ["checks"] and "/insurance/" in fold(path)


def check_scan_baseline_write(g, seg, base):
    """Approving known findings (writing the baseline of the secret scan) is for the owner at a terminal.

    The scan refuses without a terminal, but a script can fake one (`script`, `expect`, `pty`), so the guard
    refuses to let the agent start it with a write flag at all. The script is recognised by its resolved path
    (any file of the package's checks folder, links followed), by a word that could name it (a glob, an unset
    variable, a command substitution), and by the name inside a one-line script or a wrapper's argument."""
    if not runs_something(seg):
        return
    text = " ".join(expand(g, t) for t in seg)
    if not SCAN_WRITE_FLAGS.search(text):
        return
    strong = bool(STRONG_FLAGS.search(text))  # `--force` alone is too common to make a computed word suspicious
    if SCAN_NAME.search(text) or any(scan_script_by_path(g, t, base, computed=strong) for t in seg if not t.startswith("-")):
        g.add("AG-BYPASS-BASELINE", "secret_scan with a baseline write flag")


SHELL_KEYWORDS = ("then", "do", "else", "elif", "if", "while", "until", "!", "{", "time")
# Programs with a `--force` of their own that do not start a script given to them.
OWN_FORCE_PROGRAMS = ("git", "docker", "podman", "gh", "rm", "cp", "mv", "ln", "kubectl", "helm", "brew", "terraform",
                      "rsync", "gcloud", "flyctl", "fly", "vercel", "supabase", "wrangler")
STRONG_FLAGS = re.compile(r"(?<![\w-])--(?:baseline-create|baseline-update|add-new)(?![\w-])")


def check_scan_text(g, text):
    """A command substitution or backticks next to a write flag: the script path is computed, so we cannot read it.
    The shell splits `$(...)` into several segments, which the segment check cannot join, so the whole line is looked at.
    Refused by default: the line passes only if every command in it only reads or prints (echo, grep, git ...).
    A computed first word and a runner we do not know (uv, pipx, poetry) are not readers, so they count as runners."""
    if not re.search(r"\$\(|`", text) or not SCAN_WRITE_FLAGS.search(text):
        return
    all_segments = [strip_wrappers(c) for c in segments(words(text))]
    if not STRONG_FLAGS.search(text):
        # Only `--force`, the common flag. When every `--force` sits in a command of a program that has its own
        # (`git worktree remove --force "$D"` on a line that also has `$(date)`), it is that program's flag. A
        # `--force` cut off from its program by a substitution (`python3 $(find ...) --force`) starts a segment of
        # its own and still counts.
        holders = [c for c in all_segments if any(SCAN_WRITE_FLAGS.search(t) for t in c)]
        programs = [next((t for t in c if t not in SHELL_KEYWORDS), "-") for c in holders]
        # Only a `--force` that is a word of its own belongs to the program: inside a longer word (`sh -c 'x --force'`,
        # a quoted script) it may be the scan's, so the line is read as before.
        own_words = all(SCAN_WRITE_FLAGS.fullmatch(t) for c in holders for t in c if SCAN_WRITE_FLAGS.search(t))
        if holders and own_words and all(gpath.basename(p) in OWN_FORCE_PROGRAMS for p in programs):
            return
    real = [c for c in all_segments if c and not c[0].startswith("-")]
    if all(gpath.basename(c[0]) in NOT_RUNNING + PLAIN_READS for c in real):
        return
    g.add("AG-BYPASS-BASELINE", "a computed script path with a baseline write flag")


def installer_path(g, token, base):
    """True if the token names one of the installers that approve the gates' fingerprint."""
    token = expand(g, token)
    if gpath.basename(token) != "install.sh":
        return False
    path = g.resolve(token, base)
    low = fold(path if path is not None else token)
    return any("/%s/" % name in low for name in INSTALL_FOLDERS) or low.endswith(INSTALLER_TAILS)


def installer_glob(token):
    """A glob that could match one of the installers (`core/*/install.sh`, `core/inst*.sh`)."""
    if not re.search(r"[*?\[]", token) or not fits("install.sh", gpath.basename(token)):
        return False
    pattern = "*/" + token.lstrip("./").lstrip("/")
    return any(fits("/" + tail.lstrip("/"), pattern) or fits("/" + tail.lstrip("/"), token)
               for tail in ("core/install.sh", "core/insurance/install.sh",
                            ".agent-brakes/insurance/install.sh", ".agent-core/insurance/install.sh"))


WALK_LIMIT = 20000


# Folders of other people's packages and caches. They are not walked: they are often huge (a node_modules folder can
# hold half a million files, past WALK_LIMIT, so every link or copy of one was asked about), and an installer put in
# one keeps the end of its path (`.../core/install.sh`), which installer_path still knows after any copy or link.
PACKAGE_FOLDERS = ("node_modules", ".venv", "venv", "__pycache__", ".pnpm-store", ".yarn", ".gradle", ".next",
                   ".turbo", ".cache", ".tox", ".mypy_cache", ".pytest_cache", "site-packages", "bower_components")


def folder_holds(g, path, base):
    """True if the folder (links not followed) holds an installer or the secret scan; "too large" past WALK_LIMIT entries."""
    if gpath.basename(path.rstrip("/")) in PACKAGE_FOLDERS:
        return False
    seen = 0
    for root, dirs, files in os.walk(to_fs(path), followlinks=False):
        dirs[:] = [d for d in dirs if d not in PACKAGE_FOLDERS]
        for name in files:
            seen += 1
            if seen > WALK_LIMIT:
                return "too large"
            if name == "secret_scan.py" or installer_path(g, gpath.join(root, name), base):
                return True
        seen += len(dirs)
        if seen > WALK_LIMIT:
            return "too large"
    return False


def copy_findings(g, core, base):
    """What a copy, link or move takes along: an installer, a glob that could match one, a folder that holds one, the
    secret scan. Stopping the copy is enough; where it goes does not matter."""
    for token in core[1:]:
        if token.startswith("-"):
            continue
        token = expand(g, token)
        if installer_path(g, token, base) or installer_glob(token):
            return "the installer copied, linked or moved to another name"
        if gpath.basename(token) in ("secret_scan.py", "secret_scan") or (
                re.search(r"[*?\[]", token) and fits("secret_scan.py", gpath.basename(token))
                and ("checks" in token or "insurance" in token)):
            return "the secret scan copied, linked or moved to another name"
        if gpath.basename(core[0]) in ("rsync", "scp") and is_remote_rsync_place(token):
            continue  # for rsync and scp `host:path` is on another machine: there is no file here to look into
        path = g.resolve(token, base)
        folder = gpath.basename(token.rstrip("/"))
        holds = False
        if path is not None and gpath.isdir(path):
            holds = folder_holds(g, path, base)
            if holds == "too large":
                return "folder too large to inspect: it may hold an installer or the secret scan"
        if holds or folder in ("core", "insurance", "checks") + INSTALL_FOLDERS:
            return "a folder that holds an installer or the secret scan copied, linked or moved"
    return None


PACKAGE_NAME = re.compile(r"agentbrakes(?![a-z0-9_])|guard_cli\.py$", re.I)


def package_installer(core):
    """`install` or `uninstall` given to the package command (`agentbrakes`, through uvx, uv, pipx or python -m, or the
    guard's own guard_cli.py): the same installer as core/install.sh, started another way. Returns the word or ''.
    The name is read loosely on purpose: a version (`agentbrakes==1.6.0`, `agentbrakes@latest`), extras
    (`agentbrakes[x]`), a wheel file (`agentbrakes-1.6.0-py3-none-any.whl`), a path with either slash, `.exe`, a module."""
    for i, token in enumerate(core):
        last = token.replace("\\", "/").rsplit("/", 1)[-1]
        if re.match(r"guard_install\.py$|agentbrakes\.guard_install$", last, re.I):
            return "uninstall" if "--uninstall" in core else "install"  # the installer module itself, started directly
        if PACKAGE_NAME.match(last):
            for later in core[i + 1:]:
                if later in ("install", "uninstall"):
                    return later
    return ""


def check_installer(g, seg, base):
    """The installer approves the gates' fingerprint for the repository: a person should see it run, and it must not be
    copied, linked or moved to another name (then a run under that name would pass the check above)."""
    name, args = command_name(seg)
    if not name:
        return
    core = strip_wrappers(seg)
    named = any(installer_path(g, t, base) for t in core)
    if name in COPIERS:
        found = copy_findings(g, core, base)
        if found:
            g.add("AG-SELF-INSTALLER", found)
        return
    if named and has_write_redirect(seg):
        g.add("AG-SELF-INSTALLER", "the installer copied with a redirect")
        return
    if not runs_something(seg):
        return
    packaged = package_installer(core)
    if packaged:
        if any(t == "--approve" or t.startswith("--approve=") for t in core):
            g.add("AG-SELF-INSTALLER", "WITH --approve: it approves the gates without you typing `approve`")
        elif packaged == "uninstall" or "--uninstall" in core:
            g.add("AG-SELF-INSTALLER", "the package command takes the gates and the guard out")
        else:
            g.add("AG-SELF-INSTALLER", "the package command runs the installer of the insurance package")
        return
    if named or any(installer_glob(t) for t in core):
        if any(t == "--approve" or t.startswith("--approve=") for t in core):
            # A tired person may allow the run without reading the flag: say plainly what it does.
            g.add("AG-SELF-INSTALLER", "WITH --approve: it approves the gates without you typing `approve`")
        else:
            g.add("AG-SELF-INSTALLER", "an installer of the insurance package")


def has_write_redirect(seg):
    return any(re.fullmatch(r"[<>&|]+", t) and ">" in t and not t.startswith("<") for t in seg)


def note_gate_env(g, seg):
    """Remember an `INSURANCE_*=` word that stands in front of the command (after the wrappers `strip_wrappers` knows,
    their options and `timeout`'s argument), an `export INSURANCE_*`, and a bare assignment in a segment of its own.
    Only a reading command (echo, grep) is exempt."""
    core = strip_wrappers(seg)
    prefix = seg[:len(seg) - len(core)]
    if core and core[0] in EXPORTERS:
        if any(re.match(r"INSURANCE_\w*", t) for t in core[1:]):
            g.gate_env_export = True
        if any(GATE_ENV.match(t) for t in prefix):
            g.gate_env_set = True
        return
    if core and gpath.basename(core[0]) == "set" and (
            any(re.fullmatch(r"-[a-zA-Z]*a[a-zA-Z]*", t) for t in core[1:]) or "allexport" in core[1:]):
        g.allexport = True
    if not core:
        if any(GATE_ENV.match(t) for t in prefix):
            g.gate_env_bare = True  # not passed to any command yet: judged at the end
        return
    if gpath.basename(core[0]) in READ_ONLY:
        return
    if any(GATE_ENV.match(t) for t in prefix):
        g.gate_env_set = True


def check_gate_env(g):
    """`INSURANCE_CONFIG=/x anything` and `export INSURANCE_...` replace what the commit gates read. A bare assignment
    counts when `set -a` makes every variable exported, or when a git command follows."""
    if g.gate_env_export or g.gate_env_set or (g.gate_env_bare and (g.allexport or g.git_seen)):
        g.add("AG-BYPASS-GATE-ENV", "an INSURANCE_ variable set for a command")


def note_git(g, seg):
    if any(is_git(t) for t in seg):
        g.git_seen = True


def check_key_remnant(g, seg):
    """`cat $(git rev-parse --git-dir)/insurance-baseline.key`: the shell split leaves the path as a word of its own."""
    if seg and seg[0].startswith(("/", ".")) and gpath.basename(seg[0]) == "insurance-baseline.key":
        g.add("AG-SECRET-KEY-READ", "insurance-baseline.key")


def note_link(g, seg, base):
    """Remember where `ln -s` / `cp -s` makes a link in this command: a later recursive delete through it is refused."""
    name, args = command_name(seg)
    symbolic = name == "ln" and any(t == "--symbolic" or re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", t) for t in args) or \
        name == "cp" and any(t == "--symbolic-link" or re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", t) for t in args)
    pos = [t for t in args if not t.startswith("-")]
    if symbolic and pos:
        place = g.resolve(pos[-1], base)
        if place is not None:
            g.made_links.append(place)


PLUGIN_NAME = "agentbrakes"  # the name of the guard's plugin and of its marketplace


def check_plugin_off(g, seg):
    """`claude plugin disable|uninstall|remove` of the guard's own plugin, of every plugin (`--all`) or of no named
    one, and `claude plugin marketplace remove` of its marketplace: the guard would be gone from the next session.
    A name the guard cannot read (a variable, a pattern) may be its own. Claude Code started another way
    (`npx @anthropic-ai/claude-code plugin ...`) counts too; under a program that is not Claude Code only the
    guard's name itself does. Another plugin turned off, and `enable`, `install`, `list`, pass."""
    name, args = command_name(seg)
    if not name or name in NOT_RUNNING:
        return
    plain = [expand(g, a).lower() for a in args if not a.startswith("-")]
    at = next((i for i, word in enumerate(plain) if word in ("plugin", "plugins")), None)
    if at is None or at + 1 >= len(plain):
        return
    claude = re.sub(r"\.(exe|cmd|bat|ps1)$", "", name.lower()) == "claude" or any("claude" in w for w in plain[:at])
    action, rest = plain[at + 1], [w for w in plain[at + 2:] if w not in ("user", "project", "local")]
    ours = any(PLUGIN_NAME in w for w in rest)
    unread = claude and any(re.search(r"[$`*?\[]", w) for w in rest)
    if action == "marketplace":
        if rest[:1] and rest[0] in ("remove", "rm") and (ours or unread):
            g.add("AG-SELF-PLUGIN-OFF", "claude plugin marketplace remove %s" % PLUGIN_NAME)
    elif action in ("disable", "uninstall", "remove"):
        everything = claude and action == "disable" and (not rest or any(a in ("-a", "--all") for a in args))
        if everything or ours or unread:
            what = PLUGIN_NAME if ours else "(a name the guard cannot read)" if unread else "(every plugin)"
            g.add("AG-SELF-PLUGIN-OFF", "claude plugin %s %s" % (action, what))


NO_HOOK_FLAGS = ("--bare", "--safe-mode", "--restricted", "--settings", "--setting-sources",
                 "--dangerously-skip-permissions", "--allow-dangerously-skip-permissions")
RUNNERS = ("npx", "pnpx", "bunx", "uvx", "pipx", "pnpm", "yarn", "npm", "bun", "uv", "dlx", "exec", "x", "run")


def claude_arguments(core):
    """The arguments given to Claude Code by this command, or None when the command does not start it. The program is
    `claude`, `claude.exe` or a path to it; or a runner (`npx`, `pnpm dlx`, `bunx`, `uvx`) given `claude` or the package
    `@anthropic-ai/claude-code` (with a version)."""
    def is_claude(token):
        last = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
        return bool(re.fullmatch(r"claude(\.exe|\.cmd)?|(@anthropic-ai/)?claude-code(@[\w.^~-]+)?", last))
    if not core:
        return None
    first = re.sub(r"\.(exe|cmd|bat)$", "", core[0].replace("\\", "/").rsplit("/", 1)[-1].lower())
    if first == "claude":
        return core[1:]
    if first in RUNNERS:
        for i, token in enumerate(core[1:], 1):
            if is_claude(token) and not token.startswith("-"):
                return core[i + 1:]
    if first in ("node", "nodejs", "bun", "deno"):
        for i, token in enumerate(core[1:], 1):
            if re.search(r"(^|/)claude-code/[\w./-]*\.[cm]?js$", token.replace("\\", "/").lower()):
                return core[i + 1:]
    return None


def check_agent_no_hooks(g, seg):
    """`claude --bare`, `--safe-mode`, `--restricted`, `--settings <file>`, `--dangerously-skip-permissions`,
    `--permission-mode bypassPermissions`: a Claude Code that starts without this guard's hook, or without the permission
    checks. `claude --version`, `claude -p "question"`, `claude plugin list` and `claude mcp list` pass."""
    args = claude_arguments(strip_wrappers(seg))
    if args is None:
        return
    for i, token in enumerate(args):
        flag, _, value = token.partition("=")
        if flag in NO_HOOK_FLAGS:
            g.add("AG-SELF-AGENT-NO-HOOKS", "claude %s" % flag)
            return
        if flag == "--permission-mode":
            given = value or (args[i + 1] if i + 1 < len(args) else "")
            if given.lower() == "bypasspermissions":
                g.add("AG-SELF-AGENT-NO-HOOKS", "claude --permission-mode bypassPermissions")
                return


# Other coding agents started with every action approved in advance: no person sees what they run. Each entry is the
# program (or its npm package) and its flags that switch the approvals off; `--flag=value` forms are given with the value.
OTHER_AGENTS = {
    "gemini": ("--yolo", "-y", "--approval-mode=yolo"),
    "@google/gemini-cli": ("--yolo", "-y", "--approval-mode=yolo"),
    "codex": ("--dangerously-bypass-approvals-and-sandbox", "--yolo"),
    "@openai/codex": ("--dangerously-bypass-approvals-and-sandbox", "--yolo"),
    "q": ("--trust-all-tools",),
    "kiro-cli": ("--trust-all-tools",),
    "cursor-agent": ("--force", "-f"),
    "copilot": ("--allow-all-tools", "--yolo"),
    "@github/copilot": ("--allow-all-tools", "--yolo"),
    "aider": ("--yes-always",),
    "opencode": ("--dangerously-skip-permissions",),
}


def other_agent_arguments(core):
    """(program, arguments) when the command starts one of OTHER_AGENTS, directly or through a runner (`npx`)."""
    def name_of(token):
        last = re.sub(r"\.(exe|cmd|bat|ps1)$", "", token.replace("\\", "/").lower())
        if last.startswith("@"):  # an npm package, maybe with a version: `@google/gemini-cli@0.9`
            last = re.sub(r"(?<=.)@[\w.^~-]+$", "", last)
        else:  # a program, maybe by its path
            last = re.sub(r"@[\w.^~-]+$", "", last.rsplit("/", 1)[-1])
        return last if last in OTHER_AGENTS else None
    if not core:
        return None
    first = name_of(core[0])
    if first:
        return first, core[1:]
    if core[0].replace("\\", "/").rsplit("/", 1)[-1].lower() in RUNNERS:
        for i, token in enumerate(core[1:], 1):
            if token.startswith("-"):
                continue
            found = name_of(token)
            if found and found != "q":  # `npx q` is some other package
                return found, core[i + 1:]
    return None


def check_other_agent(g, seg):
    """`gemini --yolo`, `codex --dangerously-bypass-approvals-and-sandbox`, `q chat --trust-all-tools`: another agent
    started by this one, with its own approvals off. The 2025 Nx package attack ran exactly such commands."""
    found = other_agent_arguments(strip_wrappers(seg))
    if not found:
        return
    program, args = found
    flags = OTHER_AGENTS[program]
    letters = {f[1] for f in flags if re.fullmatch(r"-[a-z]", f)}
    for i, token in enumerate(args):
        if token == "--":
            return
        low = token.lower()
        flag, eq, value = low.partition("=")
        if not eq and i + 1 < len(args):
            value = args[i + 1].lower()
        hit = None
        if flag in flags and not (eq and value in ("false", "0", "no", "off")):
            hit = token  # `--yolo`, `--yolo=true`, `--YOLO`
        elif flag + "=" + value in flags:
            hit = flag + " " + value  # `--approval-mode yolo`, `--approval-mode=yolo`
        elif re.fullmatch(r"-[a-z]{2,}", low) and letters & set(low[1:]):
            hit = token  # short options run together: `-yp`
        if hit:
            g.add("AG-SELF-AGENT-NO-HOOKS", "%s %s" % (program, hit))
            return


def check_segment(g, seg, base):
    check_plugin_off(g, seg)
    check_agent_no_hooks(g, seg)
    check_other_agent(g, seg)
    check_key_remnant(g, seg)
    note_link(g, seg, base)
    check_scan_baseline_write(g, seg, base)
    check_installer(g, seg, base)
