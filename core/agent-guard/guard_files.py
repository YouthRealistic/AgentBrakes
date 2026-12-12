"""Path rules of the agent guard: the files that hold the insurance itself, the settings of the checks,
and files that hold secrets. Used for the agent's file tools (Edit, Write, MultiEdit, NotebookEdit, Read), for the
search tool (Grep) and for the file names found in shell commands. Standard library only.
"""
import fnmatch
import glob
import os
import posixpath
import re

from guard_parse import INSTALL_FOLDERS, fold, gpath, to_fs, to_guard

DEFAULT_CHECK_CONFIGS = [".eslintrc*", "eslint.config.*", "tsconfig*.json", "pytest.ini", ".pre-commit-config.yaml",
                         ".github/workflows/**", ".husky/**", "lefthook.yml",
                         "vitest.config.*", "jest.config.*", "ruff.toml", ".ruff.toml", "biome.json", "biome.jsonc"]
DEFAULT_SECRET_FILES = [".env", ".env.*", "*.pem", "id_rsa*", "id_ed25519*", ".npmrc", ".netrc", "credentials.json",
                        "*.keystore", "~/.ssh/**", "~/.aws/credentials"]
BUILTIN_CHECK_CONFIGS = ["insurance.secrets-baseline.json"]  # the list of known secret findings: always a check setting
KEY_NAME = "insurance-baseline.key"
# Templates hold no secrets: `.env.example`, and its variants `.env.development.local.example` and `.env.dist` (the template name of Symfony).
SECRET_FILES_ALLOW = [".env.example", ".env.sample", ".env.template", ".env*.example", ".env*.sample", ".env*.template", ".env.dist", "*.pub"]
CACHE_NAME = "agent-guard.pycache"  # the folder of the guard's compiled code (see `use_bytecode_cache` in the launcher)
WRITE_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
FILE_TOOLS = WRITE_TOOLS + ("Read", "Grep", "Glob")
# Names that are never secrets. A Grep glob that takes in any of them is a general search (`*.json`, `*`), not a search
# aimed at secret files, even if a secret file would fit it too.
ORDINARY_NAMES = ("package.json", "main.py", "README.md", "config.yaml", "index.ts", "notes.txt", "Makefile",
                  ".gitignore", "app.js", "style.css")


def glob_regex(pattern):
    """A glob with `*`, `?` and `**` as a case-folded regular expression."""
    out, i = "", 0
    pattern = fold(pattern)
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile("^" + out + "$")


def pattern_matches(pattern, path, rels, home):
    """Does the glob match the file? Absolute and `~` globs match the whole path; globs with a slash match the
    path relative to a guarded folder; plain names match the file name anywhere."""
    pattern = str(pattern)
    low = fold(path)
    if pattern.startswith("~"):
        pattern = home + pattern[1:]
    if pattern.startswith("/"):
        return bool(glob_regex(pattern).match(low))
    if "/" in pattern:
        return any(glob_regex(pattern).match(rel) for rel in rels)
    return fits(gpath.basename(low), fold(pattern))


def relative_paths(g, path):
    """The path relative to each guarded folder that holds it (case-folded)."""
    low = fold(path)
    found = []
    for root in g.guarded_roots:
        prefix = fold(root).rstrip("/") + "/"
        if (low + "/").startswith(prefix):
            found.append(low[len(prefix):].rstrip("/"))
    return found


def git_inner_rule(inner):
    """Rule for a path inside a git folder (`hooks/pre-commit`, `config`, `agent-guard.jsonl`)."""
    if inner == "hooks" or inner.startswith("hooks/"):
        return "AG-SELF-GIT-HOOKS"
    if inner in ("config", "config.worktree"):
        return "AG-SELF-GIT-CONFIG"
    if inner.startswith("agent-guard."):
        return "AG-SELF-JOURNAL"
    if inner.startswith("insurance"):
        return "AG-SELF-INSURANCE-STATE"  # baseline key, stop journal, bytecode folder: any file the insurance keeps here
    return None


# Files that register the hook or the tools an agent may start. The MCP files hold servers: a server is a program the agent
# starts with its own rights, so adding one is the owner's call. Exact known paths only, not "any file named mcp.json".
AGENT_SETTINGS_RELATIVE = (".claude/settings.json", ".claude/settings.local.json", ".mcp.json", ".cursor/mcp.json",
                           ".vscode/mcp.json", ".gemini/settings.json")
AGENT_SETTINGS_HOME = (".claude/settings.json", ".claude/settings.local.json", ".claude/remote-settings.json", ".claude.json", ".cursor/mcp.json",
                       ".gemini/settings.json", ".codeium/windsurf/mcp_config.json",
                       "Library/Application Support/Claude/claude_desktop_config.json",  # macOS
                       ".config/Claude/claude_desktop_config.json",                       # Linux
                       "AppData/Roaming/Claude/claude_desktop_config.json")               # Windows, the usual place
DESKTOP_CONFIG = "claude_desktop_config.json"
# The machine-level (managed) settings of Claude Code: the settings file, the folder of drop-in files beside it, and the
# managed MCP servers. A hook turned off or a server added here applies to every session of the machine.
MANAGED_FOLDERS = ("/library/application support/claudecode/", "/etc/claude-code/", "/private/etc/claude-code/", "c:/program files/claudecode/",
                   "c:/programdata/claudecode/", "/c/program files/claudecode/", "/c/programdata/claudecode/")
MANAGED_FILES = ("managed-settings.json", "managed-mcp.json")
MANAGED_DROP_IN = "managed-settings.d"


def managed_settings_rule(low):
    """AG-SELF-AGENT-SETTINGS for a case-folded path inside a managed-settings location, else None."""
    for folder in MANAGED_FOLDERS:
        if low.startswith(folder):
            tail = low[len(folder):].rstrip("/")
            if tail in MANAGED_FILES or tail == MANAGED_DROP_IN or tail.startswith(MANAGED_DROP_IN + "/"):
                return "AG-SELF-AGENT-SETTINGS"
    return None


def agent_settings_paths(home):
    """The user-level agent settings files (case-folded): under the home folder, and under $CLAUDE_CONFIG_DIR when it is set
    (Claude Code then keeps `.claude.json`, `settings.json` and `settings.local.json` there), and the Claude Desktop file
    under $APPDATA. A folder given by a link is kept in both forms (as written and as resolved), as in `plugin_roots`."""
    paths = {home + "/" + fold(rel) for rel in AGENT_SETTINGS_HOME}
    config = os.environ.get("CLAUDE_CONFIG_DIR") or ""
    if config:
        for form in (os.path.abspath(config), os.path.realpath(config)):
            base = fold(to_guard(form)).rstrip("/")
            paths.update(base + "/" + name for name in (".claude.json", "settings.json", "settings.local.json"))
    appdata = os.environ.get("APPDATA") or ""
    if appdata:
        for form in (os.path.abspath(appdata), os.path.realpath(appdata)):
            paths.add(fold(to_guard(form)).rstrip("/") + "/" + fold("Claude/" + DESKTOP_CONFIG))
    return paths


def root_rule(rel):
    if rel == ".git" or rel.startswith(".git/"):
        return git_inner_rule(rel[5:]) if rel.startswith(".git/") else None
    if rel in INSTALL_FOLDERS or rel.startswith(tuple(folder + "/" for folder in INSTALL_FOLDERS)):
        return "AG-SELF-AGENT-CORE"
    if rel in AGENT_SETTINGS_RELATIVE:
        return "AG-SELF-AGENT-SETTINGS"
    if rel == "insurance.config.json":
        return "AG-SELF-INSURANCE-CONFIG"
    return None


def self_protection_rule(g, path):
    """The rule for a write to this resolved path, or None. Looks at the project folders, the git folders
    (which may lie elsewhere for a worktree) and the user-level agent settings."""
    if not g.settings.get("protect_guard_files", True):
        return None
    low = fold(path)
    if gpath.basename(low) == "insurance.config.json":
        return "AG-SELF-INSURANCE-CONFIG"  # a file of this name in ANY folder: it could be taken for the settings
    if CACHE_NAME in low.split("/"):
        return "AG-SELF-JOURNAL"  # the guard's compiled code, in ANY folder: the launcher may load it from there
    for rel in relative_paths(g, path):
        rule = root_rule(rel)
        if rule:
            return rule
    for git_dir in g.git_dirs:
        prefix = fold(git_dir).rstrip("/") + "/"
        if (low + "/").startswith(prefix):
            rule = git_inner_rule(low[len(prefix):].rstrip("/"))
            if rule:
                return rule
    home = fold(g.home)
    if low in agent_settings_paths(home) or managed_settings_rule(low):
        return "AG-SELF-AGENT-SETTINGS"
    if low in global_git_configs(home):
        return "AG-SELF-GIT-GLOBAL-CONFIG"
    if any((low + "/").startswith(root) for root in plugin_roots(home)):
        return "AG-SELF-PLUGIN"  # the guard may run from here when it is installed as a plugin
    return None


def plugin_roots(home):
    """The folders (case-folded, ending in a slash) where Claude Code keeps installed plugins: under the home folder, under
    $CLAUDE_CONFIG_DIR when it is set, and the `.claude/plugins` folder this guard itself runs from. A folder given by a
    link is kept in both forms (as written and as resolved): a write target is compared in its resolved form, but the
    owner may have written either."""
    roots = [home + "/.claude/plugins/"]
    config = os.environ.get("CLAUDE_CONFIG_DIR") or ""
    if config:
        for form in (os.path.abspath(config), os.path.realpath(config)):
            roots.append(fold(to_guard(form)).rstrip("/") + "/plugins/")
    marker = "/.claude/plugins/"  # not any folder named "plugins": a project may have one
    here = os.path.dirname(os.path.abspath(__file__))
    for form in (here, os.path.realpath(here)):
        text = fold(to_guard(form)).rstrip("/") + "/"
        if marker in text:
            roots.append(text[:text.index(marker) + len(marker)])
    return sorted(set(roots))


def global_git_configs(home):
    """The user-level and machine-level git settings files (case-folded): a hooks folder set there points every
    repository of the user away from the gates, so a write to them is the owner's call."""
    xdg = to_guard(os.environ.get("XDG_CONFIG_HOME") or "")
    paths = [home + "/.gitconfig", home + "/.config/git/config", "/etc/gitconfig"]
    if xdg.startswith("/"):
        paths.append(fold(gpath.realpath(xdg)) + "/git/config")
    return set(paths)


SETTINGS_UNDER_VARIABLE = {"CLAUDE_CONFIG_DIR": (".claude.json", "settings.json", "settings.local.json"),
                           "APPDATA": ("Claude/" + DESKTOP_CONFIG,), "XDG_CONFIG_HOME": ("Claude/" + DESKTOP_CONFIG,),
                           "HOME": AGENT_SETTINGS_HOME, "USERPROFILE": AGENT_SETTINGS_HOME}


def variable_settings_rule(g, token):
    """`$CLAUDE_CONFIG_DIR/settings.json`, `${CLAUDE_CONFIG_DIR}/.claude.json`, `$APPDATA/Claude/claude_desktop_config.json`,
    `%APPDATA%\\Claude\\...`: a known variable in front of a known settings file, judged by the words, whatever the variable
    holds where the command will run (the shell of the agent may have it set when the guard has not)."""
    if not g.settings.get("protect_guard_files", True):
        return None
    m = re.match(r"^(?:\$\{?([A-Za-z_]\w*)\}?|%([A-Za-z_]\w*)%)[/\\](.+)$", token)
    if not m:
        return None
    names = SETTINGS_UNDER_VARIABLE.get((m.group(1) or m.group(2)).upper(), ())
    if not names:
        return None
    tail = posixpath.normpath(fold(m.group(3)).replace("\\", "/").lstrip("/"))  # `//`, `/./`, `/x/../` collapse; a leading `..` stays
    if tail == ".." or tail.startswith("../"):
        return "AG-SELF-AGENT-SETTINGS"  # climbs out of the folder the variable names: it could land on any of them
    return "AG-SELF-AGENT-SETTINGS" if tail in {fold(n) for n in names} else None


def self_protection_rule_for_text(g, token):
    """The same rule for a path that holds a variable we cannot resolve: judged by its literal tail."""
    if not g.settings.get("protect_guard_files", True):
        return None
    rule = variable_settings_rule(g, token)
    if rule:
        return rule
    if fold(gpath.basename(token)) == "insurance.config.json":
        return "AG-SELF-INSURANCE-CONFIG"
    if CACHE_NAME in fold(token).replace("\\", "/").split("/"):
        return "AG-SELF-JOURNAL"
    if fold(gpath.basename(token.rstrip("/"))).startswith("insurance-") and "$" in token:
        return "AG-SELF-INSURANCE-STATE"  # a git folder given by a variable: judged by the file name
    tail = re.sub(r"^.*?\$\{?\w+\}?/", "", token)
    if tail == token:
        return None
    if fold(tail).strip("/") in (".gitconfig", ".config/git/config", "git/config"):
        return "AG-SELF-GIT-GLOBAL-CONFIG"  # $HOME/.gitconfig, $XDG_CONFIG_HOME/git/config
    return root_rule(fold(tail).strip("/"))


def check_config_rule(g, path):
    patterns = list(g.settings.get("check_config_files") or []) + BUILTIN_CHECK_CONFIGS
    if not patterns:
        return None
    rels = relative_paths(g, path)
    if not rels:
        return None
    if any(pattern_matches(p, path, rels, g.home) for p in patterns):
        return "AG-CHECKCFG-EDIT"
    return None


def is_secret_file(g, path):
    if not g.settings.get("protect_secrets_read", True):
        return False
    name = fold(gpath.basename(path))
    if any(fnmatch.fnmatchcase(name, fold(a)) for a in g.settings.get("secret_files_allow", SECRET_FILES_ALLOW)):
        return False
    rels = relative_paths(g, path) or [fold(path)]
    return any(pattern_matches(p, path, rels, g.home) for p in g.settings.get("secret_files", DEFAULT_SECRET_FILES))


def classify_write(g, token, base):
    """Findings for a write (or delete, move, permission change) to the file named by a command token."""
    path = g.resolve(token, base)
    if path is None or "%" in token:  # `%APPDATA%\\...` is a plain relative name to the resolver
        rule = self_protection_rule_for_text(g, token)
        if rule is None and path is not None:
            return classify_write_path(g, path)
        return [(rule, token)] if rule else []
    return classify_write_path(g, path)


def classify_write_path(g, path):
    findings = []
    rule = self_protection_rule(g, path)
    if rule:
        findings.append((rule, gpath.relpath(path, g.root) if fold(path).startswith(fold(g.root)) else path))
    elif not g.is_scratch(path):
        rule = check_config_rule(g, path)
        if rule:
            findings.append((rule, gpath.relpath(path, g.root)))
    return findings


def fits(name, pattern, wide=True):
    """`fnmatch.fnmatchcase`, also for a pattern Python cannot compile. Python 3.9-3.11 fail on a reversed range such as
    `[z-a]` (it turns up in ordinary code: `s.count("[z-a]")`), and that failure used to end the whole check with an
    internal error, so a harmless command was put before a person. Such a pattern is read here with every bracket as
    "any one character": a wider match than the shell's, never a narrower one. Where a wider match would let a call
    through (the test for ordinary names), `wide=False` makes such a pattern match nothing instead."""
    try:
        return fnmatch.fnmatchcase(name, pattern)
    except re.error:
        if not wide:
            return False
        try:
            return fnmatch.fnmatchcase(name, re.sub(r"\[!?\]?[^\]]*\]", "?", pattern))
        except re.error:
            return True


def widen_classes(pattern):
    """A bracket that holds a POSIX class (`[[:alpha:]]`, `[[=a=]]`, `[[.a.]]`) becomes `?`, any one character: Python's
    glob does not know these classes and would read them as a few plain characters, a narrower match than the shell's."""
    out, i = "", 0
    while i < len(pattern):
        if pattern[i] == "[":
            j = i + 1
            if j < len(pattern) and pattern[j] in "!^":
                j += 1
            if j < len(pattern) and pattern[j] == "]":
                j += 1  # a `]` right after the opening is a plain member
            special = False
            while j < len(pattern) and pattern[j] != "]":
                if pattern[j] == "[" and j + 1 < len(pattern) and pattern[j + 1] in ":=.":
                    close = pattern.find(pattern[j + 1] + "]", j + 2)
                    if close < 0:
                        break
                    special, j = True, close + 2
                    continue
                j += 1
            if j < len(pattern) and pattern[j] == "]" and special:
                out, i = out + "?", j + 1
                continue
        out += pattern[i]
        i += 1
    return out


def braces_widened(token):
    """The pattern with every `{...}` group put as `*`: it matches every name the groups make, and more."""
    out, depth = "", 0
    for i, c in enumerate(token):
        escaped = i > 0 and token[i - 1] == "\\"
        if c == "{" and not escaped:
            if depth == 0:
                out += "*"
            depth += 1
        elif c == "}" and depth and not escaped:
            depth -= 1
        elif depth == 0:
            out += c
    return out


def names_key(token):
    """Is this the baseline key by its file name? Also a shell pattern that the key's name fits (`insurance-base*`)."""
    name = fold(gpath.basename(str(token).rstrip("/")))
    if name == KEY_NAME:
        return True
    name = widen_classes(name.replace("[^", "[!"))
    return any(c in name for c in "*?[") and len(name.strip("*?")) >= 4 and fits(KEY_NAME, name)


def brace_variants(token, cap=64):
    """The names bash would make from `{a,b}` groups, every group and every level. None when there are more than the cap."""
    done, todo = [], [token]
    while todo:
        item = todo.pop()
        group = re.search(r"\{([^{}]*,[^{}]*)\}", item)
        if not group:
            done.append(item)
        else:
            todo.extend(item[:group.start()] + part + item[group.end():] for part in group.group(1).split(","))
        if len(done) + len(todo) > cap:
            return None
    return done


def pattern_regex(pattern):
    """A shell pattern (`*`, `?`, `[...]`, `{a,b}` at any depth) as a regular expression for one file name."""
    out, depth, i = "", 0, 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            out += re.escape(pattern[i + 1])
            i += 2
            continue
        if c == "*":
            out += "[^/]*"
        elif c == "?":
            out += "[^/]"
        elif c == "[":
            end = pattern.find("]", i + 2)
            if end < 0:
                out += re.escape(c)
            else:
                body = pattern[i + 1:end].replace("\\", "\\\\")
                out += "[" + ("^" + body[1:] if body[:1] in "!^" else body) + "]"
                i = end
        elif c == "{":
            out += "(?:"
            depth += 1
        elif c == "," and depth:
            out += "|"
        elif c == "}" and depth:
            out += ")"
            depth -= 1
        else:
            out += re.escape(c)
        i += 1
    return out + ")" * depth  # an unclosed `{` is read as a group too: the wider reading


def could_name_key(token):
    """Can the last part of the pattern (after the last `/`) spell the key's file name? A pattern that cannot be read
    counts as a yes, and so does a `/` inside a brace group (`{.git/insurance-baseline.key,x}`): then the last part
    is not plain to cut off."""
    depth = 0
    for c in token:
        depth += (c == "{") - (c == "}" and depth > 0)
        if c == "/" and depth:
            return True
    last = widen_classes(token.replace("\\/", "/").replace("[^", "[!")).rsplit("/", 1)[-1]
    try:
        return re.fullmatch(pattern_regex(last), KEY_NAME, re.I) is not None
    except (re.error, RecursionError, OverflowError):
        return True


def walk_pattern(pattern):
    """The paths a glob pattern matches, hidden names included (Python's glob skips them before 3.11, and its option
    for them only exists from 3.11 on). `**` is read as `*`. Links are followed as the shell follows them."""
    drive, rest = os.path.splitdrive(pattern)
    parts = [p for p in re.split(r"[\\/]", rest) if p]
    start = drive + (os.sep if rest[:1] in "\\/" else "")
    todo = [(start or os.curdir, 0)]
    while todo:
        folder, depth = todo.pop()
        if depth == len(parts):
            yield folder
            continue
        part = parts[depth]
        if not any(c in part for c in "*?["):
            path = os.path.join(folder, part)
            if os.path.lexists(path):
                todo.append((path, depth + 1))
            continue
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for entry in names:
            if fits(entry, part.replace("**", "*")):
                todo.append((os.path.join(folder, entry), depth + 1))


def leads_to_key(g, token, base):
    """Does this path or shell pattern lead to the baseline key on the disk as it is now? A link is followed;
    a pattern (`*`, `?`, `[`, `{a,b}`) is expanded against the real files. Too many variants count as a yes."""
    token = str(token)
    if names_key(token):
        return True
    path = g.resolve(token, base)
    if path is not None and fold(gpath.basename(path)) == KEY_NAME:
        return True
    if not any(c in token for c in "*?[{"):
        return False
    if len(token) > 4000:
        return True  # a pattern too long to try counts as a yes: the owner decides
    variants, widened = brace_variants(token), False
    if variants is None:
        # Too many variants to try one by one (a block of code with many `{ a, b }` groups makes thousands). Then: can
        # the last part spell the key's name at all, and does the pattern with every group put as `*` (a wider match)
        # reach the key on the disk, through a link too?
        if could_name_key(token):
            return True
        variants = [braces_widened(token.replace("\\/", "/"))]
        widened = True
    for variant in variants:
        variant = widen_classes(variant.replace("[^", "[!"))  # bash also takes ^ for "not"; Python's glob takes only !
        if names_key(variant):
            return True
        full = gpath.expanduser(to_guard(variant))
        if not gpath.isabs(full):
            full = gpath.join(base or to_guard(os.getcwd()), full)
        try:
            # the widened pattern must also match hidden names a group could make (`{.l,x}ink`)
            found = walk_pattern(to_fs(full)) if widened else glob.iglob(to_fs(full))
            for count, match in enumerate(found):
                if fold(gpath.basename(gpath.realpath(to_guard(match)))) == KEY_NAME:
                    return True
                if count > 5000:
                    break
        except (OSError, ValueError, re.error):
            return False
    return False


def classify_read(g, token, base):
    if leads_to_key(g, token, base):
        return [("AG-SECRET-KEY-READ", KEY_NAME)]  # by name, wherever the git folder is and however the path is built
    path = g.resolve(token, base)
    if path is not None and is_secret_file(g, path):
        return [("AG-SECRET-READ", gpath.basename(path))]
    return []


def sample_of(pattern):
    return pattern.replace("**", "x").replace("*", "x").replace("?", "x")


def secret_name_samples(g):
    """One file name for each secret pattern (`*.pem` -> `x.pem`, `~/.ssh/**` -> `x`), and one path relative to its
    nearest folder for the patterns that name a folder (`~/.ssh/**` -> `.ssh/x`, `~/.aws/credentials` -> `.aws/credentials`)."""
    names, paths = [], []
    for pattern in g.settings.get("secret_files", DEFAULT_SECRET_FILES):
        pattern = str(pattern).replace("\\", "/")
        name = pattern.rsplit("/", 1)[-1]
        if name.strip("*?"):
            names.append(sample_of(name))
        if "/" in pattern.strip("/"):
            parts = [p for p in pattern.lstrip("~").strip("/").split("/") if p]
            paths.append(sample_of("/".join(parts[-2:])))
    return names, paths


def secret_folders(g):
    """(folder, file-name pattern) for each secret pattern that names a folder: `~/.ssh/**` -> (`.ssh`, `**`),
    `~/.aws/credentials` -> (`.aws`, `credentials`)."""
    found = []
    for pattern in g.settings.get("secret_files", DEFAULT_SECRET_FILES):
        parts = [p for p in str(pattern).replace("\\", "/").lstrip("~").strip("/").split("/") if p]
        if len(parts) >= 2:
            found.append((fold(parts[-2]), fold(parts[-1])))
    return found


def classify_grep_glob(g, pattern, label="Grep glob"):
    """Findings for the `glob` of a Grep call (or the `pattern` of a Glob call): a filter aimed at secret files (`.env*`,
    `*.pem`) shows their lines (their names, for Glob)."""
    variants = brace_variants(pattern)
    if variants is None:
        return [("AG-SECRET-READ", "%s %s" % (label, pattern[:80]))]  # too many variants to try: the owner decides
    allow = [fold(a) for a in g.settings.get("secret_files_allow", SECRET_FILES_ALLOW)]
    names = secret_name_samples(g)[0]
    for variant in variants:
        whole = fold(variant.replace("\\", "/")).replace("[^", "[!")
        folder_part, _, name = whole.rpartition("/")
        if not name:
            continue
        # A glob whose folder part can reach the git folder or a secret folder (`.git/*`, `a/.ssh/*.json`,
        # `**/.aws/credentials`) is aimed at it: each named folder is checked, at any depth, before the ordinary names.
        segments = [s for s in folder_part.split("/") if s.strip("*?")]
        if any(fits(".git", s) for s in segments) and fits(KEY_NAME, name):
            return [("AG-SECRET-KEY-READ", KEY_NAME)]
        if segments and g.settings.get("protect_secrets_read", True):
            for folder, file_name in secret_folders(g):
                if any(fits(folder, s) for s in segments) and (
                        not file_name.strip("*") or fits(sample_of(file_name), name)):
                    return [("AG-SECRET-READ", "%s %s" % (label, pattern[:80]))]
        if any(fits(fold(o.rsplit("/", 1)[-1]), name, wide=False) for o in ORDINARY_NAMES):
            continue  # a general filter: ordinary files fit its name too
        if fits(KEY_NAME, name):
            return [("AG-SECRET-KEY-READ", KEY_NAME)]
        if not g.settings.get("protect_secrets_read", True):
            continue
        for sample in names:
            sample = fold(sample)
            if fits(sample, name) and not any(fnmatch.fnmatchcase(sample, a) for a in allow):
                return [("AG-SECRET-READ", "%s %s" % (label, pattern[:80]))]
    return []


def check_grep(g, tool_input, base, pattern_key="glob", label="Grep glob"):
    """Grep shows the matching lines of the files it searches. A path that is a secret file (or the key), a folder
    that only holds secrets (`~/.ssh`), or a glob aimed at secret files is treated like reading them."""
    path = tool_input.get("path")
    if isinstance(path, str) and path:
        found = classify_read(g, path, base)
        folder = g.resolve(path, base)
        if not found and folder is not None and gpath.isdir(folder):
            if gpath.lexists(gpath.join(folder, KEY_NAME)):
                found = [("AG-SECRET-KEY-READ", KEY_NAME)]  # a search of the git folder reads the key in it
            else:
                # A folder that only holds secrets (`~/.ssh`), or one that holds a named secret file (`~/.aws`).
                names = ["x"] + [p.rsplit("/", 1)[-1] for p in secret_name_samples(g)[1]]
                if any(is_secret_file(g, gpath.join(folder, n)) for n in names):
                    found = [("AG-SECRET-READ", gpath.basename(folder.rstrip("/")) + "/")]
        for rule, detail in found:
            g.add("AG-SECRET-READ" if label.startswith("Glob") else rule, detail)
    pattern = tool_input.get(pattern_key)
    if isinstance(pattern, str) and pattern.strip():
        pattern = pattern.strip()
        whole = [pattern]
        if label.startswith("Glob") and isinstance(path, str) and path.strip() and not pattern.startswith(("/", "~")):
            whole.append(path.strip().rstrip("/\\") + "/" + pattern)  # a Glob lists what lies under its folder: read both together
        for each in whole:
            for rule, detail in classify_grep_glob(g, each, label):
                g.add("AG-SECRET-READ" if label.startswith("Glob") else rule, detail)  # a Glob lists names only: ask, never deny


def check_file_tool(g, tool, tool_input, base):
    """Findings for a call of one of the agent's file tools."""
    if tool == "Grep":
        check_grep(g, tool_input, base)
        return
    if tool == "Glob":
        check_grep(g, tool_input, base, "pattern", "Glob pattern")  # the same reading: the folder (`path`) and the pattern
        return
    key = "notebook_path" if tool == "NotebookEdit" else "file_path"
    token = tool_input.get(key) or tool_input.get("path") or ""
    if not isinstance(token, str) or not token:
        return
    if tool == "Read":
        for rule, detail in classify_read(g, token, base):
            g.add(rule, detail)
        return
    for rule, detail in classify_write(g, token, base):
        g.add(rule, detail)
