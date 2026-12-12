"""Commands that cannot be taken back, or that stop more than the agent means to: publishing a package, deleting or
publishing a repository, applying infrastructure with no review, deleting the volumes of a compose project, stopping
every process of a runtime. Each is asked about (`ask`), never refused: a person sometimes wants it, an agent must
not decide alone. Standard library only.

Everything here reads the words of one command (the wrappers `sudo`, `env`, pipes, `&&` and `bash -c` are handled
before this module sees it). The forms that are routine stay silent: `npm publish --dry-run`, `terraform apply` without
the flag, `docker compose down` without `-v`, `pkill -f "next dev"`, `kill 1234`, `gh pr merge`.
"""
import os
import re

import guard_data
from urllib.parse import urlsplit
from guard_parse import command_name, has_short_flag

# Words the shell puts in front of a command inside `if`, `for`, `while`: `then rm -rf "$DIR"`.
KEYWORDS = ("do", "then", "else", "elif", "{", "!", "if", "while", "until")


def program(token):
    name = os.path.basename(token.replace("\\", "/")).lower()
    return re.sub(r"\.(cmd|exe|bat|ps1)$", "", name)


def subwords(args, value_options=()):
    """The plain words of a command line: not options, and not the value of an option that takes one."""
    out, i = [], 0
    while i < len(args):
        token = args[i]
        if token == "--":
            out.extend(args[i + 1:])
            break
        if token.startswith("-") and len(token) > 1:
            i += 2 if token in value_options else 1
            continue
        out.append(token)
        i += 1
    return out


def flag_on(args, *names):
    """A long flag given on its own or as `--name=true`; `--name=false` does not count."""
    for token in args:
        if token == "--":
            break
        for name in names:
            if token == name or (token.startswith(name + "=") and token.split("=", 1)[1].lower() not in ("false", "0", "no")):
                return True
    return False


# ---- docker compose down -v ---------------------------------------------------------------------------
COMPOSE_VALUE = ("-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory", "--ansi",
                 "--parallel", "--progress", "-H", "--host", "--context", "-c")


def compose_down_volumes(name, args):
    """`docker compose down -v`, `docker compose down --volumes`, `docker-compose down -v`: the named volumes of the
    project are deleted with the containers, and a database lives in one. `down` alone keeps them."""
    if name in ("docker-compose", "podman-compose"):
        rest = args
    elif name in ("docker", "podman"):
        words = subwords(args, COMPOSE_VALUE)
        if words[:1] != ["compose"]:
            return False
        rest = args[args.index("compose") + 1:]
    else:
        return False
    words = subwords(rest, COMPOSE_VALUE)
    if words[:1] != ["down"]:
        return False
    after = rest[rest.index("down") + 1:]
    return flag_on(after, "--volumes") or any(re.fullmatch(r"-[a-zA-Z]*v[a-zA-Z]*", t) for t in after)


# ---- infrastructure applied with no review ---------------------------------------------------------------------
def infrastructure(name, args):
    """`terraform apply -auto-approve` (also tofu and terragrunt), `pulumi up --yes` / `-y`, `pulumi destroy`."""
    words = subwords(args)
    if name in ("terraform", "tofu", "terragrunt"):
        if "apply" in words[:2] and any(re.fullmatch(r"--?auto-approve(=(true|1|t))?", t, re.I) for t in args):
            return "%s apply -auto-approve changes the infrastructure with no review of the plan" % name
    elif name == "pulumi":
        yes = flag_on(args, "--yes") or has_short_flag(args, "y")
        if words[:1] in (["up"], ["update"]) and yes:
            return "pulumi up --yes changes the infrastructure with no review of the plan"
        if words[:1] in (["destroy"], ["down"]):
            return "pulumi destroy"
    return None


# ---- one-way doors: a repository, a release, a package -----------------------------------------------------------
def github_irreversible(name, args):
    if name != "gh":
        return None
    words = subwords(args, ("-R", "--repo", "--hostname"))
    if words[:2] == ["repo", "delete"]:
        return "gh repo delete removes the repository and its history"
    if words[:2] == ["repo", "archive"]:
        return "gh repo archive makes the repository read-only"
    if words[:2] == ["release", "delete"]:
        return "gh release delete removes a release others may rely on"
    if words[:2] == ["repo", "edit"]:
        for i, token in enumerate(args):
            if token.lower() == "--visibility=public" or (token == "--visibility" and args[i + 1:i + 2]
                                                          and args[i + 1].lower() == "public"):
                return "gh repo edit --visibility public shows the whole repository to everyone"
    return None


NPM_VALUE = ("--prefix", "-w", "--workspace", "--registry", "--tag", "--otp", "--access", "--userconfig", "--cache",
             "--filter", "-F", "--dir", "-C", "--cwd", "--publish-branch", "--loglevel")
CARGO_VALUE = ("--manifest-path", "-p", "--package", "--registry", "--index", "-j", "--jobs", "--target", "--features",
               "-F", "-Z", "--config", "--color", "--target-dir", "--profile")
PYTHON_VALUE = ("--repository", "-r", "--repository-url", "--publish-url", "--index", "--username", "-u", "--token", "-t",
                "--password", "-p", "--config-file", "--project", "--directory")
NOT_REAL_REGISTRY = re.compile(r"localhost|127\.0\.0\.1|\[::1\]|verdaccio|test\.pypi\.org|\btestpypi\b|test\.pypi", re.I)


def package_publish(name, args, depth=0):
    """The word that publishes (`npm publish`, `cargo publish`, `twine upload`, ...), or None. A dry run and a publish to
    a registry on this machine or to the test index of PyPI pass."""
    if depth > 3:
        return None
    if re.fullmatch(r"python[\d.]*|py", name):  # python -m twine upload
        for i, token in enumerate(args):
            if token == "-m" and args[i + 1:i + 2]:
                return package_publish(program(args[i + 1]), args[i + 2:], depth + 1)
        return None
    starter = name == "uvx" or (name in ("uv", "pipx") and subwords(args)[:1] == ["run"]) \
        or (name == "uv" and subwords(args)[:2] == ["tool", "run"])
    if starter:  # uvx twine upload, uv run twine upload, pipx run twine upload
        words = subwords(args, ("--from", "--with", "-p", "--python", "--spec"))
        if name != "uvx":
            words = words[2 if words[:2] == ["tool", "run"] else 1:]
        if words and words[0] in args:
            return package_publish(program(words[0]), args[args.index(words[0]) + 1:], depth + 1)
        return None
    values = CARGO_VALUE if name == "cargo" else (PYTHON_VALUE if name in ("uv", "twine", "poetry") else NPM_VALUE)
    words = subwords([a for a in args if not a.startswith("+")], values)
    verb = None
    if name in ("npm", "pnpm", "bun", "cargo", "uv", "poetry"):
        verb = "publish" if words[:1] == ["publish"] else None
    if name == "pnpm" and words[:2] in (["recursive", "publish"], ["m", "publish"], ["multi", "publish"]):
        verb = "publish"
    elif name == "yarn":
        for i in range(len(words)):
            if words[i:i + 1] == ["publish"] or words[i:i + 2] == ["npm", "publish"]:
                verb = "publish"
                break
    elif name == "twine":
        verb = "upload" if words[:1] == ["upload"] else None
    elif name == "gem":
        verb = "push" if words[:1] == ["push"] else None
    if not verb:
        return None
    if flag_on(args, "--dry-run") or (name == "cargo" and has_short_flag(args, "n")):
        return None
    if any(NOT_REAL_REGISTRY.search(t) for t in args):
        return None
    return "%s %s sends the package to a public registry, where it cannot be taken back" % (name, verb)


# ---- tunnels and gists: what leaves the machine on purpose ---------------------------------------------------------
def tunnel(name, args):
    """A program that makes this machine reachable from the internet: ngrok, cloudflared, localtunnel, tailscale funnel, bore,
    `ssh -R`. Reading a tunnel's state (`ngrok version`, `cloudflared tunnel list`, `tailscale funnel status`) passes, and so does
    `tailscale serve`, which stays inside the user's own network."""
    tool, rest = guard_data.unwrap(name, list(args))
    words = subwords(rest, ("--config", "--log", "--log-level", "--log-format", "--region", "--authtoken", "--loglevel", "--origincert",
                            "--credentials-file", "--url", "--logfile", "--metrics"))
    if tool == "ngrok" and words[:1] in (["http"], ["tcp"], ["tls"], ["start"], ["tunnel"]):
        return "ngrok %s publishes a local port on the internet" % words[0]
    if tool == "cloudflared" and (words[:2] == ["tunnel", "run"] or (words[:1] in (["tunnel"], []) and flag_on(rest, "--url", "--hello-world"))):
        return "cloudflared publishes a local port on the internet"
    if tool in ("localtunnel", "lt") and (tool == "localtunnel" or flag_on(rest, "--port") or has_short_flag(rest, "p")):
        return "localtunnel publishes a local port on the internet"
    if tool == "tailscale" and words[:1] == ["funnel"] and words[1:2] not in (["status"], ["reset"], ["off"]):
        return "tailscale funnel publishes a local port on the internet"
    if tool == "bore" and words[:1] == ["local"]:
        return "bore publishes a local port on the internet"
    if tool in ("ssh", "autossh"):
        for i, token in enumerate(rest):
            m = re.match(r"^-[A-Za-z0-9]*R(.*)$", token) if not token.startswith(("--", "-o")) else None
            spec = (m.group(1) or (rest[i + 1] if i + 1 < len(rest) else "")) if m else ""  # `-R spec`, `-R80:..`, `-NfR spec`
            if spec or re.match(r"-o\s*RemoteForward=", token, re.I) or (token == "-o" and rest[i + 1:i + 2]
                                                                                   and rest[i + 1].lower().startswith("remoteforward")):
                return "ssh -R opens a way in to this machine from the server"
    return None


def gist(name, args):
    if name == "gh" and subwords(args, ("-R", "--repo", "--hostname"))[:2] in (["gist", "create"], ["gist", "new"]):
        return "gh gist create sends local text to GitHub, where a secret gist can still be opened by anyone with the link"
    return None


# ---- where packages come from -----------------------------------------------------------------------------------------
OFFICIAL_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org", "test.pypi.org",
                  "download.pytorch.org"}  # the last one: the usual place of the PyTorch wheels
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
INDEX_FLAGS = ("--index-url", "--extra-index-url", "--index", "--default-index", "--find-links")
PIP_SHORT = ("-i", "-f")  # only for pip, uv, uvx and pipx: in the npm family `-f` is a plain switch and must not swallow a word
SOURCE_VARIABLES = re.compile(r"^(PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL|UV_EXTRA_INDEX_URL|UV_DEFAULT_INDEX|UV_INDEX|"
                              r"NPM_CONFIG_REGISTRY)=(.*)$", re.I | re.S)


def odd_source(value):
    """A package source that is a web address and is neither an official registry (https) nor this computer. A path or the name of an
    index set up in a settings file is not a web address and passes. The host is read by `urlsplit`, and an address with a user name
    in front (`http://localhost`, a user-name sign, another host) is never local."""
    value = value.strip("'\"")
    if "://" not in value:
        return False
    if value.lower().startswith(("file:", "git+file:")):
        return False
    try:
        parts = urlsplit(re.sub(r"^git\+", "", value, flags=re.I))
        host = (parts.hostname or "").lower()
    except ValueError:
        return True
    if "@" in parts.netloc:
        return True
    if parts.scheme.lower() in ("http", "https") and host in LOCAL_HOSTS:
        return False
    return not (parts.scheme.lower() == "https" and host in OFFICIAL_HOSTS)


def values_of(args, flags):
    """The values given to the flags: `--registry URL` and `--registry=URL`."""
    for i, token in enumerate(args):
        for flag in flags:
            if token == flag and i + 1 < len(args):
                yield args[i + 1]
            elif token.startswith(flag + "=") and flag.startswith("--"):
                yield token.split("=", 1)[1]
            elif len(flag) == 2 and token.startswith(flag) and len(token) > 2 and not token.startswith("--"):
                yield token[2:]  # `-ihttps://...`, `-fhttps://...` (a bundle of short flags is not parsed)


def package_source(seg, name, args):
    """The package source is replaced: pip or uv with another index, a plain `http://` address, an npm-family command with
    `--registry`, a registry or index written into the settings. The official registries and the machine itself pass. Not asked:
    `git+https://` installs and plain `https://` wheel addresses (common and not a change of source; left out after the
    history measurement), and any new package."""
    for token in seg:
        m = SOURCE_VARIABLES.match(token)
        if m and odd_source(m.group(2)):
            return "%s points the package manager at another source" % m.group(1)
    starter = name in ("npx", "pnpx", "bunx")
    tool, rest = (guard_data.unwrap(name, list(args)) if starter else (name, list(args)))
    if starter:  # `--registry` given to npx itself is dropped by the unwrap: read the original words
        for value in values_of(args, ("--registry",)):
            if odd_source(value):
                return "%s is told to use another registry" % name
    pip_family = bool(re.fullmatch(r"pip[\d.]*", tool)) or tool in ("uv", "uvx", "pipx")
    index_flags = INDEX_FLAGS + (PIP_SHORT if pip_family else ())
    words = subwords(rest, index_flags + (("--python", "-p") if pip_family else ("--registry",)))
    if re.fullmatch(r"pip[\d.]*", tool) or tool in ("uv", "uvx", "pipx"):
        pip_like = re.fullmatch(r"pip[\d.]*", tool) and words[:1] == ["install"]
        uv_like = tool == "uv" and (words[:2] in (["pip", "install"], ["pip", "compile"], ["pip", "sync"], ["tool", "install"])
                                    or words[:1] in (["add"], ["sync"], ["lock"], ["run"]))
        if pip_like or uv_like or tool == "uvx" or (tool == "pipx" and words[:1] == ["install"]):
            for value in values_of(rest, index_flags):
                if odd_source(value):
                    return "%s installs from another package index" % tool
            for token in rest:
                for found in re.findall(r"(?:git\+)?http://\S+", token):
                    if odd_source(found):
                        return "%s installs from a plain http:// address" % tool
        if re.fullmatch(r"pip[\d.]*", tool) and words[:2] == ["config", "set"] and len(words) > 2 \
                and re.search(r"index[-_]url", words[2], re.I) and odd_source(words[3] if len(words) > 3 else ""):
            return "pip config set changes the package index for every install"
    if tool in ("npm", "pnpm", "yarn", "bun", "npx", "pnpx", "bunx"):
        for value in values_of(rest, ("--registry",)):
            if odd_source(value):
                return "%s is told to use another registry" % tool
        if words[:2] == ["config", "set"] and len(words) > 3 and re.search(r"registry|npmRegistryServer", words[2], re.I) \
                and odd_source(words[3]):
            return "%s config set changes the registry for every install" % tool
    return None


# ---- killing by the name of a runtime -------------------------------------------------------------------------
BROAD_NAMES = {"node", "nodejs", "ruby", "java", "bash", "zsh", "sh", "electron", "code", "cursor", "claude", "bun",
               "deno"}
PKILL_VALUE = ("-u", "-U", "-g", "-G", "-P", "-s", "-t", "-F", "-T", "--signal", "--euid", "--uid", "--pgroup", "--group",
               "--parent", "--session", "--terminal", "--pidfile", "--ns", "--nslist")
KILLALL_VALUE = ("-u", "-s", "-o", "-y", "--user", "--signal", "--older-than", "--younger-than")


def broad_name(text):
    """The pattern is the bare name of a runtime (`node`, `^python3$`, `node|python`), not one program of a project."""
    for alternative in text.strip("()").split("|"):
        alternative = os.path.basename(alternative.strip().strip("^$\"'").replace("\\", "/")).lower()
        alternative = re.sub(r"\.exe$", "", alternative).rstrip("$")
        if alternative in BROAD_NAMES or re.fullmatch(r"python[\d.]*", alternative):
            return True
    return False


def mass_kill(name, args):
    """`pkill node`, `pkill -f python`, `killall -9 node`, `taskkill /F /IM node.exe`. A name with an argument in it
    (`pkill -f "next dev"`), a program of a project (`my-server.js`) and `kill 1234` pass."""
    if name == "pkill":
        words = subwords(args, PKILL_VALUE)
        if words and broad_name(words[0]):
            return "pkill %s" % words[0]
    elif name == "killall":
        for word in subwords(args, KILLALL_VALUE):
            if broad_name(word):
                return "killall %s" % word
    elif name == "taskkill":
        lowered = [t.lower() for t in args]
        for i, token in enumerate(lowered[:-1]):
            if token == "/im" and broad_name(args[i + 1]):
                return "taskkill /IM %s" % args[i + 1]
    return None


# ---- a variable that may be empty, as the whole path of a recursive delete -------------------------------------------
WHOLE_VARIABLE = re.compile(r"^\$(?:\{(?P<a>[A-Za-z_]\w*)\}|(?P<b>[A-Za-z_]\w*))(?:/\*?)?$")
# Variables a shell always has: an empty one would be a broken shell, not a typing mistake.
ALWAYS_SET = {"HOME", "PWD", "OLDPWD", "TMPDIR", "TMP", "TEMP", "USER", "LOGNAME", "SHELL", "PATH", "CLAUDE_PROJECT_DIR",
              "HOSTNAME", "TERM", "LANG"}


def set_before(text, var):
    """The command line sets the variable before the first place that uses it (`VAR=`, `for VAR in`, `read VAR`, `local VAR`,
    `getopts x VAR`), or makes an unset variable an error (`set -u`, `set -o nounset`). Only the text in front of the use is
    read, with comments cut out; quotes are not parsed, so an assignment inside a string still counts (a limit, kept simple)."""
    name = re.escape(var)
    use = re.search(r"\$\{?%s\b" % name, text)
    before = re.sub(r"(^|\s)#[^\n]*", r"\1", text[:use.start()] if use else text)
    return bool(re.search(r"(?<![\w$])%s\+?=|\b(?:for|select)\s+%s\b|\b(?:read|local|declare|typeset|readonly|export|"
                          r"getopts|mapfile|readarray)\b[^;&|\n]*?\b%s\b|\bset\s+(?:-[a-zA-Z]*u|-o\s+nounset)"
                          % (name, name, name), before))


def variable_of(g, token):
    """The name when the whole path is one variable that nothing set before and nothing guards, else None."""
    m = WHOLE_VARIABLE.match(token)
    if not m:
        return None  # `${VAR:?}`, `${VAR:-x}` and `$VAR/build` do not match: guarded, or not the whole path
    var = m.group("a") or m.group("b")
    if var in ALWAYS_SET or var in g.variables or os.environ.get(var):
        return None
    if set_before(getattr(g, "raw_command", ""), var):
        return None
    return var


def unset_path(g, name, args):
    """`rm -rf $DIR/`, `find $DIR -delete` where nothing in the command set DIR: if it is empty, the command deletes
    the root folder or the current folder."""
    if name == "rm":
        recursive, targets, end = False, [], False
        for token in args:
            if not end and token == "--":
                end = True
            elif not end and token.startswith("--"):
                recursive = recursive or token == "--recursive"
            elif not end and token.startswith("-") and len(token) > 1:
                recursive = recursive or bool(re.search(r"[rR]", token))
            else:
                targets.append(token)
        if recursive:
            for target in targets:
                var = variable_of(g, target)
                if var:
                    return var
    elif name == "find":
        i = 0
        while i < len(args) and args[i] in ("-H", "-L", "-P"):
            i += 1
        starts = []
        while i < len(args) and not args[i].startswith("-") and args[i] not in ("(", "!"):
            starts.append(args[i])
            i += 1
        rest = args[i:]
        deletes = "-delete" in rest or any(
            t in ("-exec", "-execdir") and program(rest[j + 1] if j + 1 < len(rest) else "") == "rm"
            for j, t in enumerate(rest))
        if deletes:
            for start in starts:
                var = variable_of(g, start)
                if var:
                    return var
    return None


# ---- entry point --------------------------------------------------------------------------------------------------
def check_segment(g, seg):
    """Findings for one command of a shell line (`seg` as the walker reads it, wrappers included)."""
    words = list(seg)
    while words and words[0] in KEYWORDS:
        words = words[1:]
    name, args = command_name(words)
    if not name:
        return
    name = program(name)
    if compose_down_volumes(name, args):
        g.add("AG-CLOUD-DESTRUCTIVE", "docker compose down -v deletes the volumes of the project")
    found = infrastructure(name, args)
    if found:
        g.add("AG-CLOUD-DESTRUCTIVE", found)
    found = github_irreversible(name, args)
    if found:
        g.add("AG-GH-IRREVERSIBLE", found)
    found = package_publish(name, args)
    if found:
        g.add("AG-PACKAGE-PUBLISH", found)
    found = mass_kill(name, args)
    if found:
        g.add("AG-PROC-MASS-KILL", found)
    found = tunnel(name, args)
    if found:
        g.add("AG-NET-TUNNEL", found)
    found = gist(name, args)
    if found:
        g.add("AG-NET-GIST", found)
    found = package_source(seg, name, args)
    if found:
        g.add("AG-PACKAGE-SOURCE", found)
    var = unset_path(g, name, args)
    if var:
        g.add("AG-FS-UNSET-VARIABLE", "$%s is not set in this command; if it is empty this deletes the root folder or "
                                           "the current folder" % var)
