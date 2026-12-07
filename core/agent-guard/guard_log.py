"""Journal, call counter and secret masking for the agent guard. Standard library only.

Journal: one JSON line per decision that is not "no opinion" (deny, ask, error), in `<git dir>/agent-guard.jsonl`
(outside the working copy, so it is never committed). With no usable git folder the file lies in the user's own
cache folder, `~/.cache/agent-guard/<tag>`, created with mode 0700; the guard checks that the folder belongs to the
current user and is not a link. Files are opened without following links (O_NOFOLLOW) and created with mode 0600.
A failure to write never breaks the hook.

Call counter: a small file `<git dir>/agent-guard.count` with the number of calls and the time of the last
one, so that `guard_cli.py doctor` can show the hook is alive without a journal line for every harmless command.

What the journal keeps of a command is the setting `log_input`: "masked" (default: the first N characters with
secret-looking values replaced), "hash" (only a short hash of the masked text) or "none".
"""
import json
import os
import re
import stat
import time

JOURNAL_NAME = "agent-guard.jsonl"
COUNTER_NAME = "agent-guard.count"
MAX_JOURNAL_BYTES = 2 * 1024 * 1024
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

SECRET_NAME = r"[A-Za-z0-9_.-]{0,64}(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIAL|AUTH)[A-Za-z0-9_.-]{0,64}"
DB_CLIENTS = r"\b(?:mysql|mariadb|mysqldump|mysqladmin|mycli|psql|pg_dump|pg_restore|mongo|mongosh|redis-cli|sqlcmd)\b"
# Plain texts, compiled by `re` at the first use: masking runs only when a stop is written to the journal, and a call
# that finds nothing should not pay for compiling twenty patterns.
MASKS = (
    # NAME=value and --name value / --name=value for names that look like secrets
    (r"(?i)\b(%s)(\s*=\s*)(\"[^\"]*\"|'[^']*'|\S+)" % SECRET_NAME, r"\1\2***"),
    (r"(?i)(--[a-z-]*(?:pass|password|passwd|token|secret|api-key|apikey|auth)[a-z-]*)([=\s]+)(\"[^\"]*\"|'[^']*'|[^\s-]\S*)",
     r"\1\2***"),
    # curl -u user:pass, --user user:pass (only when the value has a colon: `sudo -u root` is left alone)
    (r"(?<!\S)(-u|--user)([ =]+)(?=\"?'?[^\s:]*:)(\"[^\"]*\"|'[^']*'|\S+)", r"\1\2***"),
    # sshpass -p secret
    (r"(\bsshpass\s+(?:-\w+\s+)*-p)(\s*)(\"[^\"]*\"|'[^']*'|\S+)", r"\1\2***"),
    # headers: Authorization: ..., X-Api-Key: ..., anything-token: ..., and a bare Bearer value
    (r"(?i)\b([\w-]*(?:authorization|key|token|secret|password|auth)[\w-]*:\s*)(?:(?:bearer|basic|token)\s+)?[^\s'\",;]+",
     r"\1***"),
    (r"(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1\2***"),
    # https://user:pass@host and https://token@host
    (r"(://[^/\s:@]+:)[^@\s/]+(@)", r"\1***\2"),
    (r"(://)[A-Za-z0-9_.~-]{20,}(@)", r"\1***\2"),
    # well-known shapes, in case they stand alone
    (r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})", "***"),
    (r"\bsk-[A-Za-z0-9_-]{16,}", "***"),
    (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "***"),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "***"),
    (r"\bAIza[0-9A-Za-z_-]{30,}", "***"),
    (r"\bglpat-[A-Za-z0-9_-]{16,}", "***"),
    (r"\bnpm_[A-Za-z0-9]{30,}", "***"),
    (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}", "***"),
    (r"\b[A-Fa-f0-9]{64,}\b", "***"),  # a gate fingerprint; a 40-letter commit id stays readable
)


def mask_secrets(text):
    for pattern, replacement in MASKS:
        text = re.sub(pattern, replacement, text)
    if re.search(DB_CLIENTS, text):  # mysql -pSECRET, psql ... -pSECRET: an attached value after -p
        text = re.sub(r"(?<!\S)-p(?=[^\s-])\S+", "-p***", text)
    return text


def find_git_dir(root):
    """The real git folder of a project root (a `.git` folder, or the target of a `.git` file), else None.
    A `.git` that is a link is not followed."""
    dot = os.path.join(root, ".git")
    try:
        mode = os.lstat(dot).st_mode
        if os.name == "nt" and is_link(dot):
            return None  # a junction shows as a folder to lstat on Windows: it is a link all the same
        if stat.S_ISDIR(mode):
            return dot
        if stat.S_ISREG(mode):
            with open(dot, encoding="utf-8", errors="replace") as handle:
                first = handle.readline().strip()
            if first.startswith("gitdir:"):
                target = first.split(":", 1)[1].strip()
                if not os.path.isabs(target):
                    target = os.path.join(root, target)
                if os.path.isdir(target):
                    return os.path.normpath(target)
    except OSError:
        pass
    return None


def cache_dir(root):
    """The user's own fallback folder for a project without a git folder, or None when it cannot be trusted."""
    import hashlib  # only here and in `build_entry`: most calls never need it
    tag = hashlib.sha256(os.path.realpath(root).encode("utf-8", "replace")).hexdigest()[:12]
    return os.path.join(os.path.expanduser("~"), ".cache", "agent-guard", tag)


def trusted_folder(path, create=False):
    """True if `path` is a real folder (not a link) owned by this user; with `create`, make it with mode 0700."""
    try:
        if create and not os.path.lexists(path):
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            os.mkdir(path, 0o700)
        info = os.lstat(path)
        if os.name == "nt":
            # Windows has no owner id and no mode bits to read here (every folder shows as 0777): who may write is
            # set by the access list the folder inherits from the user's profile. A link or a junction is refused.
            return stat.S_ISDIR(info.st_mode) and not is_link(path)
        mine = not hasattr(os, "getuid") or info.st_uid == os.getuid()
        return stat.S_ISDIR(info.st_mode) and mine and not (info.st_mode & 0o022)
    except OSError:
        return False


def state_dir(root):
    """Where the journal and the counter live (the path only; nothing is created here)."""
    return find_git_dir(root) or cache_dir(root)


def prepare_state_dir(root):
    """The state folder, ready for writing and trusted, or None."""
    git_dir = find_git_dir(root)
    if git_dir:
        return git_dir
    folder = cache_dir(root)
    return folder if trusted_folder(folder, create=True) else None


def journal_path(root):
    return os.path.join(state_dir(root), JOURNAL_NAME)


def counter_path(root):
    return os.path.join(state_dir(root), COUNTER_NAME)


def now_text():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def is_link(path):
    """A symbolic link or (Windows) a junction."""
    return os.path.islink(path) or bool(getattr(os.path, "isjunction", lambda p: False)(path))


def refuse_link(path):
    """Where the system has no O_NOFOLLOW (Windows), a link at the last path component is refused by looking first."""
    if not NOFOLLOW and is_link(path):
        raise OSError("%s is a link" % path)


def open_no_follow(path, flags, mode=0o600):
    """os.open that refuses a link at the last path component; returns a file object."""
    refuse_link(path)
    descriptor = os.open(path, flags | NOFOLLOW, mode)
    return os.fdopen(descriptor, "r" if flags & (os.O_WRONLY | os.O_RDWR) == 0 else "a" if flags & os.O_APPEND else "w",
                     encoding="utf-8", errors="replace")


def build_entry(entry, max_chars, log_input):
    entry = dict(entry)
    text = entry.pop("input", "")[:max_chars * 8 + 2000]  # a huge command is cut first: masking stays fast
    masked = mask_secrets(text)
    if log_input == "masked":
        entry["input"] = masked[:max_chars]
    elif log_input == "hash":
        import hashlib
        entry["input_hash"] = hashlib.sha256(masked.encode("utf-8", "replace")).hexdigest()[:16]
    entry["time"] = now_text()
    return entry


def write_entry(root, entry, max_chars=200, log_input="masked"):
    """Append one entry. Never raises."""
    try:
        folder = prepare_state_dir(root)
        if not folder:
            return False
        path = os.path.join(folder, JOURNAL_NAME)
        line = json.dumps(build_entry(entry, max_chars, log_input), ensure_ascii=False, sort_keys=True)
        try:
            if os.lstat(path).st_size > MAX_JOURNAL_BYTES:
                os.replace(path, path + ".1")
        except OSError:
            pass
        with open_no_follow(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND) as handle:
            handle.write(line + "\n")
        return True
    except Exception:
        return False


def count_call(root, stopped=False):
    """Record one hook call in the counter file. Never raises."""
    try:
        folder = prepare_state_dir(root)
        if not folder:
            return False
        path = os.path.join(folder, COUNTER_NAME)
        data = read_counter(root)
        data["calls"] = int(data.get("calls", 0)) + 1
        data["last"] = now_text()
        if stopped:
            data["last_stop"] = data["last"]
        tmp = "%s.%d.tmp" % (path, os.getpid())
        descriptor = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        os.replace(tmp, path)  # replaces a link by the file; it never writes through the link
        return True
    except Exception:
        return False


def read_text(path):
    refuse_link(path)
    descriptor = os.open(path, os.O_RDONLY | NOFOLLOW)
    with os.fdopen(descriptor, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def read_counter(root):
    try:
        data = json.loads(read_text(counter_path(root)))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def read_entries(root, limit=None):
    """The journal lines as dicts (the newest last); unreadable lines are skipped."""
    entries = []
    try:
        lines = read_text(journal_path(root)).splitlines()
    except OSError:
        return []
    for line in lines:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            entries.append(item)
    return entries[-limit:] if limit else entries
