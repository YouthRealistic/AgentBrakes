#!/usr/bin/env python3
"""Secret scanner: keys, tokens and passwords in staged files, in the commit message and in the whole history.

  secret_scan.py                       scan the staged files (reads the index, not the disk); the commit gate
  secret_scan.py --text FILE           scan one text (the commit message): history keeps it forever
  secret_scan.py --history             scan every commit of the repository (git log -p), the messages too
  secret_scan.py --baseline-create     write the fingerprints of what is already there (add --include-history
                                       to cover the history as well); the gate then stops only what is new
  secret_scan.py --baseline-show       list the baseline and mark the entries that no longer exist
  secret_scan.py --baseline-update     drop stale entries; with --add-new also accept the current findings
  secret_scan.py --list-rules          the rule identifiers, by group

Values are never printed. A finding is shown as a rule identifier, a file and a line (history: also the commit,
and the length of the value with its first four characters when it is long). The baseline file holds hashes, not values.
The baseline file holds keyed hashes (HMAC); the key lives in the git folder, outside the working copy. The commands that
write the baseline need a live terminal and a typed confirmation: they are for the owner, not for a script or an agent.
A line that contains `insurance:allow-secret` is never reported (for a fake value you put there on purpose).
Settings (steps.secret_scan in insurance.config.json): allow_paths, extra_patterns, disabled_rules, allow_regex,
entropy, baseline_file.
"""
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from collections import namedtuple

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import insurance_config as cfg  # noqa: E402
from findings import emit  # noqa: E402
import secret_rules as sr  # noqa: E402
from pathtext import plain  # noqa: E402

ALLOW_MARK = "insurance:allow-secret"
BASELINE_DEFAULT = "insurance.secrets-baseline.json"
KEY_NAME = "insurance-baseline.key"
MAX_LINE = 20000
LONG_LINE_OVERLAP = 1000  # longer than any key a rule describes
GENERIC_MAX_LINE = 2000
MAX_FILE = 1000000
LIST_LIMIT = 25
HUNK = re.compile(r"^@@ -\S+ \+(\d+)")
Found = namedtuple("Found", "path line rule value")


class Scanner:
    def __init__(self, settings):
        disabled = set(settings.get("disabled_rules", []))
        self.rules = [r for r in sr.RULES if r.id not in disabled]
        for number, extra in enumerate(settings.get("extra_patterns", []), 1):
            self.rules.append(sr.Rule(extra.get("id", "SEC-CUSTOM-%d" % number), "custom",
                                      extra.get("name", "custom rule"), re.compile(extra["regex"]), None, False, None, None))
        self.allow_lines = [re.compile(rx) for rx in settings.get("allow_regex", [])]
        self.allow_paths = [re.compile(rx) for rx in settings.get("allow_paths", [])]
        entropy = settings.get("entropy", True)
        limits = entropy if isinstance(entropy, dict) else {}
        self.entropy_on = bool(entropy) and not (isinstance(entropy, dict) and entropy.get("enabled") is False)
        self.base64_min = float(limits.get("base64_min", 4.5))
        self.hex_min = float(limits.get("hex_min", 3.6))
        self.high_entropy_off = sr.HIGH_ENTROPY_ID in disabled

    def path_allowed(self, path):
        return any(rx.search(path) for rx in self.allow_paths)

    @staticmethod
    def path_skipped(path):
        return bool(sr.BINARY_FILE.search(path))

    def scan_line(self, line, noisy=False):
        """[(rule id, value)] found in one line. A very long line (a minified file, a data dump) is read in
        overlapping pieces, so a key inside it is still found; it is never skipped whole."""
        if ALLOW_MARK in line:
            return []
        if len(line) > MAX_LINE:
            found, seen = [], set()
            step = MAX_LINE - LONG_LINE_OVERLAP
            for start in range(0, len(line), step):
                for rule_id, value in self.scan_line(line[start:start + MAX_LINE], noisy):
                    if (rule_id, value) not in seen:
                        seen.add((rule_id, value))
                        found.append((rule_id, value))
            return found
        if self.allow_lines and any(rx.search(line) for rx in self.allow_lines):
            return []
        if "base64," in line:
            line = sr.DATA_URI.sub(" ", line)
        low = line.lower()
        short = len(line) <= GENERIC_MAX_LINE
        found = []
        seen = set()
        for rule in self.rules:
            if rule.hint and not any(h in low for h in rule.hint):
                continue
            if rule.group == sr.GENERIC and (noisy or not short):
                continue
            for match in rule.regex.finditer(line):
                if rule.check and not rule.check(match):
                    continue
                value = match.group("v") if "v" in rule.regex.groupindex else match.group(0)
                if value in seen or (rule.fake and sr.is_fake(value)):
                    continue
                if rule.entropy and sr.entropy(value) < rule.entropy:
                    continue
                seen.add(value)
                found.append((rule.id, value))
        if self.entropy_on and not self.high_entropy_off and not noisy and short:
            for value in sr.entropy_candidates(line, self.base64_min, self.hex_min):
                if not any(value in other or other in value for other in seen):
                    seen.add(value)
                    found.append((sr.HIGH_ENTROPY_ID, value))
        return found

    def scan_text(self, text, path):
        noisy = bool(sr.NOISY_FILE.search(path))
        out = []
        for number, line in enumerate(text.splitlines(), 1):
            for rule_id, value in self.scan_line(line, noisy):
                out.append(Found(path, number, rule_id, value))
        return out


def fingerprint(found, key=None):
    """A hash of rule, file and value. With a key it is an HMAC (what the baseline stores: a weak value cannot be
    guessed from the file without the key); without a key it is a plain hash that only lives in memory."""
    data = ("%s\0%s\0%s" % (found.rule, found.path, found.value)).encode("utf-8", "replace")
    if key:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def git_env():
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_DIR")}


def git_bytes(*args, **kwargs):
    done = subprocess.run(["git"] + list(args), capture_output=True, env=git_env(), **kwargs)
    return done.stdout if done.returncode == 0 else None


def index_entries(only=None):
    """[(sha, path)] of the regular files in the git index (what a commit would hold), optionally only some paths."""
    raw = git_bytes("ls-files", "-s", "-z") or b""
    entries = []
    for item in raw.split(b"\0"):
        if not item or b"\t" not in item:
            continue
        meta, _, name = item.partition(b"\t")
        mode, sha = meta.split()[:2]
        path = name.decode("utf-8", "replace")
        if mode in (b"100644", b"100755") and (only is None or path in only):
            entries.append((sha.decode(), path))
    return entries


def read_blobs(entries):
    """Yield (path, bytes or None) with one git process per 300 files instead of one per file."""
    for start in range(0, len(entries), 300):
        chunk = entries[start:start + 300]
        done = subprocess.run(["git", "cat-file", "--batch"], input=("\n".join(s for s, _ in chunk) + "\n").encode(),
                              capture_output=True, env=git_env())
        data, pos = done.stdout, 0
        for _, path in chunk:
            end = data.index(b"\n", pos)
            header = data[pos:end].split()
            pos = end + 1
            if len(header) < 3 or header[1] != b"blob":
                yield path, None
                continue
            size = int(header[2])
            yield path, data[pos:pos + size]
            pos += size + 1


def scan_entries(scanner, entries):
    """Scan files of the index. Returns (findings, number of files, number skipped as binary or large).
    Text files that were too large to scan are named in `scanner.too_large`: a skipped file must be visible."""
    found, skipped, count = [], 0, 0
    scanner.too_large = []
    todo = []
    for sha, path in entries:
        count += 1
        if scanner.path_allowed(path):
            continue
        if scanner.path_skipped(path):
            skipped += 1
            continue
        todo.append((sha, path))
    for path, blob in read_blobs(todo):
        if blob is None or b"\0" in blob[:8000] or len(blob) > MAX_FILE:
            skipped += 1
            if blob is not None and b"\0" not in blob[:8000]:
                scanner.too_large.append(path)
            continue
        found += scanner.scan_text(blob.decode("utf-8", "replace"), path)
    return found, count, skipped


HistoryFound = namedtuple("HistoryFound", "commit path line rule value more")


def scan_history(scanner):
    """Every added line and every message in `git log -p`. Returns (findings, commits). The oldest commit
    that holds a finding is reported; later commits that hold the same one are only counted."""
    env = git_env()
    cmd = ["git", "-c", "core.quotepath=off", "log", "--all", "--reverse", "-p", "-U0", "--no-color", "--no-ext-diff",
           "--no-textconv", "--format=%x01%H%n%B%x02"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    first, order, commits = {}, [], 0
    commit, state, message = "", "none", []
    path, number, header, skip, noisy = None, 0, False, True, False

    def add(found, where):
        key = fingerprint(found)
        if key in first:
            first[key][1] += 1
        else:
            first[key] = [HistoryFound(where, found.path, found.line, found.rule, found.value, 0), 0]
            order.append(key)

    for raw in proc.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\n").rstrip("\r")
        if line.startswith("\x01"):
            commit, state, message = line[1:], "message", []
            commits += 1
            continue
        if state == "message":
            if "\x02" in line:
                message.append(line.split("\x02")[0])
                for f in scanner.scan_text("\n".join(l for l in message if not l.startswith("#")), "commit message"):
                    add(f, commit)
                state, path, header = "diff", None, False
            else:
                message.append(line)
            continue
        if line.startswith("diff --git "):
            header, path = True, None
        elif header and line.startswith("+++ "):
            name = line[4:].rstrip("\t")
            path = None if name == "/dev/null" else (name[2:] if name.startswith("b/") else name)
            skip = path is None or scanner.path_allowed(path) or scanner.path_skipped(path)
            noisy = bool(path and sr.NOISY_FILE.search(path))
        elif line.startswith("@@"):
            header = False
            hunk = HUNK.match(line)
            number = int(hunk.group(1)) if hunk else 0
        elif not header and line.startswith("+") and path is not None and not skip:
            for rule_id, value in scanner.scan_line(line[1:], noisy):
                add(Found(path, number, rule_id, value), commit)
            number += 1
    proc.wait()
    return [HistoryFound(*first[k][0][:5], first[k][1]) for k in order], commits


# ---------- baseline ----------

def baseline_path(settings, override=None):
    name = override or settings.get("baseline_file") or BASELINE_DEFAULT
    return name if os.path.isabs(name) else os.path.join(cfg.repo_top() or ".", name)


def key_path():
    common = (git_bytes("rev-parse", "--path-format=absolute", "--git-common-dir") or b"").decode("utf-8", "replace").strip()
    return os.path.join(common, KEY_NAME) if common else ""


def load_key():
    """The baseline key of this clone, or None. A link or a short file is not trusted."""
    path = key_path()
    if not path or os.path.islink(path) or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="ascii") as handle:
            raw = bytes.fromhex(handle.read().strip())
    except (OSError, ValueError):
        return None
    return raw if len(raw) >= 32 else None


def create_key():
    """Make the key once (mode 0600, never through a link). Returns the key, or None when it cannot be made."""
    existing = load_key()
    path = key_path()
    if existing or not path or os.path.islink(path) or os.path.exists(path):
        return existing
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        return None
    raw = os.urandom(32)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(raw.hex() + "\n")
    return raw


def load_baseline(path, key):
    """({fingerprint: entry}, problem). A baseline file without this clone's key cannot be used: the gate then
    treats every finding as new and says why."""
    if not os.path.isfile(path):
        return {}, ""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        entries = {e["fingerprint"]: e for e in data.get("entries", [])}
    except (OSError, ValueError, KeyError, TypeError):
        return {}, "the baseline file %s cannot be read" % os.path.basename(path)
    if key is None:
        return {}, ("the baseline file exists, but this clone has no key for it, so it is not used "
                    "(the key is made per clone; see 'Baseline' in the package README)")
    return entries, ""


def write_baseline(path, entries):
    ordered = sorted(entries.values(), key=lambda e: (e["path"], e["rule"], e["fingerprint"]))
    data = {"version": 1,
            "about": "Findings that were already in the repository when this file was written. Keyed hashes, not values. "
                     "The commit gate stops only what is not listed here. Review every change of this file.",
            "scheme": "hmac-sha256, key in the git folder of each clone", "entries": ordered}
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")


def entry_of(found, source, key):
    return {"rule": found.rule, "path": found.path, "line": found.line, "source": source, "fingerprint": fingerprint(found, key)}


def advice(history=False, message=False):
    print("  How to fix, for each one:")
    if message:
        print("    1. Name the variable in the message, not the value. Write the message again without it.")
    else:
        print("    1. A real secret: take it out of the file and read it from an environment variable or from a file that")
        print("       git ignores (a .env file you list in .gitignore).")
        print("    2. A fake value (a test, an example, a documentation sample): put `%s` in a comment on the same line," % ALLOW_MARK)
        print("       or list the file in steps.secret_scan.allow_paths in insurance.config.json.")
    print("  A key that was ever in a file or a message must be treated as exposed: replace it at the service that issued it.")
    print("  Taking it out of the file does not make it safe again" + ("; history keeps it." if history else "."))


def show_list(items, fmt):
    for item in items[:LIST_LIMIT]:
        print(fmt(item))
    if len(items) > LIST_LIMIT:
        print("  · ... and %d more" % (len(items) - LIST_LIMIT))


def label(rule):
    return "%s (%s)" % (rule, sr.RULE_NAMES.get(rule, "custom rule"))


# ---------- commands ----------

def run_gate(scanner, settings, base_override):
    names = (git_bytes("diff", "--cached", "--no-renames", "--name-only", "--diff-filter=d", "-z") or b"").split(b"\0")
    files = {n.decode("utf-8", "replace") for n in names if n}
    if not files:
        print("· [secret_scan] nothing to check: no files in this commit")
        return 0
    found, count, skipped = scan_entries(scanner, index_entries(files))
    key = load_key()
    known, problem = load_baseline(baseline_path(settings, base_override), key)
    new = [f for f in found if fingerprint(f, key) not in known]
    if new:
        print("✗ [secret_scan] %d possible secret(s) in the staged files (values are not printed):" % len(new))
        if problem:
            print("  note: " + problem)
        show_list(new, lambda f: "  · %s, line %d: %s" % (plain(f.path), f.line, label(f.rule)))
        for f in new:
            emit("secrets", "error", f.path, f.line, "possible secret, rule %s (the value is not shown)" % label(f.rule))
        advice()
        return 1
    note = ", %d known from the baseline not counted" % len(found) if found else ""
    extra = ", %d skipped as binary or large" % skipped if skipped else ""
    for path in getattr(scanner, "too_large", [])[:10]:
        print("⚠ [secret_scan] NOT scanned, larger than %d bytes: %s" % (MAX_FILE, plain(path)))
        emit("secrets", "warning", path, None, "not scanned: larger than %d bytes" % MAX_FILE)
    print("✓ [secret_scan] no new secrets found (%d file(s)%s%s)" % (count, extra, note))
    return 0


def run_text(scanner, path):
    try:
        raw = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        raw = ""
    text = "\n".join(l for l in raw.splitlines() if not l.startswith("#"))
    found = scanner.scan_text(text, "commit message")
    if found:
        print("✗ [secret_scan] something in the commit message looks like a secret (values are not printed):")
        show_list(found, lambda f: "  · commit message, line %d: %s" % (f.line, label(f.rule)))
        advice(message=True)
        return 1
    print("✓ [secret_scan] no secrets found (commit message)")
    return 0


def run_history(scanner, settings, base_override):
    found, commits = scan_history(scanner)
    key = load_key()
    known, problem = load_baseline(baseline_path(settings, base_override), key)
    new = [f for f in found if fingerprint(Found(f.path, f.line, f.rule, f.value), key) not in known]
    if new:
        if problem:
            print("  note: " + problem)
        print("✗ [secret_scan] history: %d finding(s) in %d commit(s) (values are not printed):" % (len(new), commits))

        def row(f):
            more = "  [also in %d later commit(s)]" % f.more if f.more else ""
            return "  · %s  %s, line %d: %s  %s%s" % (f.commit[:12], plain(f.path), f.line, label(f.rule), sr.mask(f.value), more)
        show_list(new, row)
        advice(history=True)
        return 1
    note = " (%d known from the baseline not counted)" % len(found) if found else ""
    print("✓ [secret_scan] history: no secrets found in %d commit(s)%s" % (commits, note))
    return 0


def current_findings(scanner, with_history, key):
    found, _, _ = scan_entries(scanner, index_entries())
    tree = [entry_of(f, "tree", key) for f in found]
    hist = []
    if with_history:
        hist = [entry_of(Found(h.path, h.line, h.rule, h.value), "history", key) for h in scan_history(scanner)[0]]
    return tree, hist


def confirm_owner(action):
    """Commands that change what the gate lets through are for the person at the keyboard. No terminal, no write:
    a script or an agent cannot approve a finding for itself this way."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("✗ [secret_scan] %s changes what the commit gate lets through. That is the owner's decision: run this "
              "command yourself in a terminal. It does not run from a script or from an agent." % action, file=sys.stderr)
        return False
    print("%s writes the list of findings the gate will accept from now on. Read each one first." % action)
    sys.stdout.write("Type the word accept to continue: ")
    sys.stdout.flush()
    return sys.stdin.readline().strip() == "accept"


def run_baseline(command, scanner, settings, args):
    path = baseline_path(settings, args["baseline_file"])
    writing = command in ("create", "update")
    key = load_key()
    old, problem = load_baseline(path, key)
    with_history = args["include_history"]
    if writing:
        if command == "create" and os.path.isfile(path) and not args["force"]:
            print("✗ [secret_scan] %s already exists. Use --baseline-update, or --force to write it again." % path, file=sys.stderr)
            return 2
        if command == "update" and not key:
            print("✗ [secret_scan] this clone has no baseline key; use --baseline-create (with --force) to make one.", file=sys.stderr)
            return 2
        if not confirm_owner("--baseline-" + command + (" --add-new" if args["add_new"] else "")):
            print("Nothing was written.", file=sys.stderr)
            return 2
        if command == "create":
            key = create_key()
            if key is None:
                print("✗ [secret_scan] the baseline key could not be made in the git folder; nothing was written.", file=sys.stderr)
                return 2
            old = {}
    elif problem:
        print("· " + problem)
    tree, hist = current_findings(scanner, with_history or command == "show" and any(e["source"] == "history" for e in old.values()), key)
    now = {e["fingerprint"]: e for e in tree + hist}
    if command == "create":
        write_baseline(path, now)
        print("✓ [secret_scan] baseline written: %s (%d known finding(s); keyed hashes, not values)" % (path, len(now)))
        print("  The key is in the git folder of this clone and is not part of the repository. Read the diff of this file whenever it changes.")
        return 0
    if command == "show":
        tree_now = {e["fingerprint"] for e in tree}
        print("baseline: %s (%d entr%s)" % (path, len(old), "y" if len(old) == 1 else "ies"))
        for entry in sorted(old.values(), key=lambda e: (e["path"], e["line"])):
            stale = bool(key) and entry["source"] == "tree" and entry["fingerprint"] not in tree_now
            print("  · %s, line %s: %s [%s]%s" % (plain(entry["path"]), entry["line"], entry["rule"], entry["source"],
                                                 "  no longer found: remove with --baseline-update" if stale else ""))
        return 0
    kept = {}
    for fp, entry in old.items():
        if entry["source"] == "history" and not with_history:
            kept[fp] = entry
        elif fp in now:
            kept[fp] = entry
    removed = len(old) - len(kept)
    added = [k for k in now if k not in kept]
    if args["add_new"]:
        for fp in added:
            kept[fp] = now[fp]
    write_baseline(path, kept)
    print("✓ [secret_scan] baseline updated: %d removed (no longer found), %d added, %d in total" % (
        removed, len(added) if args["add_new"] else 0, len(kept)))
    if added and not args["add_new"]:
        print("  %d current finding(s) are NOT in the baseline and stay stopped. Fix them, or run again with --add-new." % len(added))
    return 0


def list_rules():
    for group in sr.GROUPS:
        ids = [r for r in sr.RULE_NAMES if sr.RULE_GROUPS[r] == group]
        print("%s (%d)" % (group, len(ids)))
        for rule_id in ids:
            print("  %-30s %s" % (rule_id, sr.RULE_NAMES[rule_id]))
    print("%d rules in total" % len(sr.RULE_NAMES))
    return 0


def parse(argv):
    args = {"text": None, "baseline_file": None, "include_history": False, "force": False, "add_new": False, "mode": "gate"}
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--text" and i + 1 < len(argv):
            args["mode"], args["text"] = "text", argv[i + 1]
            i += 1
        elif a == "--baseline-file" and i + 1 < len(argv):
            args["baseline_file"] = argv[i + 1]
            i += 1
        elif a in ("--history", "--list-rules"):
            args["mode"] = a[2:].replace("-", "_")
        elif a in ("--baseline-create", "--baseline-show", "--baseline-update"):
            args["mode"] = "baseline-" + a.split("-")[-1]
        elif a in ("--include-history", "--force", "--add-new"):
            args[a[2:].replace("-", "_")] = True
        else:
            print(__doc__)
            return None
        i += 1
    return args


def main(argv):
    args = parse(argv)
    if args is None:
        return 2
    if args["mode"] == "list_rules":
        return list_rules()
    config, _ = cfg.load()
    settings = cfg.step(config, "secret_scan")
    scanner = Scanner(settings)
    mode = args["mode"]
    if mode == "text":
        return run_text(scanner, args["text"])
    if mode == "history":
        return run_history(scanner, settings, args["baseline_file"])
    if mode.startswith("baseline-"):
        return run_baseline(mode.split("-")[1], scanner, settings, args)
    return run_gate(scanner, settings, args["baseline_file"])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
