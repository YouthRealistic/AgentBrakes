#!/usr/bin/env python3
"""Sensitive files: a commit may not carry a private file just because of its NAME.

The secret scan reads the text of the staged files and looks for key shapes. A whole private file slips through when
its content has no known shape: a plain database password in `.env`, an approved command with a password inside in
`.claude/settings.local.json` (Claude Code writes those, and projects often forget to ignore the file), a private
key kept as `deploy.pem`. This step looks only at the names of the files the commit adds or changes; it never reads
a file, so it never prints one. A file deleted by the commit is fine: taking such a file out of git is the point.

What stops the commit (patterns in `block`, matched at any depth of the tree, ignoring case):
  .claude/settings.local.json   CLAUDE.local.md   .env   .env.*   *.pem  *.key  *.p12  *.pfx
  id_rsa  id_dsa  id_ecdsa  id_ed25519 (and the same names with a suffix)   .npmrc  .pypirc  .netrc   *.tfvars
What is only reported (patterns in `warn`): local database files `*.sqlite`, `*.sqlite3`, `*.db`.
Never matched: a name that ends with a template or public word (`safe_suffixes`: `.example`, `.sample`, `.template`,
`.dist`, `.defaults`, `.pub`), so `.env.example`, `.env.local.example`, `terraform.tfvars.example` and `id_ed25519.pub` pass.
A pattern without a slash is matched against the file name; one with a slash against the end of the path.
Settings: steps.sensitive_files in insurance.config.json (enabled, block, warn, safe_suffixes, allow_paths). `allow_paths`
holds regular expressions for the paths a project keeps in git on purpose (a `.env` with no secret in it).

A file that is already tracked and only changed now is stopped as well: that is the leak. The message says how to stop
tracking it (`git rm --cached`, then `.gitignore`) and how to allow one path on purpose.
"""
import fnmatch
import os
import re
import shlex
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import insurance_config as cfg  # noqa: E402
from pathtext import plain  # noqa: E402
from findings import emit  # noqa: E402

DEFAULT_BLOCK = [".claude/settings.local.json", "CLAUDE.local.md", ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx",
                 "*.p8", "*.jks", "id_rsa", "id_rsa.*", "id_rsa-*", "id_dsa", "id_dsa.*", "id_dsa-*", "id_ecdsa", "id_ecdsa.*",
                 "id_ecdsa-*", "id_ed25519", "id_ed25519.*", "id_ed25519-*", ".npmrc", ".pypirc", ".netrc", ".git-credentials",
                 ".htpasswd", "*.tfvars"]
DEFAULT_WARN = ["*.sqlite", "*.sqlite3", "*.db"]
DEFAULT_SAFE = [".example", ".sample", ".template", ".dist", ".defaults", ".pub"]
# A code file named after a key (`id_rsa_helper.py`, `id_rsa.test.ts`) is not a key. This holds for the `id_*` patterns only:
# `.env.sh` and `.env.js` are still private files.
CODE_ENDINGS = (".py", ".js", ".ts", ".sh")
LIST_LIMIT = 25


def git_bytes(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_DIR")}
    done = subprocess.run(["git"] + list(args), capture_output=True, env=env)
    return done.stdout if done.returncode == 0 else None


def names_from(raw):
    return [n.decode("utf-8", "replace") for n in raw.split(b"\0") if n]


def matches(patterns, path, safe):
    """The first pattern that matches this path, or None. Case does not matter; a template or public name never matches."""
    low = path.lower()
    if any(low.endswith(s.lower()) for s in safe):
        return None
    for pattern in patterns:
        want = pattern.lower()
        if "/" in want:
            tails = [low[i + 1:] for i, c in enumerate(low) if c == "/"] + [low]
            hit = any(fnmatch.fnmatchcase(t, want) for t in tails)
        else:
            hit = fnmatch.fnmatchcase(low.rsplit("/", 1)[-1], want)
        if hit and not (want.startswith("id_") and low.endswith(CODE_ENDINGS)):
            return pattern
    return None


def bad_settings(settings):
    """Why the settings cannot be used, or an empty string. A gate must not pass silently on broken settings."""
    for key in ("block", "warn", "safe_suffixes", "allow_paths"):
        value = settings.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return "steps.sensitive_files.%s must be a list of strings, for example [\".env\"]" % key
    for rx in settings.get("allow_paths", []):
        try:
            re.compile(rx)
        except re.error as error:
            return "steps.sensitive_files.allow_paths has a bad regular expression %r: %s" % (rx, error)
    return ""


def check(paths, settings, tracked=(), found=None):
    """(blocking lines, note lines, fix lines). `paths` are the added or changed files, `tracked` the files git already has.
    `found`, when given, is a list that receives (level, path, message) for each finding, the path as git has it."""
    problem = bad_settings(settings)
    if problem:
        raise ValueError(problem)
    block = settings.get("block", DEFAULT_BLOCK)
    warn = settings.get("warn", DEFAULT_WARN)
    safe = settings.get("safe_suffixes", DEFAULT_SAFE)
    allow = [re.compile(rx) for rx in settings.get("allow_paths", [])]
    stops, notes, fixes = [], [], []
    for path in sorted(paths):
        if any(rx.search(path) for rx in allow):
            continue
        hit = matches(block, path, safe)
        if hit:
            already = path in tracked
            stops.append("%s (matches %s%s)" % (plain(path), hit, ", already tracked by git" if already else ""))
            fixes.append(("git rm --cached -- %s" % shlex.quote(plain(path))) if already else "")
            if found is not None:
                found.append(("error", path, "private file staged by name (matches %s%s)" % (hit, ", already tracked by git" if already else "")))
            continue
        hit = matches(warn, path, safe)
        if hit:
            notes.append("%s is a local data file (matches %s): make sure it holds nothing private" % (plain(path), hit))
            if found is not None:
                found.append(("warning", path, "local data file (matches %s): make sure it holds nothing private" % hit))
    return stops, notes, [f for f in fixes if f]


def main():
    config, _ = cfg.load()
    settings = cfg.step(config, "sensitive_files")
    raw = git_bytes("diff", "--cached", "--no-renames", "--name-only", "--diff-filter=d", "-z")
    if raw is None:
        print("✗ [sensitive_files] git could not list the staged files")
        return 1
    paths = names_from(raw)
    if not paths:
        print("· [sensitive_files] nothing to check: no files in this commit")
        return 0
    tracked = set(names_from(git_bytes("ls-tree", "-r", "--name-only", "-z", "HEAD") or b""))
    try:
        found = []
        stops, notes, fixes = check(paths, settings, tracked, found)
    except ValueError as error:
        print("✗ [sensitive_files] the settings cannot be used: %s" % error)
        return 1
    for level, path, message in found:
        emit("sensitive-files", level, path, None, message)
    for line in notes[:LIST_LIMIT]:
        print("! [sensitive_files] note: " + line)
    if len(notes) > LIST_LIMIT:
        print("! [sensitive_files] note: ... and %d more" % (len(notes) - LIST_LIMIT))
    if stops:
        print("✗ [sensitive_files] %d private file(s) staged by name (the contents are not read or printed):" % len(stops))
        for line in stops[:LIST_LIMIT]:
            print("  · " + line)
        if len(stops) > LIST_LIMIT:
            print("  · ... and %d more" % (len(stops) - LIST_LIMIT))
        print("  Do not commit it. Take it out of this commit: git restore --staged -- <file>, and add its name to .gitignore.")
        if fixes:
            print("  Already tracked by git (the leak is in the history already, change the secret in it): stop tracking, keep the file on disk:")
            for line in fixes[:LIST_LIMIT]:
                print("    " + line)
            print("    then add the name to .gitignore.")
        print("  If a file is meant to be in git (it holds nothing private), list its path in steps.sensitive_files.allow_paths")
        print("  in the settings, a regular expression such as \"^config/\\\\.env$\". What counts is set in steps.sensitive_files.")
        return 1
    print("✓ [sensitive_files] no private file staged by name%s" % (" (see the notes above)" if notes else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
