#!/usr/bin/env python3
"""Runs the commit checks over a pull request: what the head adds on top of the base. Standard library only.

The checks of the package are written for a commit being made: they read the git index and compare it with HEAD.
For a pull request this script builds, in a throw-away folder, a small repository that shares the objects of the real
one (no copy, no checkout) and whose HEAD is the base commit and whose index is the tree of the head. To the checks
that looks exactly like a commit that turns the base into the head, so they run unchanged and print the messages
they print at commit time. Nothing in the real repository is touched.

Settings come from the environment (the action sets them from its inputs and from the event):
  AGENTBRAKES_CHECKS    which checks to run: secrets, sensitive-files, test-shortcuts (comma or space separated), or all (default)
  AGENTBRAKES_CONFIG    path of an insurance.config.json in the repository; empty: `insurance.config.json` in the root, if the base has one
  AGENTBRAKES_BASE      base ref or commit; overrides the next two
  AGENTBRAKES_BASE_SHA  base commit of the pull request (github.event.pull_request.base.sha)
  AGENTBRAKES_BASE_REF  name of the base branch (github.base_ref), read as origin/<name>
  AGENTBRAKES_HEAD      head ref or commit; overrides the next one
  AGENTBRAKES_HEAD_SHA  head commit to check (github.sha); default HEAD. On a `pull_request` event this is the merge commit
The settings file is read from the BASE commit (the tip of the base branch, not the fork point and not the files of the
pull request): a pull request that loosens the checks, or that starts from an old commit, is judged by the base's rules.
A file the base does not have yet means the defaults apply. The difference itself is taken from the fork point.
Every line the checks print is neutralized: a line that starts with `::` is marked and `##[` is broken apart anywhere,
so a hostile file name cannot start a workflow command in the log.
Findings: each check also writes one JSON line per finding (check, level, path, line, message; never a secret's value)
to a file this script names (AGENTBRAKES_FINDINGS_FILE, see checks/findings.py). The log text of the checks is not parsed.
Only when GITHUB_ACTIONS is `true` this script prints, from those records, annotations (`::error file=...`) with the
documented escaping of workflow commands (`%` `\r` `\n` in the message, also `:` and `,` in the properties), at most
10 per level because GitHub shows no more per step. When GITHUB_STEP_SUMMARY names a file it appends a Markdown table
(check, result, count, first findings) in which every file name is written as character references, so no name can
break the table or add markup. A hostile file name is data in all of this, never part of a command.
A check turned off with `"enabled": false` in that file does not run. INSURANCE_* variables of the caller are dropped
(they would let a workflow skip a check). Exit code: 0 all passed, 1 a check stopped the pull request, 2 not set up right.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
CHECKS_DIR = os.path.join(os.path.dirname(HERE), "checks")
# input name -> (step name in the settings, script)
KNOWN = {"secrets": ("secret_scan", "secret_scan.py"),
         "sensitive-files": ("sensitive_files", "sensitive_files.py"),
         "test-shortcuts": ("test_shortcuts", "test_shortcuts.py")}
ANNOTATION_LIMIT = 10          # GitHub shows 10 annotations of each level per step
SUMMARY_LIST = 5               # findings named in a row of the job summary
LEVELS = ("error", "warning", "notice")
ALIASES = {"secret_scan": "secrets", "secret-scan": "secrets", "sensitive_files": "sensitive-files", "test_shortcuts": "test-shortcuts"}


def clean_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "INSURANCE_"))}
    env["PYTHONUTF8"] = "1"
    env.update(extra or {})
    return env


def git(args, cwd, env=None):
    done = subprocess.run(["git"] + list(args), cwd=cwd, env=env or clean_env(), capture_output=True)
    return done.returncode, done.stdout.decode("utf-8", "replace").strip()


def say(text):
    print(text, flush=True)


def fail_setup(text):
    say("✗ [agentbrakes] " + text)
    return 2


def commit_of(repo, name):
    code, out = git(["rev-parse", "--verify", "-q", name + "^{commit}"], repo)
    return out if code == 0 and out else ""


def pick_checks(raw):
    names = [n for n in raw.replace(",", " ").lower().split() if n]
    if not names or names == ["all"]:
        return list(KNOWN), ""
    picked = []
    for name in names:
        name = ALIASES.get(name, name)
        if name not in KNOWN:
            return [], "unknown check `%s` (choose from: %s, or all)" % (name, ", ".join(KNOWN))
        if name not in picked:
            picked.append(name)
    return picked, ""


def find_base(repo, env):
    """The base commit, or (None, why not)."""
    override = env.get("AGENTBRAKES_BASE", "").strip()
    names = []
    if override:
        names = [override, "origin/" + override]
    else:
        for key, prefix in (("AGENTBRAKES_BASE_SHA", ""), ("AGENTBRAKES_BASE_REF", "origin/")):
            value = env.get(key, "").strip()
            if value:
                names.append(prefix + value)
    for name in names:
        found = commit_of(repo, name)
        if found:
            return found, ""
    if not names:
        return None, "no base to compare with: the pull request event gives none and the `base` input is empty"
    return None, ("the base commit (%s) is not in this checkout; fetch the whole history: "
                  "actions/checkout with `fetch-depth: 0`" % ", ".join(names))


def build_view(repo, base, head, tmp):
    """A repository in `tmp` whose HEAD is `base` and whose index is the tree of `head`; objects are shared."""
    view = os.path.join(tmp, "view")
    code, out = git(["init", "-q", view], tmp)
    if code:
        return "", "git init failed: " + out
    code, common = git(["rev-parse", "--path-format=absolute", "--git-common-dir"], repo)
    if code or not common:
        code, common = git(["rev-parse", "--absolute-git-dir"], repo)
    objects = os.path.join(common, "objects").replace("\\", "/")
    info = os.path.join(view, ".git", "objects", "info")
    os.makedirs(info, exist_ok=True)
    with open(os.path.join(info, "alternates"), "w", newline="\n") as handle:
        handle.write(objects + "\n")
    for args in (["update-ref", "--no-deref", "HEAD", base], ["read-tree", head]):
        code, out = git(args, view)
        if code:
            return "", "git %s failed: %s" % (args[0], out)
    return view, ""


def settings_from_base(repo, base, rel, tmp):
    """(path of a copy of the settings file, note, error). The copy is taken from the base commit."""
    rel = rel.replace("\\", "/").strip()
    while rel.startswith("./"):
        rel = rel[2:]
    default = not rel
    if default:
        rel = "insurance.config.json"
    if rel.startswith("/") or ".." in rel.split("/") or (len(rel) > 1 and rel[1] == ":"):
        return "", "", "the `config` input must be a path inside the repository (got %s)" % rel
    code, text = git(["show", "%s:%s" % (base, rel)], repo)
    if code:
        if default:
            return "", "", ""
        return "", "· [agentbrakes] %s is not in the base commit yet, so the defaults apply to this pull request" % rel, ""
    path = os.path.join(tmp, "settings.json")
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text + "\n")
    return path, "", ""


def neutralize(line):
    """A line of a check's output, safe for a CI log. `::name::` is a workflow command only at the start of a line, so
    such a line is marked; `##[name]` is read anywhere in a line, so it is broken apart wherever it stands."""
    line = line.replace("##[", "# #[")
    if line.lstrip().startswith("::"):
        return "> " + line.lstrip()
    return line


def clean_text(text, limit=500):
    """A text that came from a check's data file: a string without control characters (a newline and a carriage return
    stay: the escaping below handles them), and no lone surrogates that cannot be printed."""
    text = text if isinstance(text, str) else str(text)
    text = "".join("?" if (ord(c) < 32 and c not in "\r\n") or ord(c) == 127 else c for c in text)
    return text[:limit].encode("utf-8", "replace").decode("utf-8", "replace")


def escape_data(text):
    """The message of a workflow command: `%`, carriage return and newline (the documented escaping)."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text):
    """A property of a workflow command (file, line, title): the same, and `:` and `,` as well."""
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def read_findings(path, name):
    """The records a check wrote, checked one by one: a line that is not valid is dropped, a value of a wrong type is
    replaced. Returns [{"level", "path", "line", "message"}]."""
    records = []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return records
    for raw in lines:
        try:
            item = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not item["path"]:
            continue
        line = item.get("line")
        level = item.get("level")
        records.append({"check": name, "level": level if level in LEVELS else "warning", "path": clean_text(item["path"], 1000),
                        "line": line if isinstance(line, int) and not isinstance(line, bool) and 0 < line < 10 ** 9 else None,
                        "message": clean_text(item.get("message", ""))})
    return records


def annotation(record):
    props = ["file=" + escape_property(record["path"])]
    if record["line"]:
        props.append("line=%d" % record["line"])
    props.append("title=" + escape_property("AgentBrakes " + record["check"]))
    return "::%s %s::%s" % (record["level"], ",".join(props), escape_data(record["message"]))


def print_annotations(records, used):
    """Print the annotations of one check, within the budget of each level kept in `used`."""
    for record in records:
        if used[record["level"]] >= ANNOTATION_LIMIT:
            used[record["level"] + "-more"] += 1
            continue
        used[record["level"]] += 1
        say(annotation(record).replace("##[", "# #["))  # `##[` is read anywhere in a line, like in the output filter


def markdown_text(text):
    """A text as character references wherever Markdown or HTML could read something into it: every ASCII punctuation
    mark but `/` and `-`, and a control character becomes a space. Rendered, it shows as it is; no name can add
    markup, a link, a mention or a table cell."""
    out = []
    for char in text:
        if ord(char) < 32 or ord(char) == 127:
            out.append(" ")
        elif char in "/-" or not (char.isascii() and not char.isalnum() and not char.isspace()):
            out.append(char)
        else:
            out.append("&#%d;" % ord(char))
    return "".join(out)


def summary_table(rows):
    """rows: [(check, result, records)] -> Markdown."""
    lines = ["### AgentBrakes pull request check", "", "| Check | Result | Findings | First findings |", "| --- | --- | --- | --- |"]
    for name, result, records in rows:
        stops = [r for r in records if r["level"] == "error"]
        notes = [r for r in records if r["level"] != "error"]
        count = str(len(stops)) + (" (+%d note%s)" % (len(notes), "" if len(notes) == 1 else "s") if notes else "")
        shown = [markdown_text("%s:%d" % (r["path"], r["line"]) if r["line"] else r["path"]) for r in (stops + notes)[:SUMMARY_LIST]]
        if len(records) > SUMMARY_LIST:
            shown.append("and %d more" % (len(records) - SUMMARY_LIST))
        lines.append("| %s | %s | %s | %s |" % (markdown_text(name), markdown_text(result), count, "<br>".join(shown)))
    return "\n".join(lines) + "\n"


def run_child(command, cwd, env):
    """Run a check, show its output line by line with `neutralize`, return its exit code."""
    done = subprocess.run(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for line in done.stdout.decode("utf-8", "replace").splitlines():
        say(neutralize(line.replace("\r", "")))
    return done.returncode


def main():
    env = os.environ
    picked, problem = pick_checks(env.get("AGENTBRAKES_CHECKS", ""))
    if problem:
        return fail_setup(problem)
    code, repo = git(["rev-parse", "--show-toplevel"], os.getcwd())
    if code or not repo:
        return fail_setup("this is not a git checkout (run actions/checkout first)")
    head = commit_of(repo, env.get("AGENTBRAKES_HEAD", "").strip() or env.get("AGENTBRAKES_HEAD_SHA", "").strip() or "HEAD")
    if not head:
        return fail_setup("the head commit cannot be read")
    base, why = find_base(repo, env)
    if not base:
        return fail_setup(why)
    if base == head:
        return fail_setup("nothing was compared: the base and the head are the same commit (%s). This action supports the "
                          "`pull_request` event; on `pull_request_target` the checkout is the base. Run it on `pull_request`, "
                          "or set the `base` and `head` inputs." % base[:10])
    mb_code, merge_base = git(["merge-base", base, head], repo)
    start = merge_base if mb_code == 0 and merge_base else base
    tmp = tempfile.mkdtemp(prefix="agentbrakes-pr-")
    try:
        view, why = build_view(repo, start, head, tmp)
        if not view:
            return fail_setup(why)
        # The settings are those of the base as it is NOW. The fork point may be an old commit picked by the author of
        # the pull request, from before the project tightened its settings; it is used for the difference only.
        config, note, why = settings_from_base(repo, base, env.get("AGENTBRAKES_CONFIG", ""), tmp)
        if why:
            return fail_setup(why)
        if note:
            say(note)
        child = clean_env({"INSURANCE_CONFIG": config} if config else {})
        say("· [agentbrakes] pull request check: %s..%s, checks: %s" % (start[:10], head[:10], ", ".join(picked)))
        py = [sys.executable, "-B"]
        done = subprocess.run(py + [os.path.join(CHECKS_DIR, "insurance_config.py"), "enabled-steps"], cwd=view, env=child,
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        if done.returncode:
            sys.stdout.write(done.stdout + done.stderr)
            return fail_setup("the settings file cannot be read")
        enabled = done.stdout.split()
        stopped = []
        rows = []
        used = {"error": 0, "warning": 0, "notice": 0, "error-more": 0, "warning-more": 0, "notice-more": 0}
        on_github = env.get("GITHUB_ACTIONS", "") == "true"
        for name in picked:
            step, script = KNOWN[name]
            if step not in enabled:
                say("· [agentbrakes] %s is turned off in the settings (steps.%s)" % (name, step))
                rows.append((name, "turned off", []))
                continue
            sys.stdout.flush()
            findings_file = os.path.join(tmp, "findings-%s.jsonl" % name)
            code = run_child(py + [os.path.join(CHECKS_DIR, script)], view, dict(child, AGENTBRAKES_FINDINGS_FILE=findings_file))
            records = read_findings(findings_file, name)
            if code:
                stopped.append(name)
            rows.append((name, "stopped" if code else "passed", records))
            if on_github:
                print_annotations(records, used)
        if on_github:
            for level in LEVELS:
                if used[level + "-more"]:
                    say("· [agentbrakes] %d more %s finding(s) are not annotated (GitHub shows %d per level); see the summary and the log"
                        % (used[level + "-more"], level, ANNOTATION_LIMIT))
        summary = env.get("GITHUB_STEP_SUMMARY", "")
        if summary:
            try:
                with open(summary, "a", encoding="utf-8", newline="\n") as handle:
                    handle.write(summary_table(rows) + "\n")
            except OSError:
                pass
        if stopped:
            say("✗ [agentbrakes] %d of %d check(s) stopped this pull request: %s" % (len(stopped), len(picked), ", ".join(stopped)))
            return 1
        say("✓ [agentbrakes] this pull request passed %d check(s)" % len(picked))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
