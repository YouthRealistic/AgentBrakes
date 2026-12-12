#!/usr/bin/env python3
"""Self-test of the pull request check (the GitHub Action, `action.yml`), with no network.

  python3 action_selftest.py

Builds a throw-away repository with a base commit and several head commits, runs the same entry script the action
runs (`core/insurance/ci/run_pull_request.sh`) with the same environment variables the action sets, and checks that:
  - a head that adds `.env`, a key shape the secret scan knows, or a new `.skip` in a test file FAILS, and a clean head passes;
  - a head that only deletes a tracked `.env` passes;
  - each check can be switched off through the `checks` input, and a settings file can turn a check off;
  - a pull request that loosens the settings file is still judged by the settings of the base commit;
  - a caller's INSURANCE_ALLOW_TEST_SHORTCUTS cannot let a skip through, and the real repository is left untouched;
  - a base that moved on does not put the base's own changes on the pull request; a missing base fails with a hint;
  - on GitHub (GITHUB_ACTIONS=true) the findings come back as annotations and as a job summary, written by the runner
    from the checks' own data with the documented escaping: a hostile file name cannot forge an annotation or break the
    table, a secret's value never appears, and off GitHub nothing of the sort is printed or written;
  - a pull request whose head lives in a fork (its objects fetched into the base repository, the merge commit checked
    out, as `actions/checkout` does on `pull_request`) is judged like any other;
  - `action.yml` passes every ${{ }} value through `env:` and holds no third-party step.
Each check prints a check mark or a cross; the exit code is 1 if any cross appears. Standard library only.
Fake secrets are assembled from pieces so that no scanner flags this file itself.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

os.environ["PYTHONUTF8"] = "1"
os.environ["PYTHONUNBUFFERED"] = "1"
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)
if not getattr(sys.flags, "utf8_mode", 1):
    sys.exit(subprocess.call([sys.executable, "-X", "utf8"] + sys.argv))

HERE = os.path.dirname(os.path.abspath(__file__))
ENTRY = os.path.join(HERE, "insurance", "ci", "run_pull_request.sh")
ACTION = os.path.join(os.path.dirname(HERE), "action.yml")
FAKE_TOKEN = "gh" + "p_" + "A1b2C3d4E5" * 3 + "F6g7H8"
BASH = shutil.which("bash") or "bash"
failures = []


def report(ok, name, detail=""):
    print(("✓ " if ok else "✗ ") + name)
    if not ok:
        failures.append(name)
        if detail:
            print("    " + detail.strip().replace("\n", "\n    ")[-700:])


def main():
    with tempfile.TemporaryDirectory(prefix="action-selftest-") as home:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "INSURANCE_", "AGENTBRAKES_", "GITHUB_"))}
        empty_ignore = os.path.join(home, "empty-ignore")
        open(empty_ignore, "w").close()
        config = os.path.join(home, "gitconfig")
        with open(config, "w") as handle:
            handle.write("[core]\n\texcludesFile = %s\n[user]\n\tname = selftest\n\temail = selftest@example.com\n"
                         "[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n" % empty_ignore.replace("\\", "/"))
        env["GIT_CONFIG_GLOBAL"] = config
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        repo = os.path.join(home, "repo")
        os.mkdir(repo)

        def git(*args):
            done = subprocess.run(["git"] + list(args), cwd=repo, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
            return done.returncode, (done.stdout + done.stderr).strip()

        def write(path, text):
            full = os.path.join(repo, path)
            os.makedirs(os.path.dirname(full) or repo, exist_ok=True)
            with open(full, "w", newline="\n") as handle:
                handle.write(text)

        def commit(message):
            git("add", "-A")
            git("commit", "-q", "--no-verify", "-m", message)
            return git("rev-parse", "HEAD")[1]

        def head_of(name, changes, deletes=(), start="base"):
            """A head commit made on top of `start`: write the files, delete some, commit; the sha comes back."""
            git("checkout", "-q", "--detach", start)
            for path, text in changes.items():
                write(path, text)
            for path in deletes:
                os.remove(os.path.join(repo, path))
            sha = commit(name)
            git("checkout", "-q", "--detach", start)
            return sha

        def pr(head, base=None, **extra):
            """Run the entry script as the action does; returns (exit code, output)."""
            run_env = dict(env, AGENTBRAKES_BASE_SHA=base or base_sha, AGENTBRAKES_BASE_REF="main", AGENTBRAKES_HEAD_SHA=head)
            run_env.update({k: v for k, v in extra.items()})
            done = subprocess.run([BASH, ENTRY], cwd=repo, env=run_env, capture_output=True, text=True, encoding="utf-8", errors="replace")
            return done.returncode, done.stdout + done.stderr

        git("init", "-q")
        write("src/app.py", "print('hello')\n")
        write("tests/test_app.py", "def test_one():\n    assert 1 == 1\n")
        write(".env", "MODE=old\n")
        write("insurance.config.json", json.dumps({"steps": {"disk_space": {"enabled": False}}}))
        base_sha = commit("base")
        git("branch", "-f", "main", base_sha)
        git("branch", "-f", "base", base_sha)
        head_before = git("rev-parse", "HEAD")[1]

        env_head = head_of("adds env", {"app/.env.production": "A=1\n"})
        key_head = head_of("adds key", {"src/leak.py": 'token = "%s"\n' % FAKE_TOKEN})
        skip_head = head_of("adds skip", {"src/app.test.js": "describe('app', () => {\n  it.skip('works', () => {});\n});\n"})
        clean_head = head_of("clean", {"src/more.py": "x = 1\n"})
        delete_head = head_of("deletes env", {}, deletes=[".env"])

        # 1. The three faults fail, each by its own check and by that one only.
        for name, head, tag, others in (("a head that adds a .env file", env_head, "[sensitive_files]", ("[secret_scan]", "[test_shortcuts]")),
                                        ("a head that adds a key shape the secret scan knows", key_head, "[secret_scan]", ("[sensitive_files] ✗", "[test_shortcuts] ✗")),
                                        ("a head that adds an it.skip in a test file", skip_head, "[test_shortcuts]", ("[sensitive_files] ✗", "[secret_scan] ✗"))):
            code, out = pr(head)
            red = [l for l in out.splitlines() if l.startswith("✗")]
            report(code == 1 and any(tag in l for l in red) and "stopped this pull request" in out and "ghp_" not in out,
                   "planted fault: pull request: " + name + " fails", out)
        code, out = pr(clean_head)
        report(code == 0 and "passed 3 check(s)" in out, "pull request: a clean head passes", out)
        code, out = pr(delete_head)
        report(code == 0, "pull request: a head that only deletes a tracked .env passes", out)

        # 2. The `checks` input.
        for name, head, check, other in (("sensitive-files", env_head, "sensitive-files", "secrets"),
                                         ("secrets", key_head, "secrets", "test-shortcuts"),
                                         ("test-shortcuts", skip_head, "test-shortcuts", "sensitive-files")):
            code, out = pr(head, AGENTBRAKES_CHECKS=other)
            report(code == 0, "checks input: without %s the fault of that check is not looked for" % name, out)
            code, out = pr(head, AGENTBRAKES_CHECKS=check)
            report(code == 1, "checks input: only %s still fails on its own fault" % name, out)
        code, out = pr(env_head, AGENTBRAKES_CHECKS="secret_scan, test_shortcuts")
        report(code == 0, "checks input: the underscore names and a comma with a space work", out)
        code, out = pr(clean_head, AGENTBRAKES_CHECKS="nonsense")
        report(code == 2 and "unknown check" in out, "checks input: an unknown name fails with a hint", out)

        # 3. The settings file: read from the base commit.
        off = json.dumps({"steps": {"sensitive_files": {"enabled": False}}})
        git("checkout", "-q", "--detach", base_sha)
        write("ci/checks.json", off)
        off_base = commit("settings that turn sensitive_files off")
        git("branch", "-f", "off_base", off_base)
        off_head = head_of("adds env, base turns the step off", {"x/.env": "A=1\n"}, start="off_base")
        code, out = pr(off_head, base=off_base, AGENTBRAKES_CONFIG="ci/checks.json")
        report(code == 0 and "turned off in the settings" in out, "config input: a check turned off in the settings of the base does not run", out)
        code, out = pr(off_head, base=off_base)
        report(code == 1, "config input: without the input the defaults apply and the same head fails", out)
        loosen_head = head_of("loosens the settings and adds env", {"ci/checks.json": off, "y/.env": "A=1\n"})
        code, out = pr(loosen_head, AGENTBRAKES_CONFIG="ci/checks.json")
        report(code == 1 and "not in the base commit yet" in out,
               "planted fault: pull request: a pull request that adds the settings turning a check off is still judged by the defaults", out)
        code, out = pr(clean_head, AGENTBRAKES_CONFIG="../outside.json")
        report(code == 2 and "inside the repository" in out, "config input: a path outside the repository is refused", out)

        # 4. Things around: base override, moved base, missing base, the caller's environment, the real repository.
        code, out = pr(env_head, AGENTBRAKES_BASE_SHA="", AGENTBRAKES_BASE_REF="", AGENTBRAKES_BASE="main")
        report(code == 1, "base input: a branch name works as the base", out)
        # The fork point holds a blocked file and a key shape. The head keeps them; the base moved on and deleted them.
        # Compared from the merge base nothing changed; compared from the base tip they would look like new files.
        fork = head_of("the fork point", {"legacy/.env": "A=1\n", "legacy/old.py": 'token = "%s"\n' % FAKE_TOKEN})
        git("branch", "-f", "fork", fork)
        moved_tip = head_of("the base moves on and deletes both", {}, deletes=["legacy/.env", "legacy/old.py"], start="fork")
        git("branch", "-f", "moved", moved_tip)
        later_head = head_of("a pull request on the fork point", {"src/later.py": "x = 2\n"}, start="fork")
        code, out = pr(later_head, base=moved_tip)
        report(code == 0 and "passed 3 check(s)" in out,
               "planted fault: a base that moved on and deleted files the head still holds is compared from the merge base", out)
        # The settings are read from the tip of the base, not from the fork point: a pull request that starts from an old
        # commit, made before the project tightened its settings, is still judged by today's settings.
        strict = head_of("the base adds its own blocked name", {"insurance.config.json": json.dumps({"steps": {"disk_space": {"enabled": False}, "sensitive_files": {"block": ["*.vault"]}}})})
        git("branch", "-f", "strict", strict)
        old_head = head_of("a pull request from before the stricter settings", {"keys/prod.vault": "x\n"})
        code, out = pr(old_head, base=strict)
        report(code == 1 and "prod.vault" in out, "planted fault: pull request: the settings come from the tip of the base, not from the fork point", out)
        code, out = pr(clean_head, base="0" * 40)
        report(code == 2 and "fetch-depth: 0" in out, "a base that is not in the checkout fails with the hint about fetch-depth", out)
        code, out = pr(clean_head, AGENTBRAKES_BASE_SHA="", AGENTBRAKES_BASE_REF="")
        report(code == 2 and "no base" in out, "no base at all (not a pull request event) fails with a plain message", out)
        code, out = pr(skip_head, INSURANCE_ALLOW_TEST_SHORTCUTS="1")
        report(code == 1, "planted fault: pull request: INSURANCE_ALLOW_TEST_SHORTCUTS in the workflow cannot let a skip through", out)
        # pull_request_target: the checkout is the base, so base and head are the same commit; nothing was compared.
        code, out = pr(base_sha, base=base_sha)
        report(code == 2 and "nothing was compared" in out and "pull_request" in out and "`base` and `head`" in out,
               "planted fault: pull request: the same base and head fail with a plain message instead of passing", out)
        code, out = pr("main", base=base_sha, AGENTBRAKES_HEAD=env_head)
        report(code == 1, "head input: a head given by hand is checked", out)

        # The project's own settings file, committed in the base, is read without the config input.
        git("checkout", "-q", "--detach", base_sha)
        write("insurance.config.json", json.dumps({"steps": {"disk_space": {"enabled": False}, "sensitive_files": {"allow_paths": ["^app/\\.env\\.production$"]}}}))
        own = commit("the project allows one env file")
        git("branch", "-f", "own", own)
        own_head = head_of("adds that env file", {"app/.env.production": "A=1\n"}, start="own")
        other_head = head_of("adds another env file", {"app/.env.staging": "A=1\n"}, start="own")
        code, out = pr(own_head, base=own)
        report(code == 0, "the committed insurance.config.json of the base is read when the config input is empty", out)
        code, out = pr(other_head, base=own)
        report(code == 1, "planted fault: pull request: the project's allow_paths allows only the path it names", out)
        edit_head = head_of("edits the settings itself and adds an env file", {"insurance.config.json": json.dumps({"steps": {"sensitive_files": {"enabled": False}}}), "app/.env.local": "A=1\n"}, start="own")
        code, out = pr(edit_head, base=own)
        report(code == 1, "planted fault: pull request: settings changed by the pull request itself are not read", out)

        # A file name with a newline and a workflow command must not start a line of its own in the log, and a test file
        # whose name git quotes is still looked at.
        if os.name != "nt":
            for name, text, what in (("zz\n::error::INJECTED\nz.test.js", "it.only('a', () => {});\n", "test-shortcuts"),
                                     ("zz\n##[error]INJECTED\nz.py", 'token = "%s"\n' % FAKE_TOKEN, "secrets"),
                                     ("zz\n::error::INJECTED\nz.pem", "x\n", "sensitive-files")):
                head = head_of("hostile name " + what, {"src/" + name: text})
                code, out = pr(head)
                report(code == 1 and "INJECTED" in out and not any(l.lstrip().startswith(("::", "##[")) for l in out.splitlines()),
                       "planted fault: pull request: a hostile file name does not start a workflow command (%s)" % what, out)
        # The output filter itself: whatever a check prints, a line that starts a workflow command is marked.
        sys.path.insert(0, os.path.join(HERE, "insurance", "ci"))
        import run_pull_request as rp
        import io
        import contextlib
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rp.run_child([sys.executable, "-c", "print('ok'); print('::error::INJECTED'); print('  ##[warning]INJECTED'); print('a name ##[error]INJECTED')"], repo, env)
        shown = buffer.getvalue().splitlines()
        report(shown[0] == "ok" and len(shown) == 4 and not any(l.lstrip().startswith("::") or "##[" in l for l in shown),
               "planted fault: pull request: the output filter marks lines that start a workflow command", buffer.getvalue())
        for name in ("\u0442\u0435\u0441\u0442.test.js", "\u0442\u0435\u0441\u0442 two.test.js") + (() if os.name == "nt" else ("tab\there.test.js",)):
            head = head_of("quoted name", {"src/" + name: "it.only('a', () => {});\n"})
            code, out = pr(head)
            report(code == 1 and "skips" not in out and "focuses the tests" in out,
                   "planted fault: pull request: an it.only in a test file whose name git quotes is stopped", out)


        # 4b. Annotations and the job summary (only on GitHub; written by the runner from the checks' own data).
        annotation_form = re.compile(r"^::(error|warning|notice) file=[^,:\n]*(,line=\d+)?,title=AgentBrakes [a-z-]+::[^\n]*$")
        summary_file = os.path.join(home, "summary.md")

        def on_github(head, **extra):
            if os.path.exists(summary_file):
                os.remove(summary_file)
            code, out = pr(head, GITHUB_ACTIONS="true", GITHUB_STEP_SUMMARY=summary_file, **extra)
            text = open(summary_file, encoding="utf-8").read() if os.path.exists(summary_file) else ""
            return code, out, text

        def annotations_of(out):
            return [l for l in out.splitlines() if l.startswith("::")]

        code, out, table = on_github(key_head)
        found = annotations_of(out)
        report(code == 1 and len(found) == 1 and found[0].startswith("::error file=src/leak.py,line=1,title=AgentBrakes secrets::")
               and "FAKE" not in out and FAKE_TOKEN not in out and FAKE_TOKEN not in table and all(annotation_form.match(l) for l in found),
               "annotations: a key in a file gives one error on that file and line, and the value is nowhere", out)
        code, out, table = on_github(env_head)
        found = annotations_of(out)
        report(code == 1 and found == ["::error file=app/.env.production,title=AgentBrakes sensitive-files::private file staged by name (matches .env.*)"],
               "annotations: a private file by name gives one error on that file (no line: the check reads no content)", out)
        code, out, table = on_github(skip_head)
        found = annotations_of(out)
        report(code == 1 and len(found) == 1 and found[0].startswith("::error file=src/app.test.js,line=2,title=AgentBrakes test-shortcuts::"),
               "annotations: a skipped test gives one error on the line of the skip", out)
        warn_head = head_of("adds a local database", {"data/local.sqlite": "x\n"})
        code, out, table = on_github(warn_head)
        report(code == 0 and annotations_of(out) == ["::warning file=data/local.sqlite,title=AgentBrakes sensitive-files::local data file (matches *.sqlite): make sure it holds nothing private"],
               "annotations: a note that does not stop gives a warning, and the pull request still passes", out)
        code, out, table = on_github(clean_head)
        report(code == 0 and annotations_of(out) == [] and "| secrets | passed | 0 |" in table,
               "annotations: a clean head gives none, and the summary says passed", out + table)
        many_head = head_of("adds many env files", {"many/%d/.env" % n: "A=1\n" for n in range(14)})
        code, out, table = on_github(many_head)
        report(code == 1 and len(annotations_of(out)) == 10 and "4 more error finding(s) are not annotated" in out and "14" in table,
               "annotations: no more than 10 errors are annotated (GitHub shows no more), the rest is counted and named", out)

        # Off GitHub nothing is printed or written, whatever the files are called.
        os.remove(summary_file)
        code, out = pr(key_head)
        report(code == 1 and annotations_of(out) == [] and not os.path.exists(summary_file),
               "planted fault: annotations: outside GitHub no annotation is printed and no summary is written", out)
        code, out = pr(key_head, GITHUB_ACTIONS="false")
        report(code == 1 and annotations_of(out) == [], "planted fault: annotations: GITHUB_ACTIONS other than true prints no annotation", out)
        code, out = pr(key_head, GITHUB_STEP_SUMMARY=summary_file)
        report(code == 1 and annotations_of(out) == [] and "| secrets | stopped | 1 |" in open(summary_file, encoding="utf-8").read(),
               "the summary needs only GITHUB_STEP_SUMMARY, the annotations need GITHUB_ACTIONS", out)
        code, out = pr(key_head, AGENTBRAKES_FINDINGS_FILE=os.path.join(home, "elsewhere.jsonl"), GITHUB_ACTIONS="true")
        report(code == 1 and not os.path.exists(os.path.join(home, "elsewhere.jsonl")),
               "a findings file named by the workflow is not used (the runner names its own)", out)

        # The escaping, on the functions and on a real run with hostile names.
        rec = {"check": "secrets", "level": "error", "path": "a\n::error::X,b:c%d\r.py", "line": 7, "message": "m\n::error::Y%\r,:"}
        line = rp.annotation(rec)
        report("\n" not in line and "\r" not in line and line == "::error file=a%0A%3A%3Aerror%3A%3AX%2Cb%3Ac%25d%0D.py,line=7,title=AgentBrakes secrets::m%0A::error::Y%25%0D,:",
               "planted fault: annotations: % CR LF are escaped in the message, and : , too in the properties", line)
        if os.name != "nt":
            for name, text, what in (("zz\n::error::INJECTED,b:c%d\nz.pem", "x\n", "sensitive-files"),
                                     ("zz\n##[error]INJECTED\nz.test.js", "it.only('a', () => {});\n", "test-shortcuts"),
                                     ("zz\n::error::INJECTED,b:c%d\nz.py", 'token = "%s"\n' % FAKE_TOKEN, "secrets")):
                head = head_of("hostile name annotated " + what, {"src/" + name: text})
                code, out, table = on_github(head)
                found = annotations_of(out)
                forged = [l for l in found if not annotation_form.match(l)]
                report(code == 1 and len(found) == 1 and not forged and "AgentBrakes " + what in found[0] and "INJECTED" in found[0]
                       and "\n" not in found[0] and "##[" not in out and FAKE_TOKEN not in out,
                       "planted fault: annotations: a hostile file name cannot forge or add an annotation (%s)" % what, out)
            hostile = head_of("hostile name in the summary", {"src/a|b`c<img src=x onerror=1>\n| forged | row |\n[l](http://x)@someone.pem": "x\n"})
            code, out, table = on_github(hostile)
            rows = [l for l in table.splitlines() if l.startswith("|")]
            report(code == 1 and rows and all(r.count("|") == 5 for r in rows) and len(rows) == 5 and "<img" not in table and "`" not in table
                   and "[l]" not in table and "@someone" not in table and "&#60;img" in table and table.count("<br>") == 0
                   and all(l.startswith(("|", "###")) or not l for l in table.splitlines()),
                   "planted fault: summary: a file name with | ` < [ @ and a newline breaks no row and adds no markup", table)
        report(rp.markdown_text("a|b`c<d>e\nf") == "a&#124;b&#96;c&#60;d&#62;e f", "summary: Markdown text escaping of the pieces", rp.markdown_text("a|b`c<d>e\nf"))

        # 4c. A pull request from a fork: the head's objects are fetched into the base repository (GitHub keeps them under
        # refs/pull/N/head) and the workflow checks out the merge commit. The action only reads git objects.
        fork_dir = os.path.join(home, "fork")
        subprocess.run(["git", "clone", "-q", repo, fork_dir], env=env, capture_output=True)
        with open(os.path.join(fork_dir, "src", "from_fork.py"), "w", newline="\n") as handle:
            handle.write('token = "%s"\n' % FAKE_TOKEN)
        for args in (["add", "-A"], ["commit", "-q", "--no-verify", "-m", "fork change"]):
            subprocess.run(["git"] + args, cwd=fork_dir, env=env, capture_output=True)
        git("fetch", "-q", fork_dir, "HEAD:refs/pull/1/head")
        git("checkout", "-q", "--detach", base_sha)
        git("merge", "-q", "--no-ff", "-m", "Merge pull request #1", "refs/pull/1/head")
        merge_sha = git("rev-parse", "HEAD")[1]
        git("checkout", "-q", "--detach", base_sha)
        code, out, table = on_github(merge_sha)
        report(code == 1 and "::error file=src/from_fork.py,line=1,title=AgentBrakes secrets::" in out and "stopped" in table,
               "planted fault: fork: a secret added by a pull request from a fork is stopped and annotated on the merge commit", out)
        code, out, table = on_github(merge_sha, AGENTBRAKES_BASE_SHA="", AGENTBRAKES_BASE_REF="", AGENTBRAKES_BASE="main")
        report(code == 1, "fork: the base given as a branch name gives the same result", out)
        code, out = pr(base_sha, base=base_sha)
        report(code == 2, "fork: pull_request_target (the checkout is the base) is still refused with a message", out)

        git("checkout", "-q", "--detach", head_before)
        report(git("status", "--porcelain")[1] == "" and git("rev-parse", "HEAD")[1] == head_before
               and not os.path.exists(os.path.join(repo, ".git", "index.lock")),
               "the real repository is left as it was (no change in the index, the files or HEAD)")

        # 5. action.yml: one composite step, every ${{ }} value through env:, nothing third-party.
        text = open(ACTION, encoding="utf-8").read()
        body = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        run_lines = [l for l in body.splitlines() if re.match(r"\s*run:", l)]
        interpolated = [l for l in body.splitlines() if "${{" in l]
        report("using: composite" in body and len(run_lines) == 1 and "${{" not in run_lines[0] and "uses:" not in body
               and all(re.match(r"\s+(AGENTBRAKES_\w+:|(config|checks|base|head):)?\s*\$\{\{ (inputs|github)\.[\w.]+ \}\}$", l) or "description:" in l for l in interpolated),
               "action.yml: composite, no third-party step, every ${{ }} value is passed through env:", "\n".join(run_lines + interpolated))
        report(os.path.isfile(ENTRY) and "github.action_path" in body and "ci/run_pull_request.sh" in body,
               "action.yml calls the tested entry script through github.action_path")

    if failures:
        print("\n✗ %d check(s) failed" % len(failures))
        return 1
    print("\n✓ all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
