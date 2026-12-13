#!/usr/bin/env python3
"""Self-test of the Insurance package: checks it by planting faults in an empty temporary repository.

  python3 selftest.py

A guard counts as working only if it turns red on a fault planted on purpose. This script installs the
package with install.sh into a fresh temporary repository, then checks that:
  - an ordinary commit passes, and a repeated install changes nothing;
  - a fake key in a file, a fake key in the message, a bad message format, a new code file over the
    size ceiling and an enabled lockfile step without a lockfile each STOP the commit;
  - the stop journal recorded the stops with the step names;
  - a commit of documentation only passes, and a step with nothing to check says so out loud;
  - the worktree gate self-test passes;
  - the secret scanner self-test (secret_selftest.py: planted fakes per rule group, exceptions, baseline, history) passes.
Each check prints a line starting with a check mark or a cross; the exit code is 1 if any cross appears.
Fake secrets are assembled from pieces so that no scanner flags this file itself.
Standard library only; the temporary repository is removed at the end.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

# UTF-8 everywhere: this script prints check marks and reads the gates' output. On Windows the default is the
# console code page, which turns them into garbage or an encoding error. Every child inherits the setting.
os.environ["PYTHONUTF8"] = "1"
# Show each line as it is printed. Through a pipe (and in some Windows terminals) Python holds the output back
# until the end, and a two-minute run then looks like a hang.
os.environ["PYTHONUNBUFFERED"] = "1"
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)
if not getattr(sys.flags, "utf8_mode", 1):
    sys.exit(subprocess.call([sys.executable, "-X", "utf8"] + sys.argv))

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE_TOKEN = "gh" + "p_" + "A1b2C3d4E5" * 3 + "F6g7H8"  # 36 characters after the prefix
# The bash that is first on the PATH (on Windows a bare "bash" could resolve to another one in the system folder).
BASH = shutil.which("bash") or "bash"
failures = []


def sh_path(path):
    """A path as it is written inside a shell command: forward slashes (a backslash is an escape in bash)."""
    return path.replace("\\", "/") if os.name == "nt" else path


def can_symlink(folder):
    """False where the user may not create symbolic links (Windows without the privilege)."""
    probe = os.path.join(folder, "symlink-probe")
    try:
        os.symlink(folder, probe)
    except (OSError, NotImplementedError, AttributeError):
        return False
    os.remove(probe)
    return True


def report(ok, name, detail=""):
    print(("✓ " if ok else "✗ ") + name)
    if not ok:
        failures.append(name)
        if detail:
            lines = detail.strip().splitlines()
            crossed = [l for l in lines[:-8] if l.lstrip().startswith("\u2717")]
            for line in crossed + lines[-8:]:
                print("    " + line)


def make_env(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and not k.startswith("INSURANCE_")}
    config = os.path.join(home, "gitconfig")
    empty_ignore = os.path.join(home, "empty-ignore")  # the test must not depend on the machine's own global ignore file
    open(empty_ignore, "w").close()
    with open(config, "w") as handle:
        handle.write("[core]\n\texcludesFile = %s\n" % empty_ignore.replace("\\", "/"))
        handle.write("[user]\n\tname = selftest\n\temail = selftest@example.com\n"
                     "[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n[gc]\n\tauto = 0\n")
    env["GIT_CONFIG_GLOBAL"] = config
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def run(args, cwd, env):
    if args[0] == "bash":
        args = [BASH] + list(args[1:])
    done = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return done.returncode, done.stdout + done.stderr


def run_tty(args, cwd, env, answer):
    """Run a command with a pseudo-terminal as its input and output and type `answer` into it (a person at a keyboard)."""
    import pty
    import select
    import time
    master, slave = pty.openpty()
    proc = subprocess.Popen(args, cwd=cwd, env=env, stdin=slave, stdout=slave, stderr=subprocess.PIPE)
    os.close(slave)
    os.write(master, (answer + "\n").encode())
    chunks = []
    deadline = time.time() + 60
    while time.time() < deadline:
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                data = os.read(master, 4096)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
        elif proc.poll() is not None:
            break
    proc.wait(timeout=60)
    os.close(master)
    return proc.returncode, b"".join(chunks).decode("utf-8", "replace") + proc.stderr.read().decode("utf-8", "replace")


def check_install_approval(home, env):
    """The installer approves the fingerprint only for a person at a live terminal (or with --approve)."""
    installer = os.path.join(HERE, "install.sh")

    def fresh(name):
        folder = os.path.join(home, name)
        os.mkdir(folder)
        run(["git", "init", "-q"], folder, env)
        return folder

    def approved(folder):
        return bool(run(["git", "config", "--local", "--get-all", "insurance.trusted"], folder, env)[1].strip())

    def commit(folder):
        with open(os.path.join(folder, "a.txt"), "w") as handle:
            handle.write("a\n")
        run(["git", "add", "a.txt"], folder, env)
        return run(["git", "commit", "-q", "-m", "chore(setup): add a file"], folder, env)

    plain = fresh("approval-none")
    code, out = run(["bash", installer, plain], HERE, env)
    report(code == 0 and "installed, NOT approved yet" in out and "insurance.trusted" in out and not approved(plain),
           "install.sh without a terminal and without --approve writes no approval, says so, and prints the owner's command", out)
    code, out = commit(plain)
    report(code != 0 and "insurance.trusted" in out, "the commit after such an install stops, with the hint", out)
    flagged = fresh("approval-flag")
    code, out = run(["bash", installer, flagged, "--approve"], HERE, env)
    report(code == 0 and approved(flagged) and commit(flagged)[0] == 0, "install.sh --approve approves without a terminal", out)
    try:
        import pty  # noqa: F401
    except ImportError:
        print("  (no pseudo-terminal on this system: the terminal approval tests are skipped)")
        return
    typed = fresh("approval-typed")
    code, out = run_tty(["bash", installer, typed], HERE, env, "approve")
    report(code == 0 and "files in .agent-brakes/insurance" in out and approved(typed) and commit(typed)[0] == 0,
           "at a terminal, install.sh shows what it approves and the word approve approves it", out)
    other = fresh("approval-other")
    code, out = run_tty(["bash", installer, other], HERE, env, "yes")
    report(code == 0 and "installed, NOT approved yet" in out and not approved(other),
           "at a terminal, any answer but the word approve leaves it unapproved", out)


def main():
    with tempfile.TemporaryDirectory(prefix="insurance-selftest-") as home:
        env = make_env(home)
        repo = os.path.join(home, "repo")
        os.mkdir(repo)
        git = lambda *a: run(["git"] + list(a), repo, env)

        def write(path, text):
            full = os.path.join(repo, path)
            os.makedirs(os.path.dirname(full) or repo, exist_ok=True)
            with open(full, "w", newline="\n") as handle:  # the same bytes on every system
                handle.write(text)

        def try_commit(files, message):
            git("add", *files)
            code, out = git("commit", "-q", "-m", message)
            if code != 0:
                git("reset", "-q")
            return code, out

        def approve():
            """What the owner does after reading a change: approve the current fingerprint."""
            code, fp = run(["bash", os.path.join(repo, ".git", "hooks", "pre-commit"), "--fingerprint"], repo, env)
            git("config", "--local", "--add", "insurance.trusted", fp.strip().splitlines()[-1])

        def set_step(name, approve_after=True, **values):
            # The whole settings file is fingerprinted, so a change needs approval; a test that is about the
            # gates themselves approves the change first, and the trust tests below pass approve_after=False.
            path = os.path.join(repo, "insurance.config.json")
            config = json.load(open(path))
            config["steps"][name].update(values)
            json.dump(config, open(path, "w"), indent=2)
            if approve_after:
                approve()

        git("init", "-q")

        # 1. Install, and install again.
        code, out = run(["bash", os.path.join(HERE, "install.sh"), repo, "--approve"], HERE, env)
        hooks_ok = all(os.path.isfile(os.path.join(repo, ".git", "hooks", n)) for n in ("pre-commit", "commit-msg"))
        report(code == 0 and hooks_ok and os.path.isfile(os.path.join(repo, "insurance.config.json")),
               "install.sh installs the package, the settings file and both hooks", out)
        before = open(os.path.join(repo, "insurance.config.json")).read()
        code, out = run(["bash", os.path.join(HERE, "install.sh"), repo, "--approve"], HERE, env)
        after = open(os.path.join(repo, "insurance.config.json")).read()
        report(code == 0 and before == after, "a second install.sh run succeeds and keeps the settings", out)

        # The "what to do next" list is numbered 1, 2, 3 ... with no gap, with and without the .nvmrc warning.
        def numbers(text):
            tail = text.split("What to do next:", 1)[-1]
            return [int(m) for m in re.findall(r"^  (\d+)\. ", tail, re.M)]
        report(numbers(out) == list(range(1, len(numbers(out)) + 1)) and len(numbers(out)) >= 3,
               "the next-steps list is numbered without a gap", out)
        lock_repo = tempfile.mkdtemp(prefix="insurance-lock-")
        try:
            run(["git", "init", "-q"], lock_repo, env)
            open(os.path.join(lock_repo, "package-lock.json"), "w").write("{}\n")
            code, out2 = run(["bash", os.path.join(HERE, "install.sh"), lock_repo, "--approve"], HERE, env)
            report(".nvmrc" in out2 and numbers(out2) == list(range(1, len(numbers(out2)) + 1)) and len(numbers(out2)) >= 4,
                   "the next-steps list stays numbered when the .nvmrc warning is printed", out2)
        finally:
            shutil.rmtree(lock_repo, ignore_errors=True)

        # 1b. Approval at install time: only a person at a terminal, or --approve, approves what was installed.
        check_install_approval(home, env)

        # 2. An ordinary commit passes (also the very first commit of an empty repository).
        write("src/app.py", "print('hello')\n")
        code, out = try_commit(["src/app.py"], "feat(app): add hello")
        report(code == 0, "an ordinary commit passes", out)

        # 3. Planted faults, each of which must stop the commit and name the step.
        write("src/leak.py", 'token = "%s"\n' % FAKE_TOKEN)
        code, out = try_commit(["src/leak.py"], "fix(app): add token")
        report(code != 0 and "secret_scan" in out, "a fake key in a file stops the commit", out)
        os.remove(os.path.join(repo, "src/leak.py"))

        write("src/ok.py", "x = 1\n")
        code, out = try_commit(["src/ok.py"], "fix(app): key %s" % FAKE_TOKEN)
        report(code != 0 and "commit message" in out, "a fake key in the commit message stops the commit", out)

        code, out = try_commit(["src/ok.py"], "just some text")
        report(code != 0 and "commit_message" in out, "a bad message format stops the commit", out)

        write("src/big.py", "x = 1\n" * 900)
        code, out = try_commit(["src/big.py"], "feat(app): add big file")
        report(code != 0 and "file_size" in out, "a new code file over the ceiling stops the commit", out)
        os.remove(os.path.join(repo, "src/big.py"))

        set_step("lockfile", enabled=True)
        code, out = try_commit(["src/ok.py"], "feat(app): add ok")
        report(code != 0 and "lockfile" in out and "does not exist" in out,
               "an enabled lockfile step without a lockfile is red, with a hint", out)
        set_step("lockfile", enabled=False)

        # 3b. Test shortcuts: a new skip, a focus or a blanket suppression stops the commit; the rest is a note.
        write("tests/test_calc.py", "def test_add():\n    assert 1 + 1 == 2\n\n\ndef test_sub():\n    assert 2 - 1 == 1\n")
        write("src/calc.py", "import os\n")
        code, out = try_commit(["tests/test_calc.py", "src/calc.py"], "test(calc): add tests")
        report(code == 0 and "[test_shortcuts]" in out, "test_shortcuts: an ordinary test commit passes", out)
        shortcuts = [
            ("tests/test_calc.py", "import pytest\n\n\n" "@pytest.mark.skip\ndef test_add():\n    assert 1 + 1 == 2\n\n\ndef test_sub():\n    assert 2 - 1 == 1\n",
             "skips a test", "a new @pytest.mark.skip stops the commit"),
            ("src/calc.test.js", "describe('calc', () => {\n  it.only('adds', () => {\n    expect(1 + 1).toBe(2);\n  });\n});\n",
             "focuses the tests", "a new it.only stops the commit"),
            ("src/calc.py", "import os  # noqa\n", "silences a check without naming the rule", "a bare # noqa stops the commit"),
            ("src/view.ts", "// @ts-ignore\nconst x: number = 'a';\n", "silences a check without naming the rule", "a new @ts-ignore stops the commit"),
            ("src/view.ts", "// eslint-disable-next-line\nconst x = 1;\n", "silences a check without naming the rule",
             "a bare eslint-disable-next-line stops the commit"),
            ("src/count.test.js", "let n = 0;\n++ n;\nit .only('counts', () => {\n  expect(n).toBe(1);\n});\n",
             "focuses the tests", "an added line that starts with ++ is not read as a file header"),
        ]
        for path, text, said, name in shortcuts:
            full = os.path.join(repo, path)
            before = open(full).read() if os.path.isfile(full) else None
            write(path, text)
            code, out = try_commit([path], "test(calc): shortcut")
            report(code != 0 and "test_shortcuts" in out and said in out and "INSURANCE_ALLOW_TEST_SHORTCUTS" in out,
                   "planted fault: test_shortcuts: " + name, out)
            if before is None:
                os.unlink(full)
            else:
                write(path, before)
        notes = [
            ("src/calc.py", "import os  # noqa: F401\n", "silences a named rule", "a named # noqa: F401 is a note, not a stop"),
            ("tests/test_calc.py", "def test_add():\n    assert 1 + 1 == 2\n\n\ndef test_sub():\n    pass\n",
             "1 assertion fewer", "a removed assertion is a note, not a stop"),
            ("tests/test_calc.py", "import sys\nimport pytest\n\n\ndef test_add():\n    if sys.platform == 'win32':\n        pytest.skip('posix only')\n"
             "    assert 1 + 1 == 2\n\n\ndef test_sub():\n    assert 2 - 1 == 1\n", "skips a test under a condition",
             "a conditional pytest.skip( is a note, not a stop"),
            ("src/view.ts", "// eslint-disable-next-line no-console\nconsole.log(1);\n", "silences a named rule",
             "a named eslint-disable-next-line no-console is a note, not a stop"),
        ]
        for path, text, said, name in notes:
            full = os.path.join(repo, path)
            before = open(full).read() if os.path.isfile(full) else None
            write(path, text)
            git("add", path)
            code, out = run(["bash", os.path.join(repo, ".agent-brakes/insurance/gates/pre-commit.sh")], repo, env)
            git("reset", "-q")
            report(code == 0 and said in out and "note:" in out, "test_shortcuts: " + name, out)
            if before is None:
                os.unlink(full)
            else:
                write(path, before)
        # A .gitattributes that marks test files as binary does not hide what is staged in them.
        write(".gitattributes", "*.js -diff\n")
        git("add", ".gitattributes")
        git("commit", "-q", "--no-verify", "-m", "chore: attributes")
        write("src/calc.test.js", "describe('calc', () => {\n  it.only('adds', () => {\n    expect(1 + 1).toBe(2);\n  });\n});\n")
        code, out = try_commit(["src/calc.test.js"], "test(calc): shortcut")
        report(code != 0 and "focuses the tests" in out, "planted fault: test_shortcuts: a -diff attribute does not hide a new it.only", out)
        os.unlink(os.path.join(repo, "src/calc.test.js"))
        # A person can let one commit through on purpose; a skip that is only moved inside the file is not a new one.
        write("tests/test_calc.py", "import pytest\n\n\n" "@pytest.mark.skip\ndef test_add():\n    assert 1 + 1 == 2\n\n\ndef test_sub():\n    assert 2 - 1 == 1\n")
        git("add", "tests/test_calc.py")
        code, out = run(["git", "commit", "-q", "-m", "test(calc): skip add for now"], repo, dict(env, INSURANCE_ALLOW_TEST_SHORTCUTS="1"))
        report(code == 0 and "let through on purpose" in out, "test_shortcuts: INSURANCE_ALLOW_TEST_SHORTCUTS=1 lets a person's commit through", out)
        write("tests/test_calc.py", "import pytest\n\n\ndef test_sub():\n    assert 2 - 1 == 1\n\n\n" "@pytest.mark.skip\ndef test_add():\n    assert 1 + 1 == 2\n")
        code, out = try_commit(["tests/test_calc.py"], "test(calc): reorder")
        report(code == 0, "test_shortcuts: a skip moved inside the file is not a new skip", out)
        # A changed existing test needs a reason line once require_reason is on (off by default).
        write("tests/test_calc.py", "def test_sub():\n    assert 2 - 1 == 1\n")
        code, out = try_commit(["tests/test_calc.py"], "test(calc): drop add")
        report(code == 0, "test_change_reason: off by default, a changed test needs no line", out)
        set_step("test_shortcuts", require_reason=True)
        write("tests/test_calc.py", "def test_sub():\n    assert 2 - 1 == 1\n\n\ndef test_mul():\n    assert 2 * 2 == 4\n")
        code, out = try_commit(["tests/test_calc.py"], "test(calc): add mul")
        report(code != 0 and "test_change_reason" in out and "tests/test_calc.py" in out and "Test change reason:" in out,
               "planted fault: test_change_reason: a changed existing test without a reason line stops the commit", out)
        code, out = try_commit(["tests/test_calc.py"], "test(calc): add mul\n\nTest change reason: short")
        report(code != 0 and "test_change_reason" in out, "test_change_reason: a reason under ten characters does not count", out)
        code, out = try_commit(["tests/test_calc.py"], "test(calc): add mul\n\nTest change reason: multiplication is part of the calculator now")
        report(code == 0, "test_change_reason: a changed test with a reason line passes", out)
        write("tests/test_new.py", "def test_new():\n    assert True\n")
        code, out = try_commit(["tests/test_new.py"], "test(calc): a new test")
        report(code == 0, "test_change_reason: a new test needs no line", out)
        git("rm", "-q", "tests/test_new.py")
        code, out = git("commit", "-q", "-m", "test(calc): remove the new test")
        report(code != 0 and "test_change_reason" in out, "planted fault: test_change_reason: a deleted test without a reason stops the commit", out)
        git("reset", "-q", "HEAD", "--", "tests/test_new.py")
        git("checkout", "-q", "--", "tests/test_new.py")
        set_step("test_shortcuts", require_reason=False)
        set_step("test_shortcuts", enabled=False)
        write("src/calc.py", "import os  # noqa\n")
        code, out = try_commit(["src/calc.py"], "fix(calc): quiet")
        report(code == 0 and "test_shortcuts" in out.split("turned off in the settings:")[-1],
               "test_shortcuts: the step can be turned off in the settings", out)
        set_step("test_shortcuts", enabled=True)

        # 3c. Sensitive files: a private file is stopped by its NAME, whatever is inside; its content is never printed.
        reds = [
            (".claude/settings.local.json", ".claude/settings.local.json is stopped"),
            (".env", ".env is stopped"),
            ("apps/api/.env.production", ".env.production at any depth is stopped"),
            (".ENV", "the name is matched ignoring case"),
            ("CLAUDE.local.md", "CLAUDE.local.md is stopped"),
            ("id_ed25519", "a private key named id_ed25519 is stopped"),
            ("keys/id_rsa.old", "a private key name with a suffix is stopped"),
            ("deploy.pem", "deploy.pem is stopped"),
            ("secrets/cl\u00e9 priv\u00e9e.pem", "a private key with spaces and non-ASCII letters in its name is stopped and printed whole"),
            (".npmrc", ".npmrc is stopped"),
            ("infra/prod.auto.tfvars", "a .tfvars file is stopped"),
        ]
        for path, name in reds:
            write(path, "DB_PASSWORD=plainpassword-%s\n" % "sentinel")
            code, out = try_commit([path], "chore(app): add private file")
            report(code != 0 and "[sensitive_files]" in out and path in out and "git restore --staged" in out
                   and "allow_paths" in out and "sentinel" not in out and "secret_scan" not in out.replace("[sensitive_files]", ""),
                   "planted fault: sensitive_files: " + name, out)
            os.remove(os.path.join(repo, path))
        greens = [
            (".env.example", "a template .env.example passes"),
            ("web/.env.local.example", "a template .env.local.example passes"),
            ("prod.env", "prod.env is not one of the listed forms and passes"),
            ("config/prod.env.local", "config/prod.env.local is not one of the listed forms and passes"),
            ("id_ed25519.pub", "the public half id_ed25519.pub passes"),
            ("infra/prod.tfvars.example", "a .tfvars.example passes"),
            ("notes dir/caf\u00e9 na\u00efve file.txt", "a file name with spaces and non-ASCII letters does not break the step"),
        ]
        for path, name in greens:
            write(path, "x = 1\n")
            code, out = try_commit([path], "chore(app): add harmless file")
            report(code == 0 and "[sensitive_files] no private file" in out, "sensitive_files: " + name, out)
        write("data/local.sqlite", "not really a database\n")
        code, out = try_commit(["data/local.sqlite"], "chore(app): add local data")
        report(code == 0 and "note:" in out and "data/local.sqlite" in out and "local data file" in out,
               "sensitive_files: a .sqlite file passes with a note", out)
        # A path listed in allow_paths passes; the step switched off passes and says so.
        set_step("sensitive_files", allow_paths=["^config/\\.env$"])
        write("config/.env", "MODE=public\n")
        code, out = try_commit(["config/.env"], "chore(app): keep a public env on purpose")
        report(code == 0 and "[sensitive_files] no private file" in out, "sensitive_files: a path in allow_paths passes", out)
        write("other/.env", "MODE=public\n")
        code, out = try_commit(["other/.env"], "chore(app): another env")
        report(code != 0 and "other/.env" in out, "planted fault: sensitive_files: allow_paths allows only the path it names", out)
        os.remove(os.path.join(repo, "other/.env"))
        set_step("sensitive_files", allow_paths=[])
        # A file already tracked and changed again is stopped, with the way out; deleting it from git is fine.
        write("tracked/.env", "A=1\n")
        git("add", "tracked/.env")
        git("commit", "-q", "--no-verify", "-m", "chore(app): tracked env by mistake")
        write("tracked/.env", "A=2\n")
        code, out = try_commit(["tracked/.env"], "chore(app): change the env")
        report(code != 0 and "already tracked by git" in out and "git rm --cached -- tracked/.env" in out and ".gitignore" in out,
               "planted fault: sensitive_files: a tracked .env that is only changed is stopped, with git rm --cached", out)
        git("rm", "-q", "--cached", "tracked/.env")
        code, out = git("commit", "-q", "-m", "chore(app): stop tracking the env")
        report(code == 0, "sensitive_files: deleting a tracked .env from git passes", out)
        set_step("sensitive_files", enabled=False)
        write(".netrc", "machine example.com\n")
        code, out = try_commit([".netrc"], "chore(app): netrc while the step is off")
        report(code == 0 and "sensitive_files" in out.split("turned off in the settings:")[-1],
               "sensitive_files: the step can be turned off in the settings", out)
        set_step("sensitive_files", enabled=True)

        # 3d. File names git writes in quotes (non-ASCII letters, a tab) still match the test paths; a hostile name
        # never starts a line of its own in the output.
        only_text = "describe('x', () => {\n  it.only('adds', () => {\n    expect(1).toBe(1);\n  });\n});\n"
        quoted = ["\u0442\u0435\u0441\u0442.test.js", "\u0442\u0435\u0441\u0442 two.test.js"] + ([] if os.name == "nt" else ["tab\there.test.js"])
        for path in quoted:
            write("src/" + path, only_text)
            code, out = try_commit(["src/" + path], "test(calc): shortcut in a quoted name")
            report(code != 0 and "focuses the tests" in out,
                   "planted fault: test_shortcuts: an it.only in a test file whose name git quotes (%s) is stopped" % ("tab" if "\t" in path else "non-ASCII"), out)
            os.remove(os.path.join(repo, "src", path))
        if os.name != "nt":
            hostile = "zz\n::error::INJECTED\nz.test.js"
            for text, said, what in ((only_text, "focuses the tests", "test_shortcuts"), ('token = "%s"\n' % FAKE_TOKEN, "possible secret", "secret_scan")):
                name = hostile if what == "test_shortcuts" else "zz\n::error::INJECTED\nz.py"
                write("src/" + name, text)
                code, out = try_commit(["src/" + name], "fix(app): hostile name")
                report(code != 0 and said in out and "INJECTED" in out and not any(l.lstrip().startswith("::") for l in out.splitlines()),
                       "planted fault: %s: a file name with a newline and ::error:: does not start a line of its own" % what, out)
                os.remove(os.path.join(repo, "src", name))
            name = "hostile/zz\n::error::INJECTED\nz.pem"
            write(name, "A=2\n")
            git("add", name)
            git("commit", "-q", "--no-verify", "-m", "chore(app): hostile key file tracked")
            write(name, "A=3\n")
            code, out = try_commit([name], "chore(app): change it")
            report(code != 0 and "git rm --cached" in out and not any(l.lstrip().startswith("::") for l in out.splitlines()),
                   "planted fault: sensitive_files: a hostile file name in the git rm --cached hint does not start a line of its own", out)
            git("rm", "-q", "--cached", "-r", "hostile")
            git("commit", "-q", "--no-verify", "-m", "chore(app): untrack")
            shutil.rmtree(os.path.join(repo, "hostile"), ignore_errors=True)
        # Settings of the wrong type stop the commit instead of passing it silently.
        set_step("sensitive_files", block=".env")
        write("fresh/.env", "A=1\n")
        code, out = try_commit(["fresh/.env"], "chore(app): env with broken settings")
        report(code != 0 and "must be a list of strings" in out, "planted fault: sensitive_files: a block setting that is not a list stops the commit", out)
        os.remove(os.path.join(repo, "fresh/.env"))
        set_step("sensitive_files", block=[".env"], allow_paths=["("])
        write("fresh/.env", "A=1\n")
        code, out = try_commit(["fresh/.env"], "chore(app): env with a broken regex")
        report(code != 0 and "bad regular expression" in out, "planted fault: sensitive_files: a broken allow_paths expression stops the commit", out)
        os.remove(os.path.join(repo, "fresh/.env"))
        config_path = os.path.join(repo, "insurance.config.json")
        saved = json.load(open(config_path))
        del saved["steps"]["sensitive_files"]  # back to the template defaults
        json.dump(saved, open(config_path, "w"), indent=2)
        approve()
        for path in (".git-credentials", "keys/signing.p8", "app.jks", "web/.htpasswd", "scripts/.env.sh", "web/.env.js"):
            write(path, "x\n")
            code, out = try_commit([path], "chore(app): add credentials")
            report(code != 0 and "[sensitive_files]" in out, "planted fault: sensitive_files: %s is stopped" % path, out)
            os.remove(os.path.join(repo, path))
        write("keyreader/id_rsa_helper.py", "x = 1\n")
        code, out = try_commit(["keyreader/id_rsa_helper.py"], "chore(app): add a helper")
        report(code == 0, "sensitive_files: id_rsa_helper.py (a code file) is not stopped", out)
        os.remove(os.path.join(repo, "keyreader/id_rsa_helper.py"))
        write("keyreader/id_rsa.test.ts", "x = 1\n")
        code, out = try_commit(["keyreader/id_rsa.test.ts"], "chore(app): add a test of the key reader")
        report(code == 0, "sensitive_files: id_rsa.test.ts (a code file named after a key) is not stopped", out)

        # 3a. Quiet output: a passing commit prints one line, a stopped one prints everything, as in full output.
        def set_output(mode):
            path = os.path.join(repo, "insurance.config.json")
            config = json.load(open(path))
            config["output"] = mode
            json.dump(config, open(path, "w"), indent=2)
            approve()

        set_output("quiet")
        write("src/quiet.py", "print('quiet')\n")
        code, out = try_commit(["src/quiet.py"], "feat(app): add quiet")
        marks = [line for line in out.splitlines() if line.startswith("\u2713")]
        report(code == 0 and len(marks) == 1 and "checks passed (quiet output" in out and "0 checks" not in out,
               "quiet output: a passing commit prints one line that counts the checks", out)
        write("src/leak2.py", 'token = "%s"\n' % FAKE_TOKEN)
        code, out = try_commit(["src/leak2.py"], "fix(app): add token again")
        report(code != 0 and "secret_scan" in out and "How to fix" in out,
               "quiet output: a stopped commit still prints the whole explanation", out)
        os.remove(os.path.join(repo, "src", "leak2.py"))
        write("src/quiet2.py", "print('quiet')\n")
        code, out = try_commit(["src/quiet2.py"], "just some text")
        report(code != 0 and "message" in out, "quiet output: a bad commit message is still stopped and explained", out)
        stops = os.path.join(repo, ".git", "insurance-stops.tsv")
        journal = open(stops).read() if os.path.isfile(stops) else ""
        report("secret_scan" in journal.splitlines()[-2] and "message_format" in journal.splitlines()[-1],
               "quiet output: both stops are in the stop journal", journal[-400:])
        git("reset", "-q")
        os.remove(os.path.join(repo, "src", "quiet2.py"))
        set_output("full")
        write("src/full.py", "print('full')\n")
        code, out = try_commit(["src/full.py"], "feat(app): add full")
        report(code == 0 and len([l for l in out.splitlines() if l.startswith("\u2713")]) >= 4,
               "full output is back: every step prints its own line", out)

        # 3b. Planted fault: an interpreter whose every output line ends with \r\n (what Python does on Windows).
        # The gates read step names and the fingerprint from that output; a stray \r must not turn a step off.
        crlf = os.path.join(home, "crlf-python")
        os.mkdir(crlf)
        for name in ("python3", "python"):
            with open(os.path.join(crlf, name), "w", newline="\n") as handle:
                handle.write("#!/usr/bin/env bash\nset -o pipefail\n'%s' \"$@\" | awk '{ printf \"%%s\\r\\n\", $0 }'\n"
                             % sh_path(sys.executable))
            os.chmod(os.path.join(crlf, name), 0o755)
        crlf_env = dict(env, PATH=crlf + os.pathsep + env.get("PATH", ""))
        code, out = run([BASH, "-c", "python3 -c 'print(1)' | od -c"], repo, crlf_env)
        fake_works = "\\r" in out
        write("src/leak_crlf.py", 'token = "%s"\n' % FAKE_TOKEN)
        git("add", "src/leak_crlf.py")
        code, out = run(["git", "commit", "-q", "-m", "fix(app): add token"], repo, crlf_env)
        git("reset", "-q")
        os.remove(os.path.join(repo, "src/leak_crlf.py"))
        report(fake_works and code != 0 and "[secret_scan]" in out and "turned off in the settings: disk_space secret_scan" not in out,
               "planted fault: interpreter output ending in \\r\\n does not turn the pre-commit steps off", out)
        git("add", "src/ok.py")
        code, out = run(["git", "commit", "-q", "-m", "just some text"], repo, crlf_env)
        git("reset", "-q")
        report(fake_works and code != 0 and "commit_message" in out and "[message_format] turned off" not in out,
               "planted fault: interpreter output ending in \\r\\n does not turn the commit message steps off", out)

        # 4. The stop journal.
        journal_path = os.path.join(repo, ".git", "insurance-stops.tsv")
        journal = open(journal_path).read() if os.path.isfile(journal_path) else ""
        names = {line.split("\t")[1] for line in journal.splitlines() if line.count("\t") >= 4}
        wanted = {"secret_scan", "message_secret", "message_format", "file_size", "lockfile", "test_shortcuts", "sensitive_files"}
        report(wanted <= names, "the stop journal recorded the stops with their step names", "found: %s" % sorted(names))

        # 5. Documentation only passes; a step with nothing to check says so.
        write("docs/guide.md", "# Guide\n\nJust words.\n")
        code, out = try_commit(["docs/guide.md"], "docs(guide): add guide")
        report(code == 0, "a documentation-only commit passes", out)
        write("docs/second.md", "More words.\n")
        git("add", "docs/second.md")
        code, out = run(["bash", os.path.join(repo, ".agent-brakes/insurance/gates/pre-commit.sh")], repo, env)
        report(code == 0 and "nothing to check" in out and "turned off in the settings" in out,
               "steps with nothing to check, and turned-off steps, say so in one line", out)

        # 6. Worktree gate self-test.
        code, out = run(["bash", os.path.join(repo, ".agent-brakes/insurance/gates/worktree_gate.sh"), "--selftest"], repo, env)
        report(code == 0 and "✓" in out, "the worktree gate self-test passes", out)

        # 7. Trust check: changed gates or commands do not run until approved.
        gate = os.path.join(repo, ".agent-brakes/insurance/gates/pre-commit.sh")
        original = open(gate, newline="").read()
        marker = os.path.join(home, "planted-code-ran")
        with open(gate, "w", newline="") as handle:
            handle.write(original.replace("\n", "\ntouch '%s'\n" % sh_path(marker), 1))
        write("src/trust.py", "y = 1\n")
        code, out = try_commit(["src/trust.py"], "feat(app): add trust")
        report(code != 0 and "insurance.trusted" in out and not os.path.exists(marker),
               "a changed gate file is not run and the commit stops until approved", out)
        with open(gate, "w", newline="") as handle:
            handle.write(original)

        # A module planted in the repository root must not run inside the hook's own fingerprint step,
        # and a new file anywhere in the package changes the fingerprint.
        write("hashlib.py", "open(%r, 'w').close()\n" % marker)
        write(".agent-brakes/insurance/extra/helper.sh", "touch '%s'\n" % sh_path(marker))
        code, out = try_commit(["src/trust.py"], "feat(app): add trust")
        report(code != 0 and "insurance.trusted" in out and not os.path.exists(marker),
               "a planted module in the repository does not run, and a new package file needs approval", out)
        os.remove(os.path.join(repo, "hashlib.py"))
        os.remove(os.path.join(repo, ".agent-brakes/insurance/extra/helper.sh"))
        os.rmdir(os.path.join(repo, ".agent-brakes/insurance/extra"))
        if can_symlink(home):
            os.symlink(marker, os.path.join(repo, ".agent-brakes/insurance/checks/linked.py"))
            code, out = try_commit(["src/trust.py"], "feat(app): add trust")
            report(code != 0 and "symbolic link" in out, "a symbolic link inside the package stops the gates", out)
            os.remove(os.path.join(repo, ".agent-brakes/insurance/checks/linked.py"))
        else:
            print("  (skipped: no symlink privilege) a symbolic link inside the package stops the gates")
        pycache = [r for r, d, f in os.walk(os.path.join(repo, ".agent-brakes")) if os.path.basename(r) == "__pycache__"]
        report(not pycache, "the gates leave no compiled files in the working copy", str(pycache))

        # The installer does not approve commands it did not write itself.
        set_step("lint", approve_after=False, enabled=True, command="touch '%s'" % sh_path(marker), when_staged=".")
        code, out = run(["bash", os.path.join(HERE, "install.sh"), repo, "--approve"], HERE, env)
        code2, out2 = try_commit(["src/trust.py"], "feat(app): add trust")
        report("NOT approved" in out and code2 != 0 and not os.path.exists(marker),
               "install.sh over settings that already hold a command does not approve it", out + out2)
        set_step("lint", enabled=False, command="")
        # Nor settings that were already there and switch a check off: a pulled branch can bring those too.
        set_step("secret_scan", approve_after=False, enabled=False)
        code, out = run(["bash", os.path.join(HERE, "install.sh"), repo, "--approve"], HERE, env)
        report("NOT approved" in out and "step secret_scan is switched off" in out,
               "planted fault: install.sh over settings that switch the secret scan off does not approve them", out)
        set_step("secret_scan", enabled=True)
        set_step("file_size", approve_after=False, max_lines=999999)
        code, out = run(["bash", os.path.join(HERE, "install.sh"), repo, "--approve"], HERE, env)
        report("NOT approved" in out and "file_size.max_lines differs" in out,
               "planted fault: install.sh over settings with a raised ceiling does not approve them", out)
        set_step("file_size", max_lines=json.load(open(os.path.join(HERE, "insurance.config.json")))["steps"]["file_size"]["max_lines"])
        # A settings file that leaves steps out gets the template's values for them: nothing is weaker, so the
        # installer may approve it, and a step it leaves out is not reported as switched off.
        settings_path = os.path.join(repo, "insurance.config.json")
        full_settings = open(settings_path).read()
        with open(settings_path, "w") as handle:
            handle.write('{\n  "agent_guard": {"protected_paths": ["src"]}\n}\n')
        code, out = run(["bash", os.path.join(HERE, "install.sh"), repo, "--approve"], HERE, env)
        report(code == 0 and "NOT approved" not in out and "switched off" not in out,
               "install.sh over a settings file that leaves steps out approves it (the template fills them in)", out)
        with open(settings_path, "w") as handle:
            handle.write(full_settings)
        approve()

        set_step("tests", approve_after=False, enabled=True, command="touch '%s'" % sh_path(marker), when_staged=".")
        code, out = try_commit(["src/trust.py"], "feat(app): add trust")
        report(code != 0 and "insurance.trusted" in out and not os.path.exists(marker),
               "a changed command in the settings is not run until approved", out)
        fingerprint = [w for w in out.split() if len(w) == 64 and all(c in "0123456789abcdef" for c in w)]
        if fingerprint:
            git("config", "--local", "--add", "insurance.trusted", fingerprint[-1])
        code, out = try_commit(["src/trust.py"], "feat(app): add trust")
        report(code == 0 and os.path.exists(marker), "after approval the command runs and the commit passes", out)

        # 8. The settings file is fingerprinted whole, and the environment cannot swap it inside the hook.
        set_step("tests", enabled=False, command="")
        set_step("lint", enabled=False, command="")

        # 7b. Windows only. The step command runs under bash there. Planted fault: a `bash.bat` in a folder of the
        # repository that is first on the PATH. A pulled branch can bring such a file; it must never be what runs
        # the command. The gates hand over the full path of the bash that runs them; a file inside the repository,
        # a .bat/.cmd file, a bare name or nothing at all is refused, and the command is not run.
        if os.name != "nt":
            print("  (skipped: Windows only) the step command runs under the bash of the gates, never one found on the PATH")
        else:
            trap = os.path.join(repo, "tools")
            trapped = os.path.join(home, "planted-bash-ran")
            os.makedirs(trap)
            for ext in (".bat", ".cmd"):
                with open(os.path.join(trap, "bash" + ext), "w", newline="\r\n") as handle:
                    handle.write('@echo off\necho ran> "%s"\nexit /b 0\n' % trapped)
            set_step("lint", enabled=True, command="true", when_staged=".")
            trap_env = dict(env, PATH=trap + os.pathsep + env.get("PATH", ""), INSURANCE_BASH=os.path.join(trap, "bash.bat"))
            write("src/trap.py", "t = 1\n")
            git("add", "src/trap.py")
            code, out = run(["git", "commit", "-q", "-m", "feat(app): add trap"], repo, trap_env)
            if code != 0:
                git("reset", "-q")
            report(code == 0 and "command passed" in out and not os.path.exists(trapped),
                   "planted fault: a bash.bat in a repository folder on the PATH (and named by the environment) does not run the step command",
                   out + ("\nthe planted bash.bat RAN" if os.path.exists(trapped) else ""))
            shutil.copy(BASH, os.path.join(trap, "bash.exe"))  # a real bash, but one that lies inside the repository
            step_script = os.path.join(repo, ".agent-brakes/insurance/checks/run_command_step.py")
            write("src/trap2.py", "t = 2\n")
            git("add", "src/trap2.py")
            for label, value in (("a .bat file", os.path.join(trap, "bash.bat")), ("a .cmd file", os.path.join(trap, "bash.cmd")),
                                 ("a bash.exe inside the repository", os.path.join(trap, "bash.exe")),
                                 ("a bare name", "bash"), ("nothing", "")):
                code, out = run([sys.executable, "-B", step_script, "lint"], repo, dict(env, INSURANCE_BASH=value))
                report(code == 1 and "was not run" in out and not os.path.exists(trapped),
                       "planted fault: with %s given as the gates' bash the step is red and the command is not run" % label, out)
            code, out = run([sys.executable, "-B", step_script, "lint"], repo, dict(env, INSURANCE_BASH=BASH))
            report(code == 0 and "command passed" in out, "with the full path of a bash outside the repository the step command runs", out)
            git("reset", "-q")
            os.remove(os.path.join(repo, "src/trap2.py"))
            shutil.rmtree(trap, ignore_errors=True)
            set_step("lint", enabled=False, command="")

        write("src/ok2.py", "z = 2\n")
        set_step("file_size", approve_after=False, max_lines=900)
        code, out = try_commit(["src/ok2.py"], "feat(app): add ok2")
        report(code != 0 and "insurance.trusted" in out, "changing a threshold in the settings (not a command) needs approval too", out)
        approve()
        code, out = try_commit(["src/ok2.py"], "feat(app): add ok2")
        report(code == 0, "after approval the changed threshold is in force and the commit passes", out)
        path = os.path.join(repo, "insurance.config.json")
        json.dump(json.load(open(path)), open(path, "w"), indent=4, sort_keys=True)
        write("src/ok3.py", "w = 3\n")
        code, out = try_commit(["src/ok3.py"], "feat(app): add ok3")
        report(code == 0, "spacing and key order in the settings file need no new approval", out)

        # 9. Renames: a renamed big file is judged against what it was, and growing while renamed is still stopped.
        set_step("file_size", max_lines=2000)
        write("src/legacy.py", "x = 1\n" * 1000)
        code, out = try_commit(["src/legacy.py"], "feat(app): add legacy")
        set_step("file_size", max_lines=900)
        git("mv", "src/legacy.py", "src/legacy_renamed.py")
        code, out = try_commit(["src/legacy_renamed.py"], "refactor(app): rename legacy")
        report(code == 0, "renaming a file that is already over the ceiling passes (it did not grow)", out)
        git("mv", "src/legacy_renamed.py", "src/legacy_again.py")
        with open(os.path.join(repo, "src/legacy_again.py"), "a") as handle:
            handle.write("y = 2\n" * 20)
        code, out = try_commit(["src/legacy_again.py"], "refactor(app): rename and grow legacy")
        report(code != 0 and "file_size" in out and "may not grow" in out, "renaming a big file and growing it in the same commit is stopped", out)
        git("reset", "-q", "--hard")

        alt = os.path.join(home, "alt.json")
        json.dump({"steps": {"secret_scan": {"enabled": False}}}, open(alt, "w"))
        leak_env = dict(env, INSURANCE_CONFIG=alt)
        write("src/leak2.py", 'token = "%s"\n' % FAKE_TOKEN)
        git("add", "src/leak2.py")
        code, out = run(["git", "commit", "-q", "-m", "fix(app): add token2"], repo, leak_env)
        report(code != 0 and "secret_scan" in out, "INSURANCE_CONFIG in the environment of a commit does not replace the settings in the hook", out)
        git("config", "--local", "insurance.allowEnvConfig", "true")
        code, out = run(["git", "commit", "-q", "-m", "fix(app): add token2"], repo, leak_env)
        report(code != 0 and "insurance.trusted" in out, "with the owner's switch on, a settings file from the environment must be approved first", out)
        git("config", "--local", "--unset", "insurance.allowEnvConfig")
        git("reset", "-q")

    code, out = run([sys.executable, os.path.join(HERE, "secret_selftest.py")], HERE, os.environ.copy())
    report(code == 0 and "all checks passed" in out, "the secret scanner self-test passes", out)

    print()
    if failures:
        print("✗ %d check(s) failed" % len(failures))
        return 1
    print("✓ all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
