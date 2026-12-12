#!/usr/bin/env python3
"""Self-test of the package: `agentbrakes install` from the built wheel must give what `bash core/install.sh` gives.

  python3 package_selftest.py

It builds the wheel from the working tree (a copy of it, so the tree gets no build folders), installs the wheel into a
fresh virtual environment, and in throw-away git repositories (run from a folder that is not this repository):
  - installs with `agentbrakes install` and with `bash install.sh`, and compares the two results file by file;
  - approves the gates the way a person does (typing the word in a live terminal, or running the printed line) and
    checks that the installed gate stops a commit that holds a planted fake key, and lets a clean one through;
  - checks `rules`, `doctor`, `scan-history --help`, the error messages (no git repository, no bash, no git) and that
    --dry-run writes nothing;
  - plants two faults (a wheel lacking one needed file each) and checks that the comparison turns red.
No network at run time: the wheel is installed with --no-index. The build needs a build backend (setuptools); where it
cannot be fetched (offline and not cached) the test says "skipped: no build backend" and exits 0. Standard library only.
"""
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import zipfile

os.environ["PYTHONUTF8"] = "1"
os.environ["PYTHONUNBUFFERED"] = "1"
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)
if not getattr(sys.flags, "utf8_mode", 1):
    sys.exit(subprocess.call([sys.executable, "-X", "utf8"] + sys.argv))

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASH = shutil.which("bash") or "bash"
failures = []


def report(ok, name, detail=""):
    print(("✓ " if ok else "✗ ") + name)
    if not ok:
        failures.append(name)
        if detail:
            print("    " + detail.strip().replace("\n", "\n    ")[-800:])


def clean_env(base):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k not in ("AGENT_CORE_PYTHON", "PYTHONPATH")}
    config = os.path.join(base, "gitconfig")
    with open(config, "w") as handle:
        handle.write("[user]\n\tname = selftest\n\temail = selftest@example.com\n[init]\n\tdefaultBranch = main\n")
    env["GIT_CONFIG_GLOBAL"] = config
    env["AGENT_CORE_CLAUDE_VERSION"] = "2.1.400"  # the same settings fragment on every machine
    return env


def new_repo(base, name, env):
    repo = os.path.join(base, name)
    os.makedirs(repo)
    subprocess.run(["git", "init", "-q", repo], env=env, capture_output=True)
    return repo


def snapshot(repo):
    """{relative path: (bytes, executable)} of every file outside .git, plus the two git hooks."""
    found = {}
    for folder, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            path = os.path.join(folder, name)
            found[os.path.relpath(path, repo)] = path
    for hook in ("pre-commit", "commit-msg"):
        path = os.path.join(repo, ".git", "hooks", hook)
        if os.path.isfile(path):
            found[".git/hooks/" + hook] = path
    result = {}
    for rel, path in found.items():
        with open(path, "rb") as handle:
            result[rel] = (handle.read(), os.access(path, os.X_OK))
    return result


def compare(one, two):
    """Problems between two snapshots: a different file list, different bytes, a different executable bit."""
    problems = []
    for rel in sorted(set(one) ^ set(two)):
        problems.append("only in %s: %s" % ("the wheel's result" if rel in one else "the clone's result", rel))
    for rel in sorted(set(one) & set(two)):
        if one[rel][0] != two[rel][0]:
            problems.append("different content: " + rel)
        elif one[rel][1] != two[rel][1]:
            problems.append("different executable bit: " + rel)
    return problems


def trusted(repo, env):
    out = subprocess.run(["git", "-C", repo, "config", "--local", "--get-all", "insurance.trusted"], env=env,
                         capture_output=True, text=True)
    return sorted(out.stdout.split())


def run_in_terminal(cmd, cwd, env, answer, timeout=120):
    """Run cmd with a real pseudo-terminal as stdin and stdout, type `answer` when asked to approve. (code, output)"""
    import pty
    import select
    import time
    master, slave = pty.openpty()
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
    os.close(slave)
    seen = b""
    answered = False
    deadline = time.time() + timeout
    while time.time() < deadline:
        ready, _, _ = select.select([master], [], [], 0.5)
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            seen += chunk
            if not answered and b"Type the word approve" in seen:
                os.write(master, (answer + "\n").encode())
                answered = True
        elif proc.poll() is not None:
            break
    try:
        code = proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        code = -9
    os.close(master)
    return code, seen.decode("utf-8", "replace").replace("\r\n", "\n")


def build_wheel(base):
    """Build the wheel from a copy of the working tree. Returns (wheel path, None) or (None, reason to skip)."""
    src = os.path.join(base, "src")
    listing = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT, capture_output=True)
    names = [n for n in listing.stdout.decode("utf-8", "replace").split("\0") if n]
    if "pyproject.toml" not in names:
        # Not a git checkout of its own (a downloaded archive, or a folder git ignores): take the files as they lie.
        names = []
        for folder, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "build", "dist", "node_modules") and not d.endswith(".egg-info")]
            names += [os.path.relpath(os.path.join(folder, f), ROOT) for f in files if not f.endswith((".pyc", ".pyo"))]
    for name in names:
        origin = os.path.join(ROOT, name)
        if os.path.isfile(origin):
            os.makedirs(os.path.dirname(os.path.join(src, name)), exist_ok=True)
            shutil.copy2(origin, os.path.join(src, name))
    out = os.path.join(base, "dist")
    if shutil.which("uv"):
        cmd = ["uv", "build", "--out-dir", out]
    else:
        cmd = [sys.executable, "-m", "build", "--outdir", out]
    done = subprocess.run(cmd, cwd=src, capture_output=True, text=True, timeout=600)
    text = done.stdout + done.stderr
    wheels = [f for f in os.listdir(out) if f.endswith(".whl")] if os.path.isdir(out) else []
    if done.returncode == 0 and wheels:
        return os.path.join(out, wheels[0]), None
    if re.search(r"No module named build|failed to (fetch|download)|connection|network|dns|resolve|No matching distribution|"
                 r"could not find a version|No such file or directory.*uv", text, re.I):
        return None, text.strip()[-300:]
    report(False, "the wheel builds from the working tree", text)
    return None, None


def make_venv(base, name):
    folder = os.path.join(base, name)
    subprocess.run([sys.executable, "-m", "venv", folder], check=True, capture_output=True)
    bindir = os.path.join(folder, "Scripts" if os.name == "nt" else "bin")
    return os.path.join(bindir, "python"), os.path.join(bindir, "agentbrakes")


def pip_install(python, wheel, force=False):
    cmd = [python, "-m", "pip", "install", "--no-index", "--no-deps", "--disable-pip-version-check", "-q"]
    done = subprocess.run(cmd + (["--force-reinstall"] if force else []) + [wheel], capture_output=True, text=True)
    return done.returncode == 0, done.stdout + done.stderr


def without_member(wheel, member, target):
    with zipfile.ZipFile(wheel) as source, zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as out:
        for item in source.infolist():
            if item.filename != member:
                out.writestr(item, source.read(item.filename))
    return target


def main():
    for tool in ("git", "bash"):
        if shutil.which(tool) is None:
            print("skipped: %s is not installed" % tool)
            return 0
    with tempfile.TemporaryDirectory() as base:
        env = clean_env(base)
        work = os.path.join(base, "work")  # not this repository, not a repository at all
        os.makedirs(work)
        wheel, why = build_wheel(base)
        if wheel is None:
            if why is not None:
                print("skipped: no build backend (%s)" % why.replace("\n", " "))
                return 0
            return 1
        size = os.path.getsize(wheel)
        names = zipfile.ZipFile(wheel).namelist()
        needed = ["agentbrakes/_open/install.sh", "agentbrakes/_open/install_settings.py",
                  "agentbrakes/_open/insurance/gates/hook-shim.sh", "agentbrakes/_open/insurance/checks/secret_scan.py",
                  "agentbrakes/settings-fragment.json", "agentbrakes/hooks/hooks.json", "agentbrakes/agent_guard.py"]
        report(all(n in names for n in needed), "the wheel holds the installer, the gates and the guard files (%d bytes)" % size,
               "missing: %s" % [n for n in needed if n not in names])
        report(not any(n.startswith("agentbrakes/_open/") and n.endswith(".pyc") for n in names) and
               all(n.startswith(("agentbrakes/", "agentbrakes-")) for n in names), "the wheel holds no cache files and nothing outside the package")
        python, command = make_venv(base, "venv")
        ok, text = pip_install(python, wheel)
        report(ok, "the wheel installs into a fresh virtual environment, offline", text)
        if not ok:
            return 1

        # 1. The same result as the clone.
        flags = ["--approve", "--create-agent-settings", "--protect", "src,docs"]
        repo_a = new_repo(base, "repo-wheel", env)
        done_a = subprocess.run([command, "install"] + flags, cwd=repo_a, env=env, capture_output=True, text=True,
                                stdin=subprocess.DEVNULL)
        report(done_a.returncode == 0, "agentbrakes install, run inside a repository, succeeds", done_a.stdout + done_a.stderr)
        repo_b = new_repo(base, "repo-clone", env)
        done_b = subprocess.run([BASH, os.path.join(HERE, "install.sh"), repo_b] + flags, env=env, capture_output=True, text=True,
                                stdin=subprocess.DEVNULL)
        report(done_b.returncode == 0, "bash core/install.sh succeeds in the second repository", done_b.stdout + done_b.stderr)
        snap_a, snap_b = snapshot(repo_a), snapshot(repo_b)
        problems = compare(snap_a, snap_b)
        report(not problems and len(snap_a) > 40, "the wheel's install and the clone's install give the same %d files" % len(snap_a),
               "\n".join(problems[:12]))
        report(trusted(repo_a, env) == trusted(repo_b, env) and len(trusted(repo_a, env)) == 1,
               "both installs approved the same fingerprint (--approve was given by the test, as a CI would)")

        def normal(text, repo):
            text = text.replace(repo, "<REPO>").replace(os.path.realpath(repo), "<REPO>")
            text = re.sub(r"(?m)^.*(try\.sh|temporary folder that is gone).*\n", "", text)
            return re.sub(r"[^\s]*/core\b", "<SRC>", text)
        report(normal(done_a.stdout, repo_a) == normal(done_b.stdout, repo_b),
               "the installer's own output is the same apart from paths",
               "\n".join(sorted(set(normal(done_a.stdout, repo_a).splitlines()) ^ set(normal(done_b.stdout, repo_b).splitlines()))))

        # 2. A person at a terminal: the question reaches them, and the word approve is typed by the test as they would.
        if os.name != "nt":
            repo_c = new_repo(base, "repo-terminal", env)
            code, out = run_in_terminal([command, "install"], repo_c, env, "approve")
            report(code == 0 and "Type the word approve" in out and "✓ approved (fingerprint" in out and len(trusted(repo_c, env)) == 1,
                   "in a live terminal the installer's question reaches the person and typing approve approves", out)
            repo_c2 = new_repo(base, "repo-terminal-no", env)
            code, out = run_in_terminal([command, "install"], repo_c2, env, "no")
            report(code == 0 and "NOT approved" in out and not trusted(repo_c2, env),
                   "in a live terminal, any other answer leaves the gates unapproved", out)
        else:
            print("skipped: the live-terminal check needs a Unix terminal")

        # 3. No terminal, no --approve: nothing is approved by the command; the person runs the printed line.
        repo_d = new_repo(base, "repo-person", env)
        done = subprocess.run([command, "install", "--create-agent-settings"], cwd=repo_d, env=env, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL)
        out = done.stdout + done.stderr
        line = next((l.strip() for l in out.splitlines() if l.strip().startswith("git -C") and "insurance.trusted" in l), "")
        report(done.returncode == 0 and "NOT approved" in out and not trusted(repo_d, env) and line != "",
               "without a terminal and without --approve the command approves nothing and prints the line to run", out)
        probe = os.path.join(repo_d, "notes.txt")
        with open(probe, "w") as handle:
            handle.write("a clean note\n")
        subprocess.run(["git", "-C", repo_d, "add", "notes.txt"], env=env, capture_output=True)
        before = subprocess.run(["git", "-C", repo_d, "commit", "-q", "-m", "docs(notes): add a note"], env=env, capture_output=True, text=True)
        report(before.returncode != 0, "before approval the installed gate stops every commit", before.stdout + before.stderr)
        words = shlex.split(line)
        approve = subprocess.run(words, env=env, capture_output=True, text=True) if words else None  # what the person does
        report(approve is not None and approve.returncode == 0 and len(trusted(repo_d, env)) == 1,
               "the person approves by running the printed line", line)
        clean = subprocess.run(["git", "-C", repo_d, "commit", "-q", "-m", "docs(notes): add a note"], env=env, capture_output=True, text=True)
        report(clean.returncode == 0, "after approval a clean commit goes through", clean.stdout + clean.stderr)
        fake = "gh" + "p_" + "".join("aB3dE5gH7jK9mN1pQ3sT5vW7yZ"[i % 26] for i in range(36))  # a fake key shape, built at run time
        with open(os.path.join(repo_d, "config.txt"), "w") as handle:
            handle.write("token = " + fake + "\n")
        subprocess.run(["git", "-C", repo_d, "add", "config.txt"], env=env, capture_output=True)
        planted = subprocess.run(["git", "-C", repo_d, "commit", "-q", "-m", "chore(config): add config"], env=env, capture_output=True, text=True)
        stopped = planted.stdout + planted.stderr
        report(planted.returncode != 0 and "SEC-" in stopped and fake not in stopped,
               "the installed gate stops a commit with a planted fake key, and does not print it", stopped)

        # 4. The other commands still work from the wheel.
        rules = subprocess.run([command, "rules"], cwd=work, env=env, capture_output=True, text=True)
        report(rules.returncode == 0 and "AG-GIT-RESET-HARD" in rules.stdout, "agentbrakes rules works from the wheel", rules.stderr)
        scan = subprocess.run([command, "scan-history", "--help"], cwd=work, env=env, capture_output=True, text=True)
        report(scan.returncode == 0 and "usage" in scan.stdout.lower(), "agentbrakes scan-history --help works from the wheel", scan.stderr)
        helped = subprocess.run([command, "install", "--help"], cwd=work, env=env, capture_output=True, text=True)
        report(helped.returncode == 0 and "--dry-run" in helped.stdout, "agentbrakes install --help prints the options, outside a repository",
               helped.stdout + helped.stderr)
        doctor = subprocess.run([command, "doctor"], cwd=repo_a, env=env, capture_output=True, text=True)
        report(doctor.returncode == 0 and "the hook is registered" in doctor.stdout, "agentbrakes doctor sees the install made from the wheel",
               doctor.stdout + doctor.stderr)

        # 5. Errors are one clear line, not a traceback; --dry-run and uninstall.
        outside = subprocess.run([command, "install"], cwd=work, env=env, capture_output=True, text=True)
        report(outside.returncode != 0 and "Traceback" not in outside.stderr and "not inside a git repository" in outside.stderr
               and len(outside.stderr.strip().splitlines()) == 1, "outside a git repository: one clear line and a non-zero exit", outside.stderr)
        empty = os.path.join(base, "empty-path")
        os.makedirs(empty)
        for missing, other in (("bash", "git"), ("git", "bash")):
            bare = os.path.join(base, "path-without-" + missing)
            os.makedirs(bare)
            tool = shutil.which(other)
            if tool:
                os.symlink(tool, os.path.join(bare, other))
            result = subprocess.run([command, "install"], cwd=work, env=dict(env, PATH=bare), capture_output=True, text=True)
            report(result.returncode != 0 and "Traceback" not in result.stderr and missing in result.stderr
                   and len(result.stderr.strip().splitlines()) == 1, "without %s on the PATH: one clear line and a non-zero exit" % missing,
                   result.stderr)
        repo_e = new_repo(base, "repo-dry", env)
        dry = subprocess.run([command, "install", "--dry-run", "--approve", "--create-agent-settings"], cwd=repo_e, env=env,
                             capture_output=True, text=True, stdin=subprocess.DEVNULL)
        report(dry.returncode == 0 and not snapshot(repo_e) and not trusted(repo_e, env), "--dry-run through the command writes nothing",
               dry.stdout + dry.stderr)
        gone = subprocess.run([command, "uninstall"], cwd=repo_a, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        left = [p for p in snapshot(repo_a) if p.startswith(".agent-brakes/")]
        kept = [d for d in os.listdir(os.path.join(repo_a, ".git")) if d.startswith("agent-core-uninstalled-")]
        report(gone.returncode == 0 and not left and len(kept) == 1 and not trusted(repo_a, env),
               "agentbrakes uninstall takes the install out and keeps the files aside", gone.stdout + gone.stderr)

        # 6. Planted faults: a wheel lacking one needed file must turn the comparison red.
        faults = ("agentbrakes/_open/insurance/gates/hook-shim.sh", "agentbrakes/_open/insurance/checks/secret_scan.py",
                  "agentbrakes/settings-fragment.json")
        for member in faults:
            os.makedirs(os.path.join(base, "broken-" + os.path.basename(member)))
            broken = without_member(wheel, member, os.path.join(base, "broken-" + os.path.basename(member), os.path.basename(wheel)))
            ok, text = pip_install(python, broken, force=True)
            if not ok:
                report(False, "planted fault: the broken wheel installs for the check", text)
                continue
            repo_f = new_repo(base, "repo-fault-" + os.path.basename(member), env)
            done = subprocess.run([command, "install"] + flags, cwd=repo_f, env=env, capture_output=True, text=True,
                                  stdin=subprocess.DEVNULL)
            red = done.returncode != 0 or bool(compare(snapshot(repo_f), snap_b))
            report(red, "planted fault: a wheel without %s is caught" % member.split("agentbrakes/")[1], done.stdout + done.stderr)
    print()
    if failures:
        print("%d check(s) failed:" % len(failures))
        for name in failures:
            print("  - " + name)
        return 1
    print("All package checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
