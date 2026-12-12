#!/usr/bin/env python3
"""Self-test of the hooks for the `pre-commit` framework: `.pre-commit-hooks.yaml` and the console scripts behind it.

  python3 precommit_selftest.py

  1. Reads `.pre-commit-hooks.yaml` with a small strict reader (the standard library has no YAML) and checks its shape:
     exactly the three ids, `language: python`, `pass_filenames: false`, `always_run: true`, and every `entry` is a
     console script named in `pyproject.toml` whose module file and function exist in this tree.
  2. Builds the wheel from a copy of the working tree, installs it into a fresh virtual environment (offline) and, in
     throw-away git repositories, runs each console script against a staged fake key, a staged `.env`, a staged
     `it.skip` in a test file (each must exit non-zero, by its own check only) and against a clean staged file (each
     must exit zero); also from a subfolder, with a settings file in the repository root, and from a real git hook.
  3. Plants faults: an entry point that names a missing module, a hook id missing from the YAML, a wrong flag; the
     shape check and the live run must turn red.
  4. If the real `pre-commit` tool is installed, runs `pre-commit try-repo` over a copy of this tree; if not, says so.
No network at run time. The build needs a build backend (setuptools); where it cannot be fetched the live part says
"skipped: no build backend" and exits 0 (the shape check still ran). Standard library only. Fake keys are assembled
from pieces so that no scanner flags this file itself.
"""
import os
import re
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
FAKE_TOKEN = "gh" + "p_" + "A1b2C3d4E5" * 3 + "F6g7H8"
IDS = ["agentbrakes-secrets", "agentbrakes-sensitive-files", "agentbrakes-test-shortcuts"]
failures = []


def report(ok, name, detail=""):
    print(("✓ " if ok else "✗ ") + name)
    if not ok:
        failures.append(name)
        if detail:
            print("    " + detail.strip().replace("\n", "\n    ")[-800:])


# ---------- the shape of the YAML file ----------

def read_hooks(text):
    """The hooks of a `.pre-commit-hooks.yaml` as a list of dicts. Only the shape this file uses is accepted: a list of
    mappings whose values are plain one-line scalars (a word, `true`, `false`); a comment line or an empty line is
    skipped. Anything else raises ValueError, so a file that drifts into something this reader does not know is red."""
    hooks = []
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        match = re.match(r"^(- |  )([A-Za-z_][A-Za-z0-9_-]*): ?(.*)$", raw)
        if not match:
            raise ValueError("line %d is not `- key: value` or `  key: value`: %r" % (number, raw))
        lead, key, value = match.groups()
        if lead == "- ":
            hooks.append({})
        if not hooks:
            raise ValueError("line %d: a key before the first `- `" % number)
        if value.startswith(("'", '"', "[", "{", "|", ">", "&", "*", "!")) or " #" in value or ": " in value:
            raise ValueError("line %d: only plain scalars are read (%r)" % (number, value))
        if key in hooks[-1]:
            raise ValueError("line %d: %s appears twice in one hook" % (number, key))
        hooks[-1][key] = {"true": True, "false": False}.get(value, value)
    return hooks


def read_scripts(pyproject_text):
    """{script name: "module:function"} from the [project.scripts] table of pyproject.toml."""
    section = re.search(r"^\[project\.scripts\]\n(.*?)(?=^\[|\Z)", pyproject_text, re.S | re.M)
    scripts = {}
    for line in (section.group(1) if section else "").splitlines():
        match = re.match(r'^([A-Za-z0-9_.-]+)\s*=\s*"([^"]+)"\s*(#.*)?$', line.strip())
        if match:
            scripts[match.group(1)] = match.group(2)
    return scripts


def entry_problem(target, root):
    """Why a `module:function` entry point cannot work in this tree, or an empty string. The package folder
    `agentbrakes` is `core/agent-guard`; `agentbrakes._open` is `core` (copied there by setup.py)."""
    if ":" not in target:
        return "%r is not module:function" % target
    module, function = target.split(":", 1)
    parts = module.split(".")
    if parts[:2] == ["agentbrakes", "_open"]:
        path = os.path.join(root, "core", *parts[2:]) + ".py"
    elif parts[0] == "agentbrakes":
        path = os.path.join(root, "core", "agent-guard", *parts[1:]) + ".py"
    else:
        return "module %s is not part of the package" % module
    if not os.path.isfile(path):
        return "module %s has no file (%s)" % (module, os.path.relpath(path, root))
    with open(path, encoding="utf-8") as handle:
        if not re.search(r"^def %s\(" % re.escape(function), handle.read(), re.M):
            return "%s has no function %s" % (module, function)
    return ""


def shape_problems(yaml_text, pyproject_text, root):
    problems = []
    try:
        hooks = read_hooks(yaml_text)
    except ValueError as error:
        return ["the file cannot be read: %s" % error]
    ids = [h.get("id") for h in hooks]
    if ids != IDS:
        problems.append("the hook ids are %s, they must be %s" % (ids, IDS))
    scripts = read_scripts(pyproject_text)
    for hook in hooks:
        name = hook.get("id", "?")
        for key, want in (("language", "python"), ("pass_filenames", False), ("always_run", True)):
            if hook.get(key) != want:
                problems.append("%s: %s must be %s (it is %r)" % (name, key, want, hook.get(key)))
        for key in ("name", "description", "entry"):
            if not hook.get(key):
                problems.append("%s: %s is missing" % (name, key))
        entry = hook.get("entry", "")
        if entry not in scripts:
            problems.append("%s: entry %r is not a console script of pyproject.toml" % (name, entry))
        else:
            why = entry_problem(scripts[entry], root)
            if why:
                problems.append("%s: entry point %s: %s" % (name, entry, why))
    return problems


# ---------- the build and the live run ----------

def clean_env(base):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "INSURANCE_", "AGENTBRAKES_")) and k not in ("PYTHONPATH",)}
    config = os.path.join(base, "gitconfig")
    with open(config, "w") as handle:
        handle.write("[user]\n\tname = selftest\n\temail = selftest@example.com\n[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n")
    env["GIT_CONFIG_GLOBAL"] = config
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def copy_tree(dest):
    """A copy of the working tree (what git knows, tracked or not and not ignored) in `dest`."""
    listing = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT, capture_output=True)
    names = [n for n in listing.stdout.decode("utf-8", "replace").split("\0") if n]
    if "pyproject.toml" not in names:
        names = []
        for folder, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "build", "dist", "node_modules") and not d.endswith(".egg-info")]
            names += [os.path.relpath(os.path.join(folder, f), ROOT) for f in files if not f.endswith((".pyc", ".pyo"))]
    for name in names:
        origin = os.path.join(ROOT, name)
        if os.path.isfile(origin):
            os.makedirs(os.path.dirname(os.path.join(dest, name)), exist_ok=True)
            shutil.copy2(origin, os.path.join(dest, name))


def build_wheel(src, out):
    """(wheel path, None), or (None, reason to skip), or (None, None) after a reported failure."""
    cmd = ["uv", "build", "--wheel", "--out-dir", out] if shutil.which("uv") else [sys.executable, "-m", "build", "--wheel", "--outdir", out]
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
    return os.path.join(folder, "Scripts" if os.name == "nt" else "bin")


def pip_install(bindir, wheel):
    done = subprocess.run([os.path.join(bindir, "python"), "-m", "pip", "install", "--no-index", "--no-deps",
                           "--disable-pip-version-check", "-q", wheel], capture_output=True, text=True)
    return done.returncode == 0, done.stdout + done.stderr


def with_entry_points(wheel, target, replace):
    """A copy of the wheel whose entry_points.txt has `replace(text)` instead of its text."""
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with zipfile.ZipFile(wheel) as source, zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as out:
        for item in source.infolist():
            data = source.read(item.filename)
            if item.filename.endswith(".dist-info/entry_points.txt"):
                data = replace(data.decode("utf-8")).encode("utf-8")
            out.writestr(item, data)
    return target


class Repo:
    """A throw-away git repository with one commit; `run` starts a console script of the venv in it."""

    def __init__(self, base, name, env, bindir):
        self.path = os.path.join(base, name)
        self.env, self.bindir = env, bindir
        os.makedirs(self.path)
        self.git("init", "-q")
        self.write("README.md", "# demo\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "first")

    def git(self, *args):
        done = subprocess.run(["git"] + list(args), cwd=self.path, env=self.env, capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    def write(self, rel, text):
        full = os.path.join(self.path, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", newline="\n") as handle:
            handle.write(text)

    def stage(self, rel, text):
        self.write(rel, text)
        self.git("add", "--", rel)

    def run(self, script, cwd=None):
        exe = os.path.join(self.bindir, script + (".exe" if os.name == "nt" else ""))
        done = subprocess.run([exe], cwd=cwd or self.path, env=self.env, capture_output=True, text=True, encoding="utf-8", errors="replace")
        return done.returncode, done.stdout + done.stderr


FAULTS = (("a staged fake key", "agentbrakes-secrets", "[secret_scan]", "src/config.py", 'token = "%s"\n' % FAKE_TOKEN),
          ("a staged .env", "agentbrakes-sensitive-files", "[sensitive_files]", "app/.env", "MODE=prod\n"),
          ("a staged it.skip in a test file", "agentbrakes-test-shortcuts", "[test_shortcuts]", "src/app.test.js",
           "describe('app', () => {\n  it.skip('works', () => {});\n});\n"))


def live_part(base, wheel, env):
    bindir = make_venv(base, "venv")
    ok, text = pip_install(bindir, wheel)
    report(ok, "the wheel installs into a fresh virtual environment, offline", text)
    if not ok:
        return
    names = zipfile.ZipFile(wheel).namelist()
    entry_text = zipfile.ZipFile(wheel).read([n for n in names if n.endswith(".dist-info/entry_points.txt")][0]).decode()
    report(all(("%s = " % i) in entry_text for i in IDS) and "agentbrakes = agentbrakes.guard_cli:main" in entry_text,
           "the wheel names the three console scripts and keeps the old one", entry_text)
    scripts = [i for i in IDS]
    # 1. Each fault: its own script stops it, the other two do not.
    for number, (what, script, tag, rel, text) in enumerate(FAULTS):
        repo = Repo(base, "fault-%d" % number, env, bindir)
        repo.stage(rel, text)
        code, out = repo.run(script)
        report(code != 0 and ("✗ " + tag) in out and FAKE_TOKEN not in out,
               "planted fault: %s stops %s (and its value is not printed)" % (what, script), "exit %s\n%s" % (code, out))
        others = [(s, repo.run(s)) for s in scripts if s != script]
        report(all(c == 0 for _, (c, _o) in others), "planted fault: %s is left alone by the other two scripts" % what,
               "\n".join("%s: %s %s" % (s, c, o) for s, (c, o) in others))
    # 2. A clean file passes all three.
    clean = Repo(base, "clean", env, bindir)
    clean.stage("src/ok.py", "x = 1\n")
    runs = [(s, clean.run(s)) for s in scripts]
    report(all(c == 0 and "✓" in o for _, (c, o) in runs), "a clean staged file passes all three scripts",
           "\n".join("%s: %s %s" % (s, c, o) for s, (c, o) in runs))
    # 3. From a subfolder: the scripts start from the root of the repository.
    sub = Repo(base, "subfolder", env, bindir)
    sub.stage("a/.env", "MODE=prod\n")
    os.makedirs(os.path.join(sub.path, "a", "deep"), exist_ok=True)
    code, out = sub.run("agentbrakes-sensitive-files", cwd=os.path.join(sub.path, "a", "deep"))
    report(code != 0 and "[sensitive_files]" in out, "a script called from a subfolder still looks at the whole repository", out)
    sub2 = Repo(base, "subfolder-secret", env, bindir)
    sub2.stage("a/config.py", 'token = "%s"\n' % FAKE_TOKEN)
    os.makedirs(os.path.join(sub2.path, "b"), exist_ok=True)
    code, out = sub2.run("agentbrakes-secrets", cwd=os.path.join(sub2.path, "b"))
    report(code != 0 and "[secret_scan]" in out, "the secret scan called from another folder still reads the whole index", out)
    # 4. Settings: the file in the root of the repository counts; without it the defaults apply (the cases above).
    own = Repo(base, "own-settings", env, bindir)
    own.write("insurance.config.json", '{"steps": {"sensitive_files": {"allow_paths": ["^app/\\\\.env$"]}}}\n')
    own.stage("app/.env", "MODE=dev\n")
    own.stage("other/.env", "MODE=dev\n")
    code, out = own.run("agentbrakes-sensitive-files")
    report(code != 0 and "other/.env" in out and "app/.env " not in out, "insurance.config.json in the repository root is read (it allows one path only)", out)
    own.git("rm", "-q", "--cached", "--", "other/.env")
    code, out = own.run("agentbrakes-sensitive-files")
    report(code == 0, "the path that the settings allow passes", out)
    broken = Repo(base, "broken-settings", env, bindir)
    broken.write("insurance.config.json", "{not json\n")
    broken.stage("src/ok.py", "x = 1\n")
    code, out = broken.run("agentbrakes-sensitive-files")
    report(code != 0, "planted fault: a settings file that is not valid JSON is not passed over in silence", out)
    # 5. A real git hook that runs the three scripts, as the framework does: the commit is refused, a clean one goes through.
    if os.name != "nt":
        hook = Repo(base, "real-hook", env, bindir)
        body = "#!/bin/sh\n" + "".join('"%s" || exit 1\n' % os.path.join(bindir, s) for s in scripts)
        hook_path = os.path.join(hook.path, ".git", "hooks", "pre-commit")
        with open(hook_path, "w", newline="\n") as handle:
            handle.write(body)
        os.chmod(hook_path, 0o755)
        hook.stage("secrets/.env", "MODE=prod\n")
        code, out = hook.git("commit", "-q", "-m", "should be refused")
        report(code != 0 and "[sensitive_files]" in out, "git commit with the three scripts as the pre-commit hook is refused on a staged .env", out)
        hook.git("rm", "-q", "--cached", "--", "secrets/.env")
        hook.stage("src/ok.py", "x = 1\n")
        code, out = hook.git("commit", "-q", "-m", "fine")
        report(code == 0, "the same hook lets a clean commit through", out)
    # 6. Planted faults in the wheel: an entry point that names a missing module must turn the live run red.
    bad = with_entry_points(wheel, os.path.join(base, "bad-entry", os.path.basename(wheel)),
                            lambda t: t.replace("precommit_entry:secrets", "precommit_entry_missing:secrets"))
    bad_bin = make_venv(base, "venv-bad")
    ok, text = pip_install(bad_bin, bad)
    if ok:
        probe = Repo(base, "probe", env, bad_bin)
        probe.stage("src/ok.py", "x = 1\n")
        code, out = probe.run("agentbrakes-secrets")
        report(code != 0 and "✓" not in out and "ModuleNotFoundError" in out,
               "planted fault: an entry point that names a missing module fails visibly (the hook would not pass silently)", out)
    else:
        report(False, "planted fault: the wheel with a missing module installs for the check", text)


def real_pre_commit(base, env, tree):
    exe = shutil.which("pre-commit")
    if not exe:
        print("· unverified: the pre-commit tool is not installed here, so `pre-commit try-repo` was not run")
        return
    version = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout.strip()
    repo = Repo(base, "with-pre-commit", env, os.path.dirname(exe))
    repo.stage("src/config.py", 'token = "%s"\n' % FAKE_TOKEN)
    repo.stage("app/.env", "MODE=prod\n")
    repo.stage("src/app.test.js", "it.skip('a', () => {});\n")
    # try-repo clones the repository it is given: make a commit of the copy of the tree for it.
    subprocess.run(["git", "init", "-q"], cwd=tree, env=env, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=tree, env=env, capture_output=True)
    subprocess.run(["git", "commit", "-q", "-m", "tree"], cwd=tree, env=env, capture_output=True)
    done = subprocess.run([exe, "try-repo", tree, "--all-files"], cwd=repo.path, env=dict(env, PRE_COMMIT_HOME=os.path.join(base, "pc-home")),
                          capture_output=True, text=True, timeout=900)
    text = done.stdout + done.stderr
    if re.search(r"Could not (find a version|resolve)|Temporary failure|Connection|Network|No matching distribution|Failed to (fetch|download)", text, re.I):
        print("· unverified: pre-commit %s could not install the hooks (no network?): %s" % (version, text.strip()[-200:].replace("\n", " ")))
        return
    failed = len(re.findall(r"\.Failed", text))
    report(done.returncode != 0 and failed == 3 and FAKE_TOKEN not in text,
           "real pre-commit (%s): try-repo --all-files over the three staged faults fails all three hooks" % version, text)


def main():
    with open(os.path.join(ROOT, ".pre-commit-hooks.yaml"), encoding="utf-8") as handle:
        yaml_text = handle.read()
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
        pyproject = handle.read()
    # 1. The shape, and the shape check on planted faults.
    problems = shape_problems(yaml_text, pyproject, ROOT)
    report(not problems, "the hooks file has the three ids, the right flags, and entries that are console scripts", "\n".join(problems))
    drop_one = yaml_text.replace("- id: agentbrakes-test-shortcuts", "- id: agentbrakes-test-shortcut")
    report(bool(shape_problems(drop_one, pyproject, ROOT)), "planted fault: a hook id that is wrong or missing in the YAML is caught")
    cut = re.sub(r"\n- id: agentbrakes-sensitive-files.*?(?=\n- id:)", "", yaml_text, flags=re.S)
    report(cut != yaml_text and bool(shape_problems(cut, pyproject, ROOT)), "planted fault: a hook removed from the YAML is caught")
    report(bool(shape_problems(yaml_text.replace("pass_filenames: false", "pass_filenames: true", 1), pyproject, ROOT)),
           "planted fault: a hook that passes file names is caught")
    report(bool(shape_problems(yaml_text.replace("always_run: true", "always_run: false", 1), pyproject, ROOT)),
           "planted fault: a hook that is not always run is caught")
    report(bool(shape_problems(yaml_text.replace("language: python", "language: system", 1), pyproject, ROOT)),
           "planted fault: a hook that is not `language: python` is caught")
    report(bool(shape_problems(yaml_text + "  extra: [1, 2]\n", pyproject, ROOT)), "planted fault: a value the reader does not know is refused")
    report(bool(shape_problems(yaml_text, pyproject.replace("precommit_entry:secrets", "precommit_entry_missing:secrets"), ROOT)),
           "planted fault: an entry point that names a missing module is caught")
    report(bool(shape_problems(yaml_text, pyproject.replace("precommit_entry:secrets", "precommit_entry:nothing"), ROOT)),
           "planted fault: an entry point that names a missing function is caught")
    report(bool(shape_problems(yaml_text, pyproject.replace('agentbrakes-secrets = ', '# agentbrakes-secrets = ', 1), ROOT)),
           "planted fault: a hook whose entry is not a console script is caught")
    # 2. The live run.
    for tool in ("git",):
        if shutil.which(tool) is None:
            print("skipped the live part: %s is not installed" % tool)
            return finish()
    with tempfile.TemporaryDirectory() as base:
        env = clean_env(base)
        src, out = os.path.join(base, "src"), os.path.join(base, "dist")
        copy_tree(src)
        wheel, why = build_wheel(src, out)
        if wheel is None:
            if why is not None:
                print("skipped the live part: no build backend (%s)" % why.replace("\n", " "))
                return finish()
            return finish()
        live_part(base, wheel, env)
        real_pre_commit(base, env, src)
    return finish()


def finish():
    if failures:
        print("\n✗ %d check(s) failed" % len(failures))
        return 1
    print("\n✓ all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
