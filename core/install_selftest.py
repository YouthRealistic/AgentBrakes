#!/usr/bin/env python3
"""Self-test of the installer (core/install.sh), in a temporary repository.

  python3 install_selftest.py

Plants a clean repository and runs the installer, then checks that:
  - AgentBrakess are installed (commit gates, agent guard, settings file);
  - NOT ONE file beyond AgentBrakes lands in the repository: no other part folder, no session documents,
    no settings section of another part, no session-start hook in the printed settings fragment;
  - a second run is safe and still installs nothing beyond AgentBrakes.
Each check prints a check mark or a cross; the exit code is 1 if any cross appears. Standard library only.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

# UTF-8 everywhere: this script prints check marks and reads the installer's output. On Windows the default is the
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
# The bash that is first on the PATH (on Windows a bare "bash" could resolve to another one in the system folder).
BASH = shutil.which("bash") or "bash"
OWN_PARTS = ("insurance", "agent-guard")  # the only folders this installer may put under .agent-brakes
failures = []


def report(ok, name, detail=""):
    print(("✓ " if ok else "✗ ") + name)
    if not ok:
        failures.append(name)
        if detail:
            print("    " + detail.strip().replace("\n", "\n    ")[-600:])


def all_files(root):
    found = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        found += [os.path.relpath(os.path.join(folder, f), root) for f in files]
    return sorted(found)


def main():
    installer = os.path.join(HERE, "install.sh")
    with tempfile.TemporaryDirectory() as base:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "AGENT_CORE_PYTHON"}
        config = os.path.join(base, "gitconfig")
        with open(config, "w") as handle:
            handle.write("[user]\n\tname = selftest\n\temail = selftest@example.com\n")
        env["GIT_CONFIG_GLOBAL"] = config
        repo = os.path.join(base, "repo")
        os.makedirs(repo)
        subprocess.run(["git", "init", "-q", repo], env=env, capture_output=True)
        done = subprocess.run([BASH, installer, repo, "--approve"], capture_output=True, text=True, env=env)
        out = done.stdout + done.stderr
        report(done.returncode == 0, "the installer succeeds in a clean repository", out)
        wanted = (".agent-brakes/insurance/gates/pre-commit.sh", ".agent-brakes/agent-guard/agent_guard.py", "insurance.config.json")
        report(all(os.path.isfile(os.path.join(repo, w)) for w in wanted), "the commit gates, the agent guard and the settings file are installed", out)

        def other_leak():
            files = all_files(repo)
            leaked = [f for f in files if f.startswith(".agent-brakes/")
                      and not any(f.startswith(".agent-brakes/" + p + "/") for p in OWN_PARTS)]
            leaked += [f for f in files if f.startswith("docs/")]
            with open(os.path.join(repo, "insurance.config.json"), encoding="utf-8") as handle:
                sections = json.load(handle)
            with open(os.path.join(HERE, "insurance", "insurance.config.json"), encoding="utf-8") as handle:
                template = json.load(handle)
            leaked += ["settings section " + s for s in sections if s not in template]
            return leaked

        leak = other_leak()
        report(not leak, "planted check: the installer lays down no file or setting beyond AgentBrakes", ", ".join(leak))
        report("SessionStart" not in out and "session_start_hook" not in out,
               "the printed agent settings hook only the guard, no other hook", out)
        again = subprocess.run([BASH, installer, repo, "--approve"], capture_output=True, text=True, env=env)
        report(again.returncode == 0 and not other_leak(), "a second run is safe and still installs nothing beyond AgentBrakes", again.stdout + again.stderr)
        # The installed packages must be committable under their own gates (the quickstart does exactly this).
        run = lambda *a: subprocess.run(list(a), cwd=repo, capture_output=True, text=True, env=env)
        run("git", "add", ".agent-brakes", "insurance.config.json")
        done = run("git", "commit", "-q", "-m", "chore(setup): add agent-core")
        report(done.returncode == 0, "the installed packages pass their own gates when committed", done.stdout + done.stderr)
        # ...and a file with a key-shaped string inside the package folder is still caught (only named sample files are exempt).
        os.makedirs(os.path.join(repo, ".agent-brakes", "extra"))
        with open(os.path.join(repo, ".agent-brakes", "extra", "leak.txt"), "w") as handle:
            handle.write("key = " + "AK" + "IA" + "Q7M2XK9PLD4HW8RT" + "\n")
        run("git", "add", ".agent-brakes/extra/leak.txt")
        done = run("git", "commit", "-q", "-m", "chore(setup): add a file")
        report(done.returncode != 0 and "SEC-AWS-ACCESS-KEY" in done.stdout + done.stderr,
               "a file with a fake key inside the package folder, outside the named sample files, is stopped", done.stdout + done.stderr)
        # The agent settings follow the version of Claude Code: onFailure needs 2.1.295, PreSkillShellCommand 2.1.332.
        for version, skill, on_failure in (("2.1.333", True, True), ("2.1.300", False, True), ("2.1.200", False, False),
                                           ("", True, True)):
            repo_v = os.path.join(base, "repo-v" + (version or "unknown"))
            os.makedirs(repo_v)
            subprocess.run(["git", "init", "-q", repo_v], env=env, capture_output=True)
            done = subprocess.run([BASH, installer, repo_v, "--approve", "--create-agent-settings"], capture_output=True,
                                  text=True, env=dict(env, AGENT_CORE_CLAUDE_VERSION=version))
            try:
                with open(os.path.join(repo_v, ".claude", "settings.json"), encoding="utf-8") as handle:
                    hooks = json.load(handle)["hooks"]
            except (OSError, ValueError, KeyError):
                hooks = {}
            handlers = [h for entries in hooks.values() for entry in entries for h in entry["hooks"]]
            ok = (("PreSkillShellCommand" in hooks) == skill and bool(handlers)
                  and all((h.get("onFailure") == "block") == on_failure for h in handlers))
            report(ok, "Claude Code %s: the skill-command hook is %s, onFailure is %s" % (
                version or "of unknown version", "in" if skill else "left out", "set" if on_failure else "left out"),
                done.stdout + done.stderr + json.dumps(hooks))
        # An existing agent settings file: without --create-agent-settings it is left byte for byte and the fragment is
        # printed; with it, the guard hooks are added, the other tool's hook stays, the old bytes are kept inside .git,
        # a second run adds nothing, and --uninstall gives the old bytes back.
        repo_s = os.path.join(base, "repo-settings")
        os.makedirs(os.path.join(repo_s, ".claude"))
        subprocess.run(["git", "init", "-q", repo_s], env=env, capture_output=True)
        theirs = '{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-guard"}]}]}}\n'
        settings_s = os.path.join(repo_s, ".claude", "settings.json")
        with open(settings_s, "w", encoding="utf-8") as handle:
            handle.write(theirs)
        done = subprocess.run([BASH, installer, repo_s, "--approve"], capture_output=True, text=True, env=env)
        with open(settings_s, encoding="utf-8") as handle:
            after = handle.read()
        report(after == theirs and "was NOT changed" in done.stdout + done.stderr and "PreSkillShellCommand" in done.stdout,
               "without --create-agent-settings an existing .claude/settings.json is left byte for byte; the fragment is printed",
               done.stdout + done.stderr)
        done = subprocess.run([BASH, installer, repo_s, "--approve", "--create-agent-settings"], capture_output=True,
                              text=True, env=env)
        merged = json.load(open(settings_s, encoding="utf-8"))
        commands = [h["command"] for e in merged["hooks"]["PreToolUse"] for h in e["hooks"]]
        backup = os.path.join(repo_s, ".git", "agent-core-settings.before-install.json")
        report(done.returncode == 0 and "other-guard" in commands and any("agent_guard.py" in c for c in commands)
               and os.path.isfile(backup) and open(backup, encoding="utf-8").read() == theirs,
               "with --create-agent-settings the guard hooks are added to an existing settings file, the other hook stays, "
               "and the old bytes are kept inside .git", done.stdout + done.stderr + json.dumps(merged))
        subprocess.run([BASH, installer, repo_s, "--approve", "--create-agent-settings"], capture_output=True, text=True, env=env)
        again = json.load(open(settings_s, encoding="utf-8"))
        report(again == merged, "a second run adds no second copy of the guard hooks", json.dumps(again))
        done = subprocess.run([BASH, installer, repo_s, "--uninstall"], capture_output=True, text=True, env=env)
        report(open(settings_s, encoding="utf-8").read() == theirs and not os.path.exists(backup),
               "--uninstall gives the settings file back byte for byte", done.stdout + done.stderr)
        with open(settings_s, "w", encoding="utf-8") as handle:
            handle.write('{"disableAllHooks": true}\n')
        done = subprocess.run([BASH, installer, repo_s, "--approve", "--create-agent-settings"], capture_output=True,
                              text=True, env=env)
        report("disableAllHooks" in done.stdout and "guard is OFF" in done.stdout,
               "planted fault: settings that switch all hooks off get a loud warning", done.stdout + done.stderr)
        # A settings file that is not plain JSON is never touched, even with --create-agent-settings.
        odd = '{\n  // a comment\n  "hooks": {}\n}\n'
        with open(settings_s, "w", encoding="utf-8") as handle:
            handle.write(odd)
        done = subprocess.run([BASH, installer, repo_s, "--approve", "--create-agent-settings"], capture_output=True,
                              text=True, env=env)
        report(open(settings_s, encoding="utf-8").read() == odd and "NOT changed" in done.stdout and "PreToolUse" in done.stdout,
               "planted fault: a settings file that is not plain JSON is left as it is and the fragment is printed",
               done.stdout + done.stderr)
        # --python: the hook names an interpreter by its full path; the installer finds its own hook again whatever
        # the path is (a second run changes only the interpreter, --uninstall takes the hook out).
        explicit = sys.executable.replace("\\", "/")
        repo_y = os.path.join(base, "repo-python")
        os.makedirs(os.path.join(repo_y, ".claude"))
        subprocess.run(["git", "init", "-q", repo_y], env=env, capture_output=True)
        settings_y = os.path.join(repo_y, ".claude", "settings.json")
        with open(settings_y, "w", encoding="utf-8") as handle:
            handle.write(theirs)

        def guard_commands():
            with open(settings_y, encoding="utf-8") as handle:
                hooks = json.load(handle).get("hooks", {})
            return [h["command"] for entries in hooks.values() for e in entries for h in e["hooks"] if "agent_guard.py" in h["command"]]

        named = bool(re.fullmatch(r"(python|pypy)[\d.]*(\.exe)?", os.path.basename(explicit).lower()))
        if not named:
            print("· skipped: --python checks (this interpreter's file name does not read as Python: %s)" % explicit)
        else:
            done = subprocess.run([BASH, installer, repo_y, "--approve", "--create-agent-settings", "--python", explicit],
                                  capture_output=True, text=True, env=env)
            first = guard_commands()
            quoted = '"%s"' % explicit if " " in explicit else explicit
            report(done.returncode == 0 and first and all(c.startswith(quoted + " ") for c in first),
                   "--python writes the full path of the interpreter into the hook command", done.stdout + done.stderr + json.dumps(first))
            import install_settings
            report(all(install_settings.is_our_hook({"command": c}) for c in first)
                   and not re.match(r'^(python3?|py -3)(\.exe)? "', first[0] if first else ""),
                   "planted fault: the old pattern (python3, python, py -3 only) does not know a hook with a full path, "
                   "the new one does", json.dumps(first))
            report(not install_settings.is_our_hook({"command": 'other-tool --wrap "$CLAUDE_PROJECT_DIR/.agent-brakes/agent-guard/agent_guard.py"'})
                   and not install_settings.is_our_hook({"command": '/opt/tools/runner "$CLAUDE_PROJECT_DIR/.agent-brakes/agent-guard/agent_guard.py"'}),
                   "a hook of another tool that only mentions the guard file is not taken for the guard's own")
            done = subprocess.run([BASH, installer, repo_y, "--approve", "--create-agent-settings"], capture_output=True,
                                  text=True, env=env)
            second = guard_commands()
            report(len(second) == len(first) and second and not any(c.startswith(quoted + " ") for c in second),
                   "a second run without --python changes the interpreter of the same hooks and adds no second copy",
                   done.stdout + done.stderr + json.dumps(second))
            subprocess.run([BASH, installer, repo_y, "--approve", "--create-agent-settings"], capture_output=True, text=True,
                           env=dict(env, AGENT_CORE_PYTHON=explicit))
            report(guard_commands() == first, "AGENT_CORE_PYTHON names the interpreter like --python", json.dumps(guard_commands()))
            done = subprocess.run([BASH, installer, repo_y, "--uninstall"], capture_output=True, text=True, env=env)
            report(open(settings_y, encoding="utf-8").read() == theirs,
                   "--uninstall takes out a hook with a full path and gives the settings file back", done.stdout + done.stderr)
        for bad, why in (("python3", "FULL path"), (os.path.join(base, "no-such", "python3"), "does not start"),
                         ("/bin/sh", "file name must be")):
            done = subprocess.run([BASH, installer, repo_y, "--approve", "--python", bad], capture_output=True, text=True, env=env)
            report(done.returncode == 2 and why in done.stderr and not os.path.exists(os.path.join(repo_y, ".agent-brakes")),
                   "planted fault: --python is refused before anything is installed (%s)" % why,
                   done.stdout + done.stderr)
        # --protect names the folders without editing the settings file by hand, and the result is approved.
        repo_p = os.path.join(base, "repo-protect")
        subprocess.run(["git", "init", "-q", repo_p], env=env, capture_output=True)
        done = subprocess.run([BASH, installer, repo_p, "--approve", "--protect", "src,docs/"], capture_output=True,
                              text=True, env=env)
        config_p = json.load(open(os.path.join(repo_p, "insurance.config.json"), encoding="utf-8"))
        event = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "rm -rf docs"},
                            "cwd": repo_p})
        answer = subprocess.run([sys.executable, os.path.join(repo_p, ".agent-brakes", "agent-guard", "agent_guard.py")],
                                input=event, capture_output=True, text=True, cwd=repo_p,
                                env=dict(env, CLAUDE_PROJECT_DIR=repo_p)).stdout
        report(done.returncode == 0 and config_p.get("agent_guard", {}).get("protected_paths") == ["src", "docs"]
               and "NOT approved" not in done.stdout and '"deny"' in answer,
               "--protect src,docs/ sets the protected folders, the file is approved, and the guard stops rm -rf docs",
               done.stdout + done.stderr + answer)
        report("Approve the gates YOURSELF" not in done.stdout, "an approved install does not ask to approve again", done.stdout)
        repo_n = os.path.join(base, "repo-no-terminal")
        subprocess.run(["git", "init", "-q", repo_n], env=env, capture_output=True)
        done = subprocess.run([BASH, installer, repo_n, "--protect", "src"], capture_output=True, text=True, env=env,
                              stdin=subprocess.DEVNULL)
        report("Approve the gates YOURSELF" in done.stdout and "insurance.trusted" in done.stdout,
               "run without a terminal (as an agent runs it), the last steps say the owner must approve, with the line",
               done.stdout + done.stderr)
        done = subprocess.run([BASH, installer, repo_p, "--approve", "--protect", "../outside"], capture_output=True,
                              text=True, env=env)
        report(done.returncode == 2 and "not a folder inside the repository" in done.stderr,
               "planted fault: --protect refuses a folder outside the repository", done.stdout + done.stderr)
        # --dry-run writes nothing: not a file in the tree, not a hook, not a git setting.
        repo_d = os.path.join(base, "repo-dry")
        os.makedirs(os.path.join(repo_d, ".claude"))
        subprocess.run(["git", "init", "-q", repo_d], env=env, capture_output=True)
        with open(os.path.join(repo_d, ".claude", "settings.json"), "w", encoding="utf-8") as handle:
            handle.write(theirs)
        foreign = "#!/bin/sh\necho their own hook\n"
        with open(os.path.join(repo_d, ".git", "hooks", "pre-commit"), "w") as handle:
            handle.write(foreign)

        def snapshot(root):
            files = {}
            for folder, _, names in os.walk(root):
                for name in names:
                    path = os.path.join(folder, name)
                    with open(path, "rb") as handle:
                        files[os.path.relpath(path, root)] = handle.read()
            return files
        before = snapshot(repo_d)
        done = subprocess.run([BASH, installer, repo_d, "--dry-run", "--approve", "--create-agent-settings"],
                              capture_output=True, text=True, env=env)
        out = done.stdout + done.stderr
        report(done.returncode == 0 and snapshot(repo_d) == before and "Dry run" in out and "before-insurance" in out
               and "PreToolUse" in out, "--dry-run says what would change and writes nothing (tree, hooks, git config)", out)
        # --uninstall takes out what the installer put in, gives the foreign hook back, keeps everything in one folder.
        done = subprocess.run([BASH, installer, repo_d, "--approve"], capture_output=True, text=True, env=env)
        installed = done.returncode == 0 and os.path.isdir(os.path.join(repo_d, ".agent-brakes"))
        done = subprocess.run([BASH, installer, repo_d, "--uninstall"], capture_output=True, text=True, env=env)
        out = done.stdout + done.stderr
        hook_path = os.path.join(repo_d, ".git", "hooks", "pre-commit")
        hook_back = os.path.isfile(hook_path) and open(hook_path).read() == foreign
        with open(os.path.join(repo_d, ".claude", "settings.json"), encoding="utf-8") as handle:
            settings_kept = handle.read() == theirs
        trusted = subprocess.run(["git", "-C", repo_d, "config", "--local", "--get-all", "insurance.trusted"],
                                 capture_output=True, text=True, env=env).stdout.strip()
        kept = [d for d in os.listdir(os.path.join(repo_d, ".git")) if d.startswith("agent-core-uninstalled-")]
        report(installed and done.returncode == 0 and hook_back and settings_kept and not trusted and kept
               and not os.path.exists(os.path.join(repo_d, ".agent-brakes"))
               and not os.path.exists(os.path.join(repo_d, ".git", "hooks", "commit-msg"))
               and not os.path.exists(os.path.join(repo_d, "insurance.config.json"))
               and os.path.isfile(os.path.join(repo_d, ".git", kept[0], ".agent-brakes", "agent-guard", "agent_guard.py")),
               "--uninstall takes out the packages, hooks and approvals, gives the foreign hook back, leaves the agent "
               "settings alone and keeps what it took in .git/agent-core-uninstalled-*", out)
        # After that, an ordinary commit goes through with the foreign hook only.
        with open(os.path.join(repo_d, "a.txt"), "w") as handle:
            handle.write("a\n")
        subprocess.run(["git", "-C", repo_d, "add", "a.txt"], env=env, capture_output=True)
        done = subprocess.run(["git", "-C", repo_d, "commit", "-q", "-m", "after uninstall"], capture_output=True,
                              text=True, env=env)
        report(done.returncode == 0, "after --uninstall an ordinary commit goes through", done.stdout + done.stderr)
        if os.name != "nt":
            # The version is really read from `claude --version` (a stand-in program first on the PATH).
            fake = os.path.join(base, "fakebin")
            os.makedirs(fake)
            with open(os.path.join(fake, "claude"), "w") as handle:
                handle.write("#!/bin/sh\necho '2.1.250 (Claude Code)'\n")
            os.chmod(os.path.join(fake, "claude"), 0o755)
            repo_f = os.path.join(base, "repo-fake")
            os.makedirs(repo_f)
            subprocess.run(["git", "init", "-q", repo_f], env=env, capture_output=True)
            fake_env = {k: v for k, v in env.items() if k != "AGENT_CORE_CLAUDE_VERSION"}
            fake_env["PATH"] = fake + os.pathsep + env.get("PATH", "")
            done = subprocess.run([BASH, installer, repo_f, "--approve"], capture_output=True, text=True, env=fake_env)
            report("Claude Code 2.1.250 is older than 2.1.295" in done.stdout + done.stderr,
                   "the installer reads the version from claude --version", done.stdout + done.stderr)
        # An install made before 1.3.0 lives in the old folder. It is refreshed there (no second folder appears), its
        # agent hook names the old folder, its gates still stop a commit, the guard still protects the folder, and
        # --uninstall takes it out.
        old = ".agent-" + "core"
        repo_o = os.path.join(base, "repo-old")
        os.makedirs(os.path.join(repo_o, old, "insurance"))
        subprocess.run(["git", "init", "-q", repo_o], env=env, capture_output=True)
        done = subprocess.run([BASH, installer, repo_o, "--approve", "--create-agent-settings"], capture_output=True, text=True, env=env)
        out = done.stdout + done.stderr
        inside = lambda *parts: os.path.join(repo_o, *parts)
        report(done.returncode == 0 and os.path.isfile(inside(old, "agent-guard", "agent_guard.py"))
               and os.path.isfile(inside(old, "insurance", "gates", "pre-commit.sh")) and not os.path.exists(inside(".agent-brakes")),
               "an install made before 1.3.0 is refreshed in its old folder; no second folder appears", out)
        settings_text = open(inside(".claude", "settings.json"), encoding="utf-8").read() if os.path.isfile(inside(".claude", "settings.json")) else ""
        report("/%s/agent-guard/agent_guard.py" % old in settings_text and ".agent-brakes" not in settings_text,
               "its agent hook names the old folder, not the new one", settings_text)
        report("before 1.3.0" in out and "git add %s " % old in out, "the installer says that the folder is the old one and names it in the next steps", out)
        with open(inside("leak.txt"), "w") as handle:
            handle.write("key = " + "AK" + "IA" + "Q7M2XK9PLD4HW8RT" + "\n")
        subprocess.run(["git", "add", "leak.txt"], cwd=repo_o, capture_output=True, env=env)
        done = subprocess.run(["git", "commit", "-q", "-m", "chore(setup): add a file"], cwd=repo_o, capture_output=True, text=True, env=env)
        report(done.returncode != 0 and "secret_scan" in done.stdout + done.stderr,
               "planted fault: the gates in the old folder stop a commit with a key-shaped string", done.stdout + done.stderr)
        for folder in (old, ".agent-brakes"):
            event = {"tool_name": "Bash", "tool_input": {"command": "rm -rf %s" % folder}, "cwd": repo_o}
            done = subprocess.run([sys.executable, inside(old, "agent-guard", "agent_guard.py")], input=json.dumps(event),
                                  capture_output=True, text=True, env=dict(env, CLAUDE_PROJECT_DIR=repo_o))
            report("AG-SELF-AGENT-CORE" in done.stdout + done.stderr,
                   "planted fault: the guard started from the old folder refuses `rm -rf %s`" % folder, done.stdout + done.stderr)
        done = subprocess.run([BASH, installer, repo_o, "--uninstall"], capture_output=True, text=True, env=env)
        left = open(inside(".claude", "settings.json"), encoding="utf-8").read() if os.path.isfile(inside(".claude", "settings.json")) else ""
        report(done.returncode == 0 and not os.path.exists(inside(old)) and "agent_guard.py" not in left,
               "--uninstall takes the old folder and its agent hook out", done.stdout + done.stderr + left)
    print()
    if failures:
        print("✗ %d check(s) failed" % len(failures))
        return 1
    print("✓ all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
