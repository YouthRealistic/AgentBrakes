#!/usr/bin/env python3
"""Custom command step: type check, linter, tests. Off by default; turn one on in the settings like this:

  "types": { "enabled": true, "command": "npx tsc --noEmit", "when_staged": "\\.(ts|tsx)$" }

  run_command_step.py STEP   (types | lint | tests)

The command runs through the shell from the root of the working copy, and only if the commit has a file
matching `when_staged`. Write `{files}` in the command to get the matching staged files substituted in.
A step that is enabled without a command is red: a silent green with no check would be a lie.
"""
import os
import re
import shlex
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import insurance_config as cfg  # noqa: E402


def inside(path, folder):
    """True if the file lies in the folder (both as the disk really has them, letter case ignored)."""
    if not folder:
        return False
    path, folder = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(folder))
    return (path + os.sep).startswith(folder.rstrip("\\/") + os.sep)


def gates_bash():
    """(full path of the bash that runs the gates, None), or (None, why it is refused). Windows only.

    The path comes from the gates (`INSURANCE_BASH`, set in common.sh from bash's own `$BASH`). The PATH is never
    searched: a folder of the repository on the PATH could offer its own `bash`. Refused: an empty value, a bare
    name or a relative path, a file that does not exist, a .bat/.cmd file (anything but a program file), and a
    file inside the working copy or the main copy of this repository."""
    given = os.environ.get("INSURANCE_BASH", "").strip()
    if not given:
        return None, "the gates did not name the bash that runs them (INSURANCE_BASH is empty)"
    if not os.path.isabs(given) or not os.path.splitdrive(given)[0]:
        return None, "the bash the gates named is not a full path (%s)" % given
    path = given if os.path.isfile(given) else given + ".exe"
    if not os.path.isfile(path):
        return None, "the bash the gates named does not exist (%s)" % given
    if any(os.path.splitext(p)[1].lower() != ".exe" for p in (path, os.path.realpath(path))):
        return None, "the bash the gates named is not a program file, and a .bat or .cmd file is never run as the shell (%s)" % given
    if any(inside(path, top) for top in (cfg.repo_top(), cfg.main_worktree())):
        return None, "the bash the gates named lies inside the repository (%s)" % given
    return path, None


def main(argv):
    name = argv[1]
    config, _ = cfg.load()
    settings = cfg.step(config, name)
    command = (settings.get("command") or "").strip()
    if not command:
        print("✗ [%s] the step is enabled but has no command." % name)
        print("  Turn the step off in the settings (steps.%s.enabled = false) or set steps.%s.command." % (name, name))
        return 1
    rx = re.compile(settings.get("when_staged") or ".")
    done = subprocess.run(["git", "diff", "--cached", "--no-renames", "--name-only", "--diff-filter=d"], capture_output=True, text=True)
    files = [f for f in done.stdout.splitlines() if rx.search(f)]
    if not files:
        print("· [%s] nothing to check: no staged file matches when_staged" % name)
        return 0
    # A staged file named like an option (`-rf`, `--config=x`) must stay a file name for the command.
    safe = [f if not f.startswith("-") else "./" + f for f in files]
    command = command.replace("{files}", " ".join(shlex.quote(f) for f in safe))
    print("→ [%s] %s" % (name, command))
    sys.stdout.flush()
    if os.name == "nt":
        # On Windows `shell=True` is cmd.exe, which reads neither quotes nor paths the way the gates do: they run
        # under bash there (Git Bash), so the command goes to the same bash, the one the gates named.
        bash, problem = gates_bash()
        if not bash:
            print("✗ [%s] the command was not run: %s." % (name, problem))
            print("  On Windows a step command runs under the bash that runs the gates. Commit from Git Bash; if this")
            print("  is Git Bash, reinstall the gates (install.sh).")
            return 1
        code = subprocess.run([bash, "-c", command], cwd=cfg.repo_top() or None).returncode
    else:
        code = subprocess.run(command, shell=True, cwd=cfg.repo_top() or None).returncode
    if code != 0:
        print("✗ [%s] the command exited with code %d: fix it before committing." % (name, code))
        return 1
    print("✓ [%s] command passed" % name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
