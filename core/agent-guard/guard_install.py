#!/usr/bin/env python3
"""`agentbrakes install`: put the commit gates and the agent guard into the repository you are in, from the package.

  uvx agentbrakes install [options]            the same options as `bash core/install.sh` (see below)
  uvx agentbrakes uninstall [options]          the same as `install --uninstall`: nothing is deleted for good

The installer is the shell script `core/install.sh`; this module does not repeat its logic. It lays the files the
script needs out in a temporary folder shaped like `core/` (the agent guard from this package, the rest from the
`_open` folder the wheel carries), runs `bash install.sh` there against your repository with the terminal attached
(so its questions reach you), and removes the temporary folder. From a clone, where `core/install.sh` is next to
this folder, the script runs in place and nothing is copied.

Approval of the gates stays your own act: this command never passes `--approve` for you. Standard library only.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OPEN_FOLDER = "_open"  # in the wheel: install.sh, install_settings.py and insurance/, next to the guard modules
INSTALLER_FILES = ("install.sh", "install_settings.py")
VALUE_OPTIONS = ("--protect", "--python")  # options of install.sh that take the next word as their value

USAGE = """usage: agentbrakes install [repository] [--create-agent-settings] [--protect src,docs] [--approve]
                           [--python /full/path/to/python3] [--dry-run] [--uninstall]
       agentbrakes uninstall [repository]

Installs the commit gates and the agent guard into a git repository (the one you are in, unless you name another).
These are the options of the installer script core/install.sh, passed on as they are:
  --dry-run                 show what would change, change nothing
  --create-agent-settings   create or extend .claude/settings.json with the guard hooks
  --protect src,docs        folders the agent must never delete
  --python /full/path       the interpreter the agent hook starts
  --approve                 approve the gates without a terminal (your own CI; otherwise you are asked)
  --uninstall               take it out again (the files are moved aside, nothing is deleted)
Run it in a terminal: the installer asks you to approve the gates, and an agent must not do that for you."""


def fail(text):
    print("agentbrakes install: " + text, file=sys.stderr)
    return 2


def find_source():
    """(folder shaped like core/, whether it is a throw-away copy to build). A clone is used in place."""
    parent = os.path.dirname(HERE)
    if (os.path.basename(HERE) == "agent-guard" and os.path.isfile(os.path.join(parent, "install.sh"))
            and os.path.isdir(os.path.join(parent, "insurance"))):
        return parent, False
    packed = os.path.join(HERE, OPEN_FOLDER)
    if all(os.path.isfile(os.path.join(packed, name)) for name in INSTALLER_FILES) \
            and os.path.isdir(os.path.join(packed, "insurance")):
        return packed, True
    return None, False


def lay_out(packed, root):
    """Make root/ look like core/: the installer script, the Insurance package and the agent guard."""
    for name in INSTALLER_FILES:
        shutil.copyfile(os.path.join(packed, name), os.path.join(root, name))
    junk = shutil.ignore_patterns("__pycache__", "*.pyc")
    shutil.copytree(os.path.join(packed, "insurance"), os.path.join(root, "insurance"), ignore=junk)
    shutil.copytree(HERE, os.path.join(root, "agent-guard"), ignore=shutil.ignore_patterns("__pycache__", "*.pyc", OPEN_FOLDER))


def target_of(args):
    """The repository word the installer will read: its last word that is not an option or an option's value."""
    target = None
    skip = False
    for word in args:
        if skip:
            skip = False
        elif word in VALUE_OPTIONS:
            skip = True
        elif not word.startswith("--"):
            target = word
    return target


def main(args):
    args = list(args)
    if "-h" in args or "--help" in args:
        print(USAGE)
        return 0
    if shutil.which("bash") is None:
        return fail("bash was not found on the PATH; the installer is a bash script (on Windows install Git for Windows, "
                    "which brings bash)")
    if shutil.which("git") is None:
        return fail("git was not found on the PATH")
    if target_of(args) is None:
        top = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
        if top.returncode != 0:
            return fail("this folder is not inside a git repository: go into your repository, or run `git init` here first")
        args.append(top.stdout.strip())
    source, copy = find_source()
    if source is None:
        return fail("the installer files are not in this copy of the package (reinstall agentbrakes)")
    scratch = tempfile.mkdtemp(prefix="agentbrakes-install-") if copy else None
    try:
        if copy:
            source = os.path.join(scratch, "core")
            os.mkdir(source)
            lay_out(os.path.join(HERE, OPEN_FOLDER), source)
        try:
            code = subprocess.call(["bash", os.path.join(source, "install.sh")] + args)  # terminal attached, as it is
        except KeyboardInterrupt:
            code = 130
        if copy and code in (0, 3) and not {"--dry-run", "--uninstall"} & set(args):
            print("· the hint above to run try.sh points into a temporary folder that is gone now; try.sh is in the "
                  "repository under core/")
        return code
    except OSError as exc:
        return fail("could not run the installer: %s" % exc)
    finally:
        if scratch:
            shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
