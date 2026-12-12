"""Console-script entries of the three name-and-content checks, for the `pre-commit` framework (pre-commit.com).

The package installs three commands that `.pre-commit-hooks.yaml` names as hook entries:
  agentbrakes-secrets          secret_scan.py       keys, tokens and passwords in the staged files
  agentbrakes-sensitive-files  sensitive_files.py   private files committed by their name
  agentbrakes-test-shortcuts   test_shortcuts.py    tests switched off the cheap way
Each runs the packaged check exactly as the commit gate runs it: it reads the git index, takes its settings from
`insurance.config.json` in the root of the repository (or from the file in INSURANCE_CONFIG; with neither, the defaults
of the package apply) and prints what the gate prints. The exit code is the one of the check. The commands start from the
root of the repository, whatever folder they were called from, because the checks read the index relative to it.
Standard library only.
"""
import importlib
import os
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))


def to_repository_root():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_DIR")}
    done = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, env=env)
    top = done.stdout.strip() if done.returncode == 0 else ""
    if top and os.path.isdir(top):
        os.chdir(top)


def load(module):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    return importlib.import_module(module)


def secrets():
    to_repository_root()
    return load("secret_scan").main(["secret_scan.py"] + sys.argv[1:])


def sensitive():
    to_repository_root()
    return load("sensitive_files").main()


def shortcuts():
    to_repository_root()
    return load("test_shortcuts").main()
