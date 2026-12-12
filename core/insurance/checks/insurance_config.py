#!/usr/bin/env python3
"""Reads the settings of the Insurance package. Standard library only.

Where settings come from (first one found):
  1. the file named in the INSURANCE_CONFIG environment variable;
  2. `insurance.config.json` in the root of the working copy where the commit happens;
  3. the same file in the main working copy (a branch worktree may not have its own);
  4. nothing found: only the defaults from the template in the package folder.
The project file is laid over the template: dictionaries are merged, everything else is replaced.

Command line (used by the package shell scripts):
  insurance_config.py get steps.file_size.max_lines   one value (a list prints one item per line)
  insurance_config.py enabled-steps                   names of enabled steps, one per line
  insurance_config.py where                           which settings file is being read
"""
import json
import os
import subprocess
import sys

sys.dont_write_bytecode = True
PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE = os.path.join(PACKAGE, "insurance.config.json")


def git(*args):
    """Output of git without GIT_* variables (a hook inherits them, but we need the answer for the current folder)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    done = subprocess.run(["git"] + list(args), capture_output=True, text=True, env=env)
    return done.stdout.strip() if done.returncode == 0 else ""


def repo_top():
    return git("rev-parse", "--show-toplevel")


def main_worktree():
    common = git("rev-parse", "--path-format=absolute", "--git-common-dir")
    return os.path.dirname(common) if common else ""


def project_config_path():
    candidates = [os.environ.get("INSURANCE_CONFIG", "")]
    for base in (repo_top(), main_worktree()):
        if base:
            candidates.append(os.path.join(base, "insurance.config.json"))
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return ""


def merge(base, over):
    result = dict(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = merge(result[key], value)
        else:
            result[key] = value
    return result


def load():
    """Returns (settings, project file path or empty string). Broken JSON exits with code 2."""
    with open(TEMPLATE, encoding="utf-8") as handle:
        config = json.load(handle)
    path = project_config_path()
    if path:
        try:
            with open(path, encoding="utf-8") as handle:
                config = merge(config, json.load(handle))
        except ValueError as error:
            print("✗ [settings] %s is not valid JSON: %s" % (path, error), file=sys.stderr)
            print("  Fix the file or restore the template: %s" % TEMPLATE, file=sys.stderr)
            raise SystemExit(2)
    return config, path


def step(config, name):
    return config.get("steps", {}).get(name, {})


STEP_ORDER = ["disk_space", "sensitive_files", "secret_scan", "lockfile", "file_size", "test_shortcuts", "commit_message", "types", "lint", "tests"]


def main(argv):
    config, path = load()
    command = argv[1] if len(argv) > 1 else ""
    if command == "where":
        print(path or "(no project file: using defaults)")
    elif command == "enabled-steps":
        for name in STEP_ORDER:
            if step(config, name).get("enabled"):
                print(name)
    elif command == "get" and len(argv) > 2:
        value = config
        for part in argv[2].split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, bool):
            print("true" if value else "false")
        elif isinstance(value, list):
            for item in value:
                print(item)
        elif value is not None:
            print(value)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
