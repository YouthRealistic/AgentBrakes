#!/usr/bin/env python3
"""Used by install.sh: list what the gates would run that this installer did not put there itself.

  list_unreviewed.py SOURCE_PACKAGE INSTALLED_PACKAGE SETTINGS_FILE

Prints one line per finding: a file in the installed package that the source package does not have, every
non-empty step command in the settings, and every place where a settings file that was already there is weaker
than the template (a check switched off, an exception to the secret scan). Empty output means the installer
may approve on its own.
"""
import json
import os
import sys


def listing(base):
    found = set()
    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        found.update(os.path.relpath(os.path.join(root, name), base) for name in files)
    return found


def merge(base, over):
    """The same rule as insurance_config.merge: dictionaries are merged, everything else is replaced."""
    result = dict(base)
    for key, value in over.items():
        result[key] = merge(result[key], value) if isinstance(value, dict) and isinstance(result.get(key), dict) else value
    return result


def main(argv):
    src, dest, config = argv[1:4]
    for extra in sorted(listing(dest) - listing(src)):
        print("file not from this installer: %s/insurance/%s" % (os.path.basename(os.path.dirname(os.path.abspath(dest))), extra))
    try:
        steps = json.load(open(config, encoding="utf-8")).get("steps", {})
    except Exception:
        steps = {}
        print("the settings file could not be read: %s" % config)
    for name in sorted(steps):
        command = steps[name].get("command", "") if isinstance(steps[name], dict) else ""
        if command:
            print("command of step %s: %s" % (name, command))
    try:
        template = json.load(open(os.path.join(src, "insurance.config.json"), encoding="utf-8")).get("steps", {})
    except Exception:
        template = {}
    # Everything else is compared with the template key by key. Only what can do nothing but strengthen a check is
    # let through: a step switched ON, more secret patterns, and the file the installer itself fills in.
    harmless = {("secret_scan", "extra_patterns"), ("lockfile", "node_version_file")}
    # The gates lay the settings file over the template (insurance_config.merge), so a key the file leaves out
    # gets the template's value; only what the file itself sets can be weaker.
    for name in sorted(set(template) | set(steps)):
        ours = template.get(name) if isinstance(template.get(name), dict) else {}
        theirs = merge(ours, steps[name]) if isinstance(steps.get(name), dict) else (ours if name not in steps else {})
        if ours.get("enabled") and not theirs.get("enabled"):
            print("step %s is switched off in the settings file" % name)
        for key in sorted(set(ours) | set(theirs)):
            if key in ("enabled", "command") or (name, key) in harmless:
                continue
            if theirs.get(key) != ours.get(key):
                print("%s.%s differs from the template: %s" % (name, key, json.dumps(theirs.get(key))[:200]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
