#!/usr/bin/env python3
"""Used by install.sh: the two settings files the installer may change, changed carefully.

  install_settings.py protect CONFIG TEMPLATE "src,docs"   add folders to agent_guard.protected_paths in CONFIG
                                                         (CONFIG is made from TEMPLATE when it does not exist)
  install_settings.py merge SETTINGS FRAGMENT_FILE BACKUP        add the guard hooks to an existing .claude/settings.json
  install_settings.py unmerge SETTINGS KEEP_FOLDER BACKUP         take the guard hooks out again (--uninstall)

Nothing is lost: before SETTINGS is changed the first time, its exact bytes are kept in BACKUP (the installer puts it
inside .git, so it is never committed), and unmerge puts those bytes back when nothing else was changed since.
A file that is not plain JSON is never touched: the caller prints the fragment to merge by hand.
Exit codes: 0 done, 1 nothing to do (already there / not there), 2 refused (the message says why).
"""
import json
import os
import re
import shutil
import sys
import tempfile

OURS = "agent_guard.py"
# The exact command the installer writes: an interpreter, then the guard inside the project. The interpreter is a
# name that starts here (python3, python, py -3) or a full path given with --python, in quotes when it holds a space;
# its file name reads as Python, so a hook of another tool that only mentions the guard file is not taken for ours.
PYTHON_NAME = r'(?:python|pypy)[\d.]*(?:\.exe)?'
OUR_COMMAND = re.compile(r'^(?:(?:[^\s"\']*[/\\])?%s|"[^"]*[/\\]%s"|py(?:\.exe)? -3) '
                         r'"\$CLAUDE_PROJECT_DIR/\.agent-(?:brakes|core)/agent-guard/agent_guard\.py"$' % (PYTHON_NAME, PYTHON_NAME), re.I)


def read_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path, data):
    if os.path.islink(path):
        raise OSError("%s is a symbolic link: not rewritten" % path)
    handle_number, temporary = tempfile.mkstemp(prefix=".agentbrakes-", dir=os.path.dirname(path) or ".")
    try:
        with os.fdopen(handle_number, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")
        read_json(temporary)  # it must read back before it replaces anything
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)


def is_our_hook(hook):
    return isinstance(hook, dict) and bool(OUR_COMMAND.match(str(hook.get("command", ""))))


def is_ours(entry):
    return isinstance(entry, dict) and any(is_our_hook(h) for h in entry.get("hooks", []) if isinstance(entry.get("hooks"), list))


def without_ours(entries):
    """The entries with the guard's hook objects taken out; an entry left with no hook goes too."""
    kept = []
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("hooks"), list) and any(is_our_hook(h) for h in entry["hooks"]):
            entry = dict(entry, hooks=[h for h in entry["hooks"] if not is_our_hook(h)])
            if not entry["hooks"]:
                continue
        kept.append(entry)
    return kept


def protect(config, template, names):
    folders = []
    for name in names.split(","):
        name = name.strip().replace("\\", "/").rstrip("/")
        while name.startswith("./"):
            name = name[2:]
        if not name:
            continue
        if name in (".", "..") or name.startswith("../") or "/../" in name:
            print("✗ --protect: %r is not a folder inside the repository" % name, file=sys.stderr)
            return 2
        folders.append(name)
    if not folders:
        print("✗ --protect: no folder named (example: --protect src,docs)", file=sys.stderr)
        return 2
    source = config if os.path.exists(config) else template
    try:
        data = read_json(source)
    except (OSError, ValueError) as error:
        print("✗ --protect: %s is not plain JSON (%s); add the folders by hand" % (source, error), file=sys.stderr)
        return 2
    section = data.setdefault("agent_guard", {})
    if not isinstance(section, dict):
        print("✗ --protect: the agent_guard section of %s is not an object; add the folders by hand" % source,
              file=sys.stderr)
        return 2
    current = section.get("protected_paths") or []
    added = [f for f in folders if f not in current]
    if not added and os.path.exists(config):
        print("· protected folders already set: %s" % ", ".join(current))
        return 1
    section["protected_paths"] = list(current) + added
    write_json(config, data)
    print("✓ protected folders (the agent may not delete them): %s" % ", ".join(section["protected_paths"]))
    return 0


def warn_if_hooks_off(settings, data):
    if isinstance(data, dict) and data.get("disableAllHooks"):
        print("⚠ %s sets \"disableAllHooks\": Claude Code runs NO hooks, so the guard is OFF until you remove that line"
              % settings)


def merge(settings, fragment_file, backup):
    try:
        data = read_json(settings)
        fragment = read_json(fragment_file)["hooks"]
    except (OSError, ValueError) as error:
        print("· %s is not plain JSON (%s), so it was NOT changed." % (settings, error))
        return 2
    if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict):
        print("· %s has a shape this installer does not know, so it was NOT changed." % settings)
        return 2
    hooks = data.setdefault("hooks", {})
    changed = False
    for event, entries in fragment.items():
        have = hooks.setdefault(event, [])
        if not isinstance(have, list):
            print("· %s: \"hooks.%s\" is not a list, so the file was NOT changed." % (settings, event))
            return 2
        if any(is_ours(e) for e in have):
            # Already registered. Only the interpreter may differ (the installer was run again with another
            # --python): the command of the guard's own hooks is brought in line, nothing else is touched.
            wanted = next((h["command"] for e in entries for h in e.get("hooks", []) if is_our_hook(h)), None)
            for entry in have:
                for hook in (entry.get("hooks", []) if is_ours(entry) else []):
                    if wanted and is_our_hook(hook) and hook["command"] != wanted:
                        hook["command"] = wanted
                        changed = True
            continue
        have.extend(entries)
        changed = True
    if not changed:
        print("· %s already registers the guard: left as it is" % settings)
        warn_if_hooks_off(settings, data)
        return 1
    if not os.path.exists(backup):
        shutil.copy2(settings, backup)
    write_json(settings, data)
    print("✓ guard hooks added to %s; your other settings and hooks are kept" % settings)
    print("  (the file as it was before: %s)" % backup)
    warn_if_hooks_off(settings, data)
    return 0


def unmerge(settings, keep, backup):
    if not os.path.exists(settings):
        return 1
    try:
        data = read_json(settings)
    except (OSError, ValueError):
        print("· %s is not plain JSON: NOT changed; remove the entries that run %s by hand" % (settings, OURS))
        return 2
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict) or not any(is_ours(e) for v in hooks.values() if isinstance(v, list) for e in v):
        return 1
    for event in list(hooks):
        if isinstance(hooks[event], list):
            hooks[event] = without_ours(hooks[event])
            if not hooks[event]:
                del hooks[event]
    if not hooks:
        del data["hooks"]
    os.makedirs(keep, exist_ok=True)
    shutil.copy2(settings, os.path.join(keep, "settings.json"))
    if os.path.exists(backup):
        try:
            same = read_json(backup) == data
        except (OSError, ValueError):
            same = False
        if same:
            os.replace(backup, settings)  # nothing else changed since: the exact old bytes come back
            print("✓ %s is back as it was before the install" % settings)
            return 0
        shutil.move(backup, os.path.join(keep, "settings.json.before-install"))
    if not data:
        shutil.move(settings, os.path.join(keep, "settings.json.emptied"))
        print("✓ %s held only the guard hooks: moved aside" % settings)
        return 0
    write_json(settings, data)
    print("✓ guard hooks taken out of %s; your other settings and hooks are kept" % settings)
    return 0


def main(argv):
    try:
        return run(argv)
    except OSError as error:
        print("✗ %s" % error, file=sys.stderr)
        return 2


def run(argv):
    if len(argv) >= 5 and argv[1] == "protect":
        return protect(argv[2], argv[3], argv[4])
    if len(argv) >= 5 and argv[1] == "merge":
        return merge(argv[2], argv[3], argv[4])
    if len(argv) >= 5 and argv[1] == "unmerge":
        return unmerge(argv[2], argv[3], argv[4])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
