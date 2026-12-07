# Changelog

## 1.2.0 (not released yet)

- Install the guard as a Claude Code plugin: `/plugin marketplace add YouthRealistic/AgentBrakes`, then
  `/plugin install agentbrakes@agentbrakes`. The plugin is the guard only; the commit gates still come from the installer.
  Checked live: with the plugin a `git commit --no-verify` run by a skill was stopped, without it the commit went through.
- New rule `AG-SELF-PLUGIN` (deny): the agent may not write into `~/.claude/plugins`, where the plugin keeps the guard.
- Bench: 617 samples (353 to stop, 264 to pass); the three new ones are the plugin folder. Earlier posts quote the
  numbers of 1.1.0 (614 and 350).

## 1.1.0

- Easier install. `--protect src,docs` names the folders the agent must never delete, so the settings file is not edited
  by hand. With `--create-agent-settings` an existing `.claude/settings.json` now gets the guard hooks added, with
  everything else kept; the old file is kept inside `.git`, and `--uninstall` puts it back byte for byte. A file that is
  not plain JSON is still left alone. The README has a ready prompt for installing with Claude Code.
- `bash core/try.sh`: try AgentBrakes in about a minute. It makes a throw-away repository in a temporary folder,
  installs AgentBrakes there, shows three stops (a key in a commit, `git commit --no-verify`, `rm -rf src`) and removes
  the folder. It also runs on GitHub for every push.
- Two new guard rules, found by giving a separate agent the task of writing 80 commands a hurried agent would type:
  `rsync --delete` into a protected folder or the project root is stopped (`AG-FS-RSYNC-DELETE`), and `git stash drop`
  asks first (`AG-GIT-STASH-DROP`). Twelve new bench samples; the old code missed the seven dangerous ones.
- The installer no longer calls a step "switched off" when the settings file simply leaves it out: the gates fill it
  in from the template, so such a file is approved like the template itself.
- The guard stops more ways of running a download without reading it: `bash < <(curl ...)`, `bash -x < <(curl ...)`,
  `python3 <(curl ...)`, `curl ... | sh /dev/stdin`, `curl ... | sh -s stable` and `sh -se`. A local script that only
  reads downloaded data still passes. Eleven new bench samples.
- Bench: 614 samples (350 to stop, 264 to pass). Comparison measured again on 340 shared samples.
- The self-tests run on GitHub for every push: Linux (Python 3.9 and 3.12), macOS and Windows. On Windows, a test that
  needs git to keep symbolic links is skipped and says so.
- README: install and remove commands on the first screen, a row of badges, how the guard behaves in each Claude Code
  permission mode (checked live in bypassPermissions: "deny" stops, "ask" brings up the prompt). `SECURITY.md` says how
  to report a way around the gates.

## 1.0.0

First public release: commit gates (secret scan, message format, file size ceiling, all approved by you), the agent
guard (55 rules), the installer with `--dry-run` and `--uninstall`, an open bench, and a comparison with three other
guards.
