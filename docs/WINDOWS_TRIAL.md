# Windows trial sheet

Last updated: 2026-12-05

**Tried on one machine (Windows 11, Git for Windows 2.56, Python 3.13 from python.org):** commands 1 to 8 gave what is written
below when run by a script, and then a person ran commands 3 to 8 by hand there, in a bash window whose prompt says UCRT64 (the two self-tests took about two minutes each). The current build was run there again by a script: both self-tests pass; ten checks that need symbolic links, POSIX file modes or a pseudo-terminal are skipped and say so. AgentBrakes (`core/`) was built on macOS and is also checked on Linux. This sheet is for someone
with a Windows computer who wants to see whether it works there. It takes 10 to 15 minutes. You do not need to be a dev:
you paste commands and compare what you see with one line.

## Install first (about 5 minutes)

1. **Git for Windows**, with the option that installs **Git Bash**. All commands below go into Git Bash, not into the Windows
   command prompt or PowerShell.
2. **Python 3** (any 3.9 or newer). In the installer, tick "Add python.exe to PATH".

Open Git Bash. Put the downloaded folder of this repository somewhere simple, for example `C:\agentbrakes`. In Git Bash that folder
is `/c/agentbrakes`. Use that form of the path in the commands.

## The commands

Run them in order. After each one, compare the result with the line after "expect". If it differs, stop and go to "If something is
red".

| # | Command | Expect |
|---|---|---|
| 1 | `git --version` | a line starting `git version` |
| 2 | `python3 --version` | a line starting `Python 3`. If Windows opens a store window, prints only the word `Python` or says not found, try `python --version`: the installer from python.org gives `python`, not `python3`. That is fine: the installer and the gates find it themselves. In commands 5, 6 and 8 type `python` in place of `python3` (command 4 prints the right word in its last lines) |
| 3 | `mkdir /c/trial && cd /c/trial && git init && git config user.name "trial" && git config user.email "trial@example.com"` | `Initialized empty Git repository` (the trial name is for this folder only; without one, git on a fresh machine refuses command 7 with `Please tell me who you are` before the gates run) |
| 4 | `bash /c/agentbrakes/core/install.sh /c/trial --create-agent-settings`; when it asks, type `approve` and press Enter | a line `✓ approved (fingerprint …)`, the last lines start with `What to do next:`, and no line starts with a red cross. If it never asks and ends with `installed, NOT approved yet`, write that down: Git Bash was not seen as a terminal |
| 5 | `python3 .agent-brakes/insurance/selftest.py \| tail -1` | `✓ all checks passed` |
| 6 | `python3 .agent-brakes/agent-guard/selftest.py \| tail -1` | `✓ all checks passed` |
| 7 | `echo 'aws_key = AKIAABCDEFGHIJKLMNOP' > config.txt && git add config.txt && git commit -m "feat(app): add config"` | a line starting `✗ [secret_scan]` and the rule name `SEC-AWS-ACCESS-KEY`; the commit is refused. (If command 4 ended with `NOT approved yet`, the commit is refused earlier, with `the gates or the settings file changed`: approve as that message says and repeat) | <!-- insurance:allow-secret: a sample value for the trial -->
| 8 | `printf '%s' '{"tool_name":"Bash","tool_input":{"command":"git commit --no-verify -m x"},"cwd":"."}' \| CLAUDE_PROJECT_DIR="$PWD" python3 .agent-brakes/agent-guard/agent_guard.py` | a line containing `"permissionDecision": "deny"` and `AG-BYPASS-NOVERIFY` |

If check marks and crosses show as strange symbols, the terminal is not set to UTF-8; note that in your report (it is a known
limitation, not a failure of the checks).

## If something is red

Send the author:

1. The number of the command that failed and the full text that came out (copy it from the window; a screenshot is fine).
2. The output of `git --version`, `python3 --version` (or `python --version`) and which Windows you have (Windows 10 or 11).
3. Whether you used Git Bash, and where the folders are (the paths, if they hold no personal names).

Do not send passwords, keys or the contents of your own projects. The sample key above is fake.

## What a pass means, and what it does not

A pass on commands 1 to 8 means the commit gates and the guard hook's decisions work in Git Bash on your machine. It does not
say anything about a live Claude Code session on Windows: for that you would also run Claude Code in the repository and watch
whether the guard hook is called (`python3 .agent-brakes/agent-guard/guard_cli.py doctor`).
