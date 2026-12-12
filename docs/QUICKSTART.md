# Quickstart: 15 minutes to a first protected commit

Last updated: 2026-12-05

This page covers AgentBrakes (commit gates and agent guard). It takes you from "I have a git repository and I
use Claude Code" to "my repository refuses a bad commit, and my agent cannot skip the checks". Every command below was run in a fresh temporary repository
before it was written here. Long output is shortened; the lines you see are real.

You do not need to be a dev. You need to be able to open a terminal and paste a command.

## What you need

| Need | Check with | Why |
|---|---|---|
| `git` | `git --version` | the gates are git hooks |
| `bash` | `bash --version` | the installers are bash scripts (the macOS default bash 3.2 is enough) |
| `python3` | `python3 --version` | the checks and hooks are Python, standard library only; 3.9 or newer (tested with 3.9 on macOS and 3.14 on Linux) |
| a git identity | `git config user.name; git config user.email` | git refuses to commit until both are set. If they print nothing: `git config --global user.name "Your Name"` and `git config --global user.email "you@example.com"` |
| Claude Code | you already use it | only for step 6; steps 1 to 5 work without it |

Nothing here uses the network or installs a package. Tested on macOS and on Linux (Ubuntu); see "Not tested yet" at the end.

**Only want to see it work?** From the folder of this repository run `bash core/try.sh`. In about a minute it makes a
throw-away repository in a temporary folder, installs AgentBrakes there, shows three stops (a key in a commit,
`git commit --no-verify`, `rm -rf src`) and removes the folder. Add `--keep` to keep the folder and look around.

## Step 1. Get a repository to protect (1 minute)

Use a real project, or make a practice one:

```
mkdir myproject && cd myproject
git init
echo "# my project" > README.md
git add README.md
git commit -m "chore(init): first commit"
```

Before the gates are installed, any message is accepted. After it is installed, the format
`type(area): summary` is required. The first commit above already follows it.

## Step 2. Install AgentBrakes (1 minute)

Without a clone, `uvx agentbrakes install` run inside your repository does the same as the command below (it needs
[uv](https://docs.astral.sh/uv/); the options are the same). From a clone:

Open a terminal in the folder that contains `core/` and run:

```
bash core/install.sh /path/to/myproject
```

Replace `/path/to/myproject` with the path of your repository. You will see:

```
✓ package: /path/to/myproject/.agent-brakes/insurance
✓ settings created: /path/to/myproject/insurance.config.json
✓ hook: /path/to/myproject/.git/hooks/pre-commit
✓ hook: /path/to/myproject/.git/hooks/commit-msg

This installer put 28 files in .agent-brakes/insurance. The settings file has no commands to run.
They run on your machine at every commit, so approving means you trust them.
Type the word approve to approve it (anything else leaves it unapproved): approve
✓ approved (fingerprint 7f35fb01e8bc…)
...
✓ package: /path/to/myproject/.agent-brakes/agent-guard

Agent settings not written. Save this as /path/to/myproject/.claude/settings.json ...
```

The installer also prints a short "What to do next" list; steps 3 to 6 of this page cover it.

The installer approves what it installed only when you are at the keyboard: it asks you to type the word `approve`.
If it runs without a terminal (a script, an agent, CI) it approves nothing and ends with `installed, NOT approved yet`
and the one command for you to run (a line that starts with `git -C` and ends with `config --local --add insurance.trusted`
and a long fingerprint): copy that line into your own terminal and run it. The next commit stops until you do. For your own CI, add `--approve` to approve on
purpose. A terminal guards against an accident, not against a determined script; the real protection is the agent guard
and that the approval is stored outside the working copy.

What happened: the installer copied the two packages into `.agent-brakes/` inside your repository, wrote one
settings file (`insurance.config.json`) and installed two git hooks. It changed nothing else. Running it again
is safe.

## Step 3. Run the self-tests (1 minute)

```
cd /path/to/myproject
python3 .agent-brakes/insurance/selftest.py
python3 .agent-brakes/agent-guard/selftest.py
```

Each prints a check mark per line and ends with:

```
✓ all checks passed
```

These tests plant faults on purpose (a fake key, a bad message, a forbidden command) and check that the
gates and the guard stop each one. A guard that has never been seen to stop anything proves nothing; this is how you see it
stop. If any line shows a cross, the exit code is 1 and the line says what failed.

## Step 4. Commit the installed files (1 minute)

```
git add .agent-brakes insurance.config.json
git commit -m "chore(setup): add AgentBrakes"
```

The gates run on this commit too. You will see lines like these (shortened):

```
✓ [secret_scan] no new secrets found (36 file(s))
✓ [commit_message] message format is correct
```

## Step 5. Break something on purpose (3 minutes)

**A fake key.** Put something that looks like an AWS access key into a file and try to commit it:

```
echo 'aws_key = AKIAABCDEFGHIJKLMNOP' > config.txt   # insurance:allow-secret (a sample; the mark lets this page be committed, your config.txt has none)
git add config.txt
git commit -m "feat(app): add config"
```

The commit is refused (exit code 1):

```
✗ [secret_scan] 1 possible secret(s) in the staged files (values are not printed):
  · config.txt, line 1: SEC-AWS-ACCESS-KEY (AWS access key id)
  How to fix, for each one:
    1. A real secret: take it out of the file and read it from an environment variable or from a file that
       git ignores (a .env file you list in .gitignore).
    2. A fake value (a test, an example, a documentation sample): put `insurance:allow-secret` in a comment on the same line,
       or list the file in steps.secret_scan.allow_paths in insurance.config.json.
  A key that was ever in a file or a message must be treated as exposed: replace it at the service that issued it.
  Taking it out of the file does not make it safe again.
```

Undo it: `git reset config.txt && rm config.txt`.

**A message in the wrong shape.**

```
echo hi > a.txt
git add a.txt
git commit -m "added stuff"
```

```
✗ [commit_message] the message does not match the format.
  Got:      added stuff
  Expected: type(area): summary
  Types:    feat, fix, docs, chore, refactor, test
  Example:  feat(auth): short description of the change
```

Now commit it properly: `git commit -m "feat(app): add a note"`. It passes.

**See what the gates caught.** Every stop is written to a journal:

```
cut -f2 "$(git rev-parse --git-common-dir)/insurance-stops.tsv" | sort | uniq -c
```

```
   1 message_format
   1 secret_scan
```

After a few weeks this shows which checks catch things and which only cost time.

## Step 6. Hook up the agent (3 minutes)

The git hooks protect commits. The agent hook protects the agent's own commands (for example
`git commit --no-verify`, which would skip the gates). Let the installer write it, and name the folders the agent must
never delete in the same command:

```
bash core/install.sh /path/to/myproject --create-agent-settings --protect src,docs
```

(If the agent starts another Python than your terminal does, add `--python /full/path/to/python3`: the hook then
names that interpreter. A full path fits one machine only.)

If `.claude/settings.json` does not exist, it is created. If it exists, the guard hooks are added and everything else in
it stays; the old file is kept in `.git/agent-core-settings.before-install.json`, and `--uninstall` puts it back. A file
that is not plain JSON is left alone and the lines are printed to merge by hand. This is what gets added (fitted to your
Claude Code: below version 2.1.332 the `PreSkillShellCommand` block is left out, below 2.1.295 the `onFailure` fields):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|mcp__.*",
        "hooks": [
          { "type": "command", "command": "python3 \"$CLAUDE_PROJECT_DIR/.agent-brakes/agent-guard/agent_guard.py\"", "timeout": 10, "onFailure": "block" }
        ]
      }
    ],
    "PreSkillShellCommand": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [
          { "type": "command", "command": "python3 \"$CLAUDE_PROJECT_DIR/.agent-brakes/agent-guard/agent_guard.py\"", "timeout": 10, "onFailure": "block" }
        ]
      }
    ]
  }
}
```

If you want every copy of the repository to have the same guard, commit the file: `git add .claude/settings.json`.

The hook reads each shell command, file edit, file read and search before the agent does it, and the shell commands a skill runs as it loads.

You can see the hook decide without opening Claude Code. Feed it the same JSON that Claude Code sends:

```
printf '%s' '{"tool_name":"Bash","tool_input":{"command":"git commit --no-verify -m x"},"cwd":"."}' \
  | CLAUDE_PROJECT_DIR="$PWD" python3 .agent-brakes/agent-guard/agent_guard.py
```

```
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "Agent guard stopped this command. [AG-BYPASS-NOVERIFY] git is told to skip its commit gates (--no-verify). ..."}}
```

`"permissionDecision": "deny"` is the stop. An ordinary command gets no answer or only a note.

The folders you named with `--protect` are in `insurance.config.json`, under `agent_guard`, `protected_paths`. Use
folders that exist in your repository: `doctor` warns about names it cannot find. To add more later, run the installer
again with `--protect`; if you edit the file by hand instead, the next commit stops once and prints the one command that
approves your edit (see "When a gate asks you to approve a change" below).

Restart Claude Code in the repository so it reads the new settings. Then run
`python3 .agent-brakes/agent-guard/guard_cli.py doctor`: it checks that the hook is registered with the right matcher,
that its files are all there, and (once the agent has run a command) that the hook has really been called. Runs you made by hand with the JSON
above count as calls too; only a run inside Claude Code proves that the settings file is being read.

## When a gate asks you to approve a change

The gates and the settings file live in your repository, so a branch you pull can change what runs when
you commit. To stop that from happening silently, the commit hook fingerprints the gate files and the
whole settings file (so changing any threshold needs approval too). If the fingerprint is not one you approved, the commit stops and runs nothing
from the changed files. Here is what it looks like after one gate file was edited:

```
✗ [insurance] the gates or the settings file changed since you last approved them.
  They run on your machine at every commit, so look at what changed before you approve:
    git log -p -- .agent-brakes/insurance insurance.config.json
  If the change is yours or you trust it, approve it once:
    git config --local --add insurance.trusted <fingerprint>
```

What to do:

1. Read the change. If you did not make it and do not know who did, do not approve it.
2. If it is yours or you trust it, run the one command the message prints (it contains the real fingerprint)
   yourself, in your own terminal. The agent guard refuses to let the agent write that approval: it is yours to give.
3. Commit again.

The approval is stored in your local git config and never travels with the repository. This is a tripwire,
not a sandbox: once you approve a change, its code runs with your rights. The full explanation is in the
"Trust model" section of `core/insurance/README.md`.

## Not tested yet

- Days of real work with the guard hook connected. The hook was tested by feeding it the JSON Claude Code sends and
  in two live Claude Code sessions on macOS: a short one where it refused what it should, and a working one (13 commits of ordinary work in a practice repository, the hook called 33 times) where it did not stop or ask once.
- Windows beyond one machine under Git Bash (`docs/WINDOWS_TRIAL.md`); WSL was not tried. Everything above was run on macOS; the self-tests, the bench, a fresh install and
  stopped commits were also run on Linux (Ubuntu).
- A repository that already sets its own hooks directory (`core.hooksPath`): the installer detects this and
  installs no hooks; it tells you how to call the gates from your own.
