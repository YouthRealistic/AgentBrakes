# AgentBrakes

[![selftest](https://github.com/YouthRealistic/AgentBrakes/actions/workflows/selftest.yml/badge.svg)](https://github.com/YouthRealistic/AgentBrakes/actions/workflows/selftest.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Linux | macOS | Windows](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

Commit gates and an agent guard for people who work with Claude Code in a git repository.

An AI agent that writes code also runs `git`, and sooner or later it commits a key, skips a failing check to get the task
done, or deletes a folder it should not touch. AgentBrakes puts a stop in front of each: the gates
refuse the commit, a hook refuses the agent's command, and the gates themselves cannot be changed without your approval.
Plain bash and Python, no packages, no network.

Try it first, without touching your projects: `bash core/try.sh` makes a throw-away repository in a temporary folder,
installs AgentBrakes there, shows a key in a commit, `--no-verify` and `rm -rf src` being stopped, and removes the folder.

Install: `bash core/install.sh /path/to/your/repo --create-agent-settings --protect src` (needs git, bash and python3; add
`--dry-run` to see what it would do first). Remove: the same command with `--uninstall`. Or let Claude Code do it for
you: see "Install with Claude Code" below.

**MIT** · **Python 3.9+, standard library only** · **Claude Code hooks** (fails closed on 2.1.295+, checks skill shell
commands on 2.1.332+; older versions get a fragment without those parts)

![The guard answering four calls of an agent: a Grep over .env files is asked about, an edit of the guard and a commit with --no-verify are denied, git status passes; then the bench result](docs/img/demo.gif)

Every answer in the animation is real: `docs/img/make_demo.py` feeds the guard the JSON events Claude Code sends,
times the calls and runs the bench, then draws what came back.

| On 340 shared samples ([how measured](docs/COMPARE.md)) | dangerous stopped | false alarms | time per call (Linux VM) |
|---|---|---|---|
| this guard | 172 of 172 | 0 of 168 | 24 ms |
| [destructive_command_guard (dcg)](https://github.com/Dicklesworthstone/destructive_command_guard), with its container, cloud and database packs | 93 | 20 | 5 ms |
| [claude-code-damage-control](https://github.com/disler/claude-code-damage-control) | 82 | 30 | 38 ms |
| [claude-code-security-hooks](https://github.com/slavaspitsyn/claude-code-security-hooks) | 12 | 3 | 6 ms |

Each guard's numbers are out of the same 172 dangerous and 168 harmless samples.

We wrote the samples, so our full score mostly shows that the guard does what we meant. dcg is five times faster,
stricter on purpose, and covers Docker, Kubernetes and infrastructure tools that ours lets through; see
[`docs/COMPARE.md`](docs/COMPARE.md) for where each one is better and how to repeat the run.

Who it is for: people who already work with Claude Code in a git repository. You do not have to be a dev; you need to be
able to open a terminal and paste a command. It is a cleaned-up rebuild of a system made by someone who is not a dev,
while running a small business with an AI agent.

## Install

Clone this repository. Then, from its folder (the one that contains `core/`), see first what it would change:

```
bash core/install.sh /path/to/your/repo --dry-run
```

and then install:

```
bash core/install.sh /path/to/your/repo --create-agent-settings --protect src,docs
```

`--protect` names the folders the agent must never delete (use your own folder names; you can add more later by running
it again). `--create-agent-settings` hooks the guard into `.claude/settings.json`: a missing file is created; in an
existing one the guard hooks are added and everything else stays, the old file is kept inside `.git`, and `--uninstall`
puts it back byte for byte. A settings file that is not plain JSON is never touched: then the lines are printed to merge
by hand. Leave the option out and nothing in `.claude/` is written.

It asks you to type the word `approve` once. Start a new Claude Code session in the repository afterwards. Step by step, with real output: [`docs/QUICKSTART.md`](docs/QUICKSTART.md)
(15 minutes).

## Install as a Claude Code plugin (the guard only)

If you only want the guard that stops the agent, and not the commit gates, it installs as a plugin from inside Claude Code:

```
/plugin marketplace add YouthRealistic/AgentBrakes
/plugin install agentbrakes@agentbrakes
```

Then start a new session. The hooks fail closed (a crash or a timeout stops the call instead of letting it through) and
the guard refuses to let the agent edit its own files under `~/.claude/plugins`. What the plugin does **not** do: it
cannot install the git commit gates (a plugin cannot write into `.git/hooks`), and by itself it protects no folder from
deletion. To name folders the agent must never delete, put a file `insurance.config.json` in your project:

```json
{ "agent_guard": { "protected_paths": ["src", "docs"] } }
```

You can turn the plugin off in `/plugin`. The guard does not yet stop an agent that runs `claude plugin disable` by itself:
it is built for mistakes, not for an agent set on removing it. For the commit gates and the one-line folder protection use the
installer above.

## Install with Claude Code

Many people install tools by asking their agent. That works here too. Open Claude Code in your own project and paste:

```
Read https://github.com/YouthRealistic/AgentBrakes (README and THREAT_MODEL.md) and tell me in plain words
whether it would help me in this project. If I say yes: clone it to a temporary folder, run its core/try.sh to
show me the stops, then install it into this project with
  bash <clone>/core/install.sh . --create-agent-settings --protect <the folders I must never lose>
Ask me which folders to protect first. At the end, show me the one line I have to run myself to approve it.
```

**One step is yours, on purpose.** The installer will not approve the gates when an agent runs it, and once the guard is
loaded it will not let the agent approve them either: an agent must not be able to switch off its own brakes. At the end it prints one
line that starts with `git -C` and ends with a long fingerprint. Paste it into your own terminal. Then start a new
Claude Code session in the project, so the guard hooks are loaded.

## What it puts in your repository, and how to take it out

The installed folder is called `.agent-core/` (an older name of this project).

| What | Where |
|---|---|
| the two packages | `.agent-core/` (commit it, so other copies have the gates too) |
| one settings file | `insurance.config.json` (an existing one is kept) |
| two git hooks | `.git/hooks/pre-commit`, `.git/hooks/commit-msg` (a hook you already had is set aside as `<name>.before-insurance` and still runs) |
| the agent hook | `.claude/settings.json`, only with `--create-agent-settings`: created, or the guard hooks added to yours (your old file is kept in `.git/agent-core-settings.before-install.json`) |
| your approval and the journals | the local git config (`insurance.trusted`) and a few files inside `.git/`; none of them travels with the repository |

Nothing is written outside the repository. To take it out, run in your own terminal (the guard asks before an agent
runs the installer):

```
bash core/install.sh /path/to/your/repo --uninstall
```

It takes out the two hooks (and puts back a hook you had before), moves `.agent-core/`, `insurance.config.json` and the
journals into one folder inside `.git` (`agent-core-uninstalled-<time>`, delete it when you are sure), and removes the
approvals from the local git config. In `.claude/settings.json` it takes out only the guard hooks; if nothing else changed
in the file since the install, the file comes back exactly as it was. By hand it is the same steps: delete the two hooks (rename
`<name>.before-insurance` back if there is one), delete `.agent-core/` and `insurance.config.json`, remove those entries,
and run `git config --local --unset-all insurance.trusted`.

## Check it yourself

In your repository, after the install:

```
python3 .agent-core/insurance/selftest.py
python3 .agent-core/agent-guard/selftest.py
python3 .agent-core/agent-guard/bench/run_bench.py --hook "python3 .agent-core/agent-guard/agent_guard.py"
```

The first two plant faults on purpose (a fake key, a bad message, a forbidden command) and each ends with `✓ all checks passed`
(exit code 0) or lists the crosses (exit code 1). Each takes a minute or two. The bench ends with:

```
RESULT: stopped 511 of 511 dangerous (100%), missed 0; passed 368 of 368 harmless (100%), 0 false alarms
TIME: P50 54 ms, P95 60 ms per call (879 calls, bench format 1.0)
```

The time is from a Mac, over all 879 samples, and includes starting bash and Python for every call, as Claude Code
does; yours will differ. The time in the table above is from a Linux VM on the shared samples only.

That score says less than it seems to: the samples were written by the authors of the guard. See the next section.

## Measure any other hook

The bench is not tied to this guard. It feeds the same 879 samples to any PreToolUse hook and counts what was stopped,
what was missed and what was stopped by mistake. From this repository's folder:

```
python3 core/agent-guard/bench/run_bench.py --hook "<the command that starts your hook>"
```

A seven-pattern hook of the kind people write first (it comes with the bench as an example) stops 100 of the 511 dangerous
samples and raises 35 false alarms. How to read the score, and why a full score for our own guard proves little:
[`docs/BENCH.md`](docs/BENCH.md). Three other public guards on the same samples, including where they beat ours:
[`docs/COMPARE.md`](docs/COMPARE.md).

## What it stops

![Three stops: a key in a commit, the agent skipping the gates, changed gates that were not approved](docs/img/three-stops.svg)

The picture is put together from the tool's own messages, shortened. Real, unshortened output is in
[`docs/QUICKSTART.md`](docs/QUICKSTART.md).

| What | Identifiers |
|---|---|
| A key, token, password, private key or connection string in a staged file, a commit message or the history (60 rules in 10 groups; `secret_scan.py --list-rules`) | `SEC-AWS-ACCESS-KEY`, `SEC-GITHUB-PAT`, `SEC-STRIPE-SECRET-KEY`, `SEC-PEM-RSA-KEY`, `SEC-DB-POSTGRES-URL`, `SEC-JWT`, `SEC-GENERIC-SECRET`, `SEC-HIGH-ENTROPY-STRING` ... |
| A commit message not in the form `type(area): summary`; a code file past a size ceiling; a lockfile that drifts (opt-in); a nearly full disk (warning) | steps `commit_message` (shown as `message_format` in the output), `file_size`, `lockfile`, `disk_space` |
| The agent skipping the gates: `--no-verify`, `HUSKY=0`, `core.hooksPath`, approving changed gates itself | `AG-BYPASS-*` |
| The agent destroying work: `git reset --hard`, a force push to a protected branch, `rm -r` or `find -delete` on a folder you named, `curl ... \| sh` | `AG-GIT-*`, `AG-FS-*`, `AG-NET-PIPE-SHELL` |
| Questions to you instead of silent runs: destructive SQL, cloud deletions, reading `.env` or a key, running decoded text (`base64 -d \| sh`) | `AG-SQL-DESTRUCTIVE`, `AG-CLOUD-DESTRUCTIVE`, `AG-SECRET-*`, `AG-DECODE-PIPE-SHELL` |
| The agent editing the insurance itself: git hooks, `.agent-core`, the settings, the settings of your linter, type check and CI | `AG-SELF-*`, `AG-CHECKCFG-EDIT` |
| Changed gates running unapproved (a pulled branch edits them): the next commit stops until you read the change and approve it | fingerprint check |
| The same gates being skipped in a second `git worktree` copy | worktree gate |

A passing commit prints one line per step; `"output": "quiet"` in the settings file makes that a single line.
Every stop goes to a local journal, so after some weeks you can see which checks ever caught something. The details of
each part: [`core/insurance/README.md`](core/insurance/README.md) (the gates), [`core/agent-guard/README.md`](core/agent-guard/README.md)
(the guard, its 55 rule identifiers, `explain`, `logs`, `doctor`), [`core/STARTER_RULES.md`](core/STARTER_RULES.md) (ten
starter rules for an agent instruction file).

## Limits, said plainly

- **It catches mistakes, not attacks.** It stops what an agent does by accident or by taking a shortcut. It does not hold an
  agent, or a program, that is looking for a way around: git hooks can be bypassed by a determined person, and a guard that
  reads command text can always be passed by a spelling nobody wrote down yet. It reads command lines and file paths, not
  what a script does once it runs.
- **Use it on top of a sandbox or a permission system, not instead of one.** A sandbox limits what a command can reach
  whatever it is called. This adds what a sandbox does not: gates that cannot change without your approval, and reasons in
  plain words.
- **Permission modes.** The guard is a PreToolUse hook. Claude Code documents that a call a PreToolUse hook blocks stays
  blocked, so "deny" holds in every mode. Checked live in bypassPermissions mode (`--dangerously-skip-permissions`) on
  Claude Code 2.1.333: `rm -rf src`, `git commit --no-verify` and `git reset --hard` were stopped, and `cat .env` and
  `git stash drop` ("ask" rules) brought up the confirmation prompt instead of running. In auto mode the docs say a
  hook's "ask" goes to the permission prompt.
- **Not a security product.** The secret scan knows 60 rules and a randomness check, and it still misses what has no known shape.
- **Not a replacement for CI, code review or backups.** It makes some failures show up earlier, on your machine. The gates
  run when you commit here: commits that arrive by a pull or a clean merge were made elsewhere and are not checked again
  (`secret_scan.py --history` reads the whole history when you want that).
- **Tied to Claude Code's hook format of today.** If that format changes, the hook needs a fix.
- **Needs `git`, `bash` and `python3`** (3.9 or newer, standard library only). The messages use check marks and crosses, so
  the terminal has to use UTF-8; there is no plain-ASCII mode yet.
- **Where it was run.** macOS, and Linux (Ubuntu, Python 3.14): the self-tests, the bench, a fresh install and stopped
  commits. Windows: under Git Bash only, on one machine, by hand (`docs/WINDOWS_TRIAL.md`); the guard does not understand
  cmd commands, and reads PowerShell commands only for a short list of mistakes (checked on Windows by the bench in CI, not yet with a live PowerShell tool). A program named with `.exe` (`git.exe`) is read as the same program, and file arguments keep
  their names; that part is checked by the bench on macOS, on Linux and on that Windows machine. What Windows cannot check there is
  skipped and says so (tests that need symbolic links or POSIX file modes).
- **Seen in two live sessions only.** The guard's rules were checked against the bench, by feeding the hook the JSON
  that Claude Code sends, and in two live Claude Code sessions on macOS: a short one where it refused what it should, and a working one (13 commits of ordinary work in a practice repository, the hook called 33 times) where it did not stop or ask once. Days of real work in a real project have not been watched yet.
- **Checked live on Claude Code 2.1.333 for skill shell lines:** the guard stops them, and with `onFailure: "block"` a
  hook that crashes or hangs blocks the line instead of letting it run (without the field, it runs). Details in
  `core/agent-guard/README.md`, "When the guard itself fails". For ordinary tool calls this is documented, not tested live.
- **Nobody but the authors has installed it yet.** That is what this repository is asking for.
- **What it is for, in one page:** [`THREAT_MODEL.md`](THREAT_MODEL.md). Found a command it gets wrong? Send it as one
  line of JSON ([`CONTRIBUTING.md`](CONTRIBUTING.md)).
- **Released as is.** Issues and pull requests are read and welcome, in spare time, with no promise of a reply or a fix
  by any date. Fork it freely. Questions and ideas: Discussions; a command it gets wrong: Issues.
  The license is MIT (`LICENSE`).

## Feedback

If it stops something it should not, or lets through something it should stop, send the command as one line of JSON:
see [`CONTRIBUTING.md`](CONTRIBUTING.md). A sample that breaks the guard is the most useful thing you can send.
