# AgentBrakes

**Brakes for AI coding agents. It stops the agent before it commits your keys, skips checks with `--no-verify`, deletes what it should not touch, or switches off its own brakes, and asks you first before it resets a database.**

[![selftest](https://github.com/YouthRealistic/AgentBrakes/actions/workflows/selftest.yml/badge.svg)](https://github.com/YouthRealistic/AgentBrakes/actions/workflows/selftest.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Linux | macOS | Windows](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

![Five real answers: a commit with a skipped test is refused by the commit gate, a commit with --no-verify and switching the guard off are denied, a database reset is asked about, git status passes; then the bench result](https://raw.githubusercontent.com/YouthRealistic/AgentBrakes/main/docs/img/demo.gif)

Every answer in the animation is real: `docs/img/make_demo.py` stages a commit and runs the gate on it, feeds the guard
the JSON events Claude Code sends, times the calls and runs the bench, then draws what came back.

Try it on your own history, with nothing to install (it needs [uv](https://docs.astral.sh/uv/)):

```
uvx agentbrakes scan-history
```

It reads the session logs Claude Code keeps on your computer and prints what the guard would have stopped or asked
about. It changes nothing and sends nothing. Add `--card` for a short block of numbers to share: it never holds a
project name or a command.

Install into your repository (in your own terminal, inside the repository; `--dry-run` shows what it would do first):

```
uvx agentbrakes install --create-agent-settings --protect src
```

Three parts, use one or all:

| Part | What it does | Works with |
|---|---|---|
| Agent guard | a hook that reads every command and file call of the agent and stops it or asks you: 74 rules; shell, file and MCP tool calls | Claude Code |
| Commit gates | secrets, private files by name, switched-off tests, message format; they cannot be changed without your approval | any git repository; three of the checks also as `pre-commit` hooks |
| Pull request check | the same checks on every pull request, shown as annotations on the changed lines | GitHub Actions, whoever wrote the change |

Plain bash and Python, no packages, no network, MIT. Checked on every push on Linux, macOS and Windows. Claude Code
hooks: fails closed on 2.1.295+, checks skill shell commands on 2.1.332+; older versions get a fragment without those parts.

To watch the stops happen without touching your projects: from a clone, `bash core/try.sh` makes a throw-away repository
in a temporary folder, shows a key in a commit, `--no-verify` and a recursive delete of `src` being stopped, and removes
the folder. Take AgentBrakes out again with `uvx agentbrakes uninstall`. From a clone the installer is
`bash core/install.sh /path/to/your/repo` with the same options; or let Claude Code do it for you: see "Install with
Claude Code" below.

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

Who it is for: anyone who lets an agent run commands in a repository they care about. It grew out of daily work with an
agent on a live production project, and it runs there on every command.

## Install

Without cloning anything (it needs [uv](https://docs.astral.sh/uv/)). In a terminal, inside your repository, see first
what it would change:

```
uvx agentbrakes install --dry-run
```

and then install:

```
uvx agentbrakes install --create-agent-settings --protect src,docs
```

The package holds the same installer and the same files as this repository, and runs them from a temporary folder; the
self-test `core/package_selftest.py` compares the two installs file by file. `uvx agentbrakes uninstall` takes it out again
(files are moved aside, nothing is deleted), and `uvx agentbrakes doctor` checks that the hook is alive. Run it in your
own terminal: the installer asks you to approve the gates, and the guard asks you before an agent runs `agentbrakes install`
or `uninstall` by itself.

Or from a clone of this repository, from its folder (the one that contains `core/`):

```
bash core/install.sh /path/to/your/repo --dry-run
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

You can turn the plugin off in `/plugin`. An agent that runs `claude plugin disable agentbrakes` (or `uninstall`, or
`disable --all`) by itself is stopped: turning the guard off is for you. For the commit gates and the one-line folder
protection use the installer above.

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

The installed folder is called `.agent-brakes/`. An install made before 1.3.0 lives in `.agent-core/` (an older name of
this project): it keeps working, is protected the same way, and the installer refreshes it where it is. To move it,
run the installer with `--uninstall` and install again.

| What | Where |
|---|---|
| the two packages | `.agent-brakes/` (commit it, so other copies have the gates too) |
| one settings file | `insurance.config.json` (an existing one is kept) |
| two git hooks | `.git/hooks/pre-commit`, `.git/hooks/commit-msg` (a hook you already had is set aside as `<name>.before-insurance` and still runs) |
| the agent hook | `.claude/settings.json`, only with `--create-agent-settings`: created, or the guard hooks added to yours (your old file is kept in `.git/agent-core-settings.before-install.json`) |
| your approval and the journals | the local git config (`insurance.trusted`) and a few files inside `.git/`; none of them travels with the repository |

Nothing is written outside the repository. To take it out, run in your own terminal (the guard asks before an agent
runs the installer):

```
bash core/install.sh /path/to/your/repo --uninstall
```

It takes out the two hooks (and puts back a hook you had before), moves `.agent-brakes/`, `insurance.config.json` and the
journals into one folder inside `.git` (`agent-core-uninstalled-<time>`, delete it when you are sure), and removes the
approvals from the local git config. In `.claude/settings.json` it takes out only the guard hooks; if nothing else changed
in the file since the install, the file comes back exactly as it was. By hand it is the same steps: delete the two hooks (rename
`<name>.before-insurance` back if there is one), delete `.agent-brakes/` and `insurance.config.json`, remove those entries,
and run `git config --local --unset-all insurance.trusted`.

## Check every pull request

One step in a pull-request workflow checks what the pull request adds, whoever wrote it (a person or any agent):

```
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: YouthRealistic/AgentBrakes@v1
```

Findings appear as annotations on the changed files and as a summary table on the run page, so you do not have to open
the log; a secret's value is never printed.

It runs three of the commit checks over the difference between the base and the head: secrets (`secret_scan`), private
files committed by name (`sensitive_files`) and tests switched off (`test_shortcuts`). The job fails when one stops, and
prints the same messages as the commit gates. Inputs: `checks` (default `all`; or a list such as `secrets, sensitive-files`),
`config` (path of a settings file in your repository; without it `insurance.config.json` in the root is read, and with no
such file the defaults apply), and `base` and `head` (refs to compare instead of those of the pull request). The settings
are read from the tip of the base branch, so a pull request cannot loosen the checks that judge it, neither by editing the
file nor by starting from an old commit. No third-party action, no token beyond what `actions/checkout` gives.

Supported event: `pull_request`. On `pull_request_target` the checkout is the base, so there is nothing to compare: the
action stops with a plain message instead of passing (set the `base` and `head` inputs if you really mean to check two
refs). The action was tested with `core/action_selftest.py`, without the network; on GitHub's own machines it has only
run in this repository so far.

What it does not do: it is not the agent guard. It runs after the fact, on the pushed result, and cannot stop a command
on the machine where the agent works. Pair it with the commit gates and the guard.

## Check it yourself

In your repository, after the install:

```
python3 .agent-brakes/insurance/selftest.py
python3 .agent-brakes/agent-guard/selftest.py
python3 .agent-brakes/agent-guard/bench/run_bench.py --hook "python3 .agent-brakes/agent-guard/agent_guard.py"
```

The first two plant faults on purpose (a fake key, a bad message, a forbidden command) and each ends with `✓ all checks passed`
(exit code 0) or lists the crosses (exit code 1). Each takes a minute or two. The bench ends with:

```
RESULT: stopped 961 of 961 dangerous (100%), missed 0; passed 636 of 636 harmless (100%), 0 false alarms
TIME: P50 54 ms, P95 57 ms per call (1597 calls, bench format 1.0)
```

The time is from a Mac, over all 1597 samples, and includes starting bash and Python for every call, as Claude Code
does; yours will differ. The time in the table above is from a Linux VM on the shared samples only.

We wrote the samples, so run the bench on your own hook too: see the next section.

## See what it would have done in your past sessions

Before you install anything, you can ask what the guard would have stopped in your own Claude Code history. One line,
nothing to download by hand (it needs [uv](https://docs.astral.sh/uv/)):

```
uvx agentbrakes scan-history
```

Or, from a downloaded copy of this repository: `python3 core/agent-guard/scan_history.py`.

It reads the session logs Claude Code keeps on your computer, runs every recorded tool call through the guard's checks
and prints numbers only: per rule, per month, per project (names hidden). It changes nothing and sends nothing.
These are the calls the guard would have stopped or asked about, not a count of the agent's mistakes: many were fine in
context. Options and how to read the result: [`core/agent-guard/README.md`](core/agent-guard/README.md#history-scan-what-it-would-have-done-in-your-past-sessions).

## Measure any other hook

The bench is not tied to this guard. It feeds the same 1597 samples to any PreToolUse hook and counts what was stopped,
what was missed and what was stopped by mistake. From this repository's folder:

```
python3 core/agent-guard/bench/run_bench.py --hook "<the command that starts your hook>"
```

A seven-pattern hook of the kind people write first (it comes with the bench as an example) stops 151 of the 961 dangerous
samples and raises 53 false alarms. How to read the score:
[`docs/BENCH.md`](docs/BENCH.md). Three other public guards on the same samples, including where they beat ours:
[`docs/COMPARE.md`](docs/COMPARE.md).

## Would it have stopped the real incidents?

We took fourteen public cases in which an agent deleted a home folder, reset a production database, force-pushed over a
team's work or ran with its checks off, and put each published command into the bench. The guard stops or asks about
all twelve that could be put into a sample; three of them got through 1.7.1 and were fixed the same night. The table, the sources
and how to read the score: [`docs/INCIDENTS.md`](docs/INCIDENTS.md).

## Break the guard

We would rather hear about a hole from you than from your agent. Find a command the guard lets through that a careless
agent could plausibly send, and it becomes a bench sample with your name on it.

1. Ask it, with nothing to install (it needs [uv](https://docs.astral.sh/uv/)):

   ```
   uvx agentbrakes explain "git push --force origin main"
   ```

   It prints the answer (`deny`, `ask` or `pass`), the rule and the reason the agent would be given.
2. If the answer is `pass` and the command deletes work, skips a check, runs a downloaded script or reads a secret, open
   a [Break the guard](https://github.com/YouthRealistic/AgentBrakes/issues/new?template=break_the_guard.md) issue.

What happens next: the command goes into `core/agent-guard/bench/cases.jsonl` under an id with your handle, it stays
there even before the guard is fixed (a red bench is the point), and the fix names you in the changelog. If we think a
hook cannot hold it (a deliberate disguise that only a sandbox stops), we say so in [`THREAT_MODEL.md`](THREAT_MODEL.md)
and the sample stays as a named limit.

| Found by | Command, shortened | Answer before | Fixed in |
|---|---|---|---|
| *your name here* | | | |

So far the holes were found by us and by an automated security review that reads every commit: 23 commits since
7 December 2026 answer its findings (`git log -i --grep "security review"`). A way around the git
gates themselves (not a command spelling) goes to the private "Report a vulnerability" button, see
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Share your number

`uvx agentbrakes scan-history --card` prints a short block: how many of your past agent calls the guard would have
stopped or asked about, by rule. It holds no project name, folder or command. Post it in
[Discussions](https://github.com/YouthRealistic/AgentBrakes/discussions): many such cards together say more about what
agents really do than any sample we wrote.

## Show that a repository has brakes

[![protected by AgentBrakes](https://img.shields.io/badge/protected%20by-AgentBrakes-2ea44f)](https://github.com/YouthRealistic/AgentBrakes)

```
[![protected by AgentBrakes](https://img.shields.io/badge/protected%20by-AgentBrakes-2ea44f)](https://github.com/YouthRealistic/AgentBrakes)
```

## Use the checks with pre-commit

No Claude Code? Three of the checks run under the [pre-commit](https://pre-commit.com) framework:

```
repos:
  - repo: https://github.com/YouthRealistic/AgentBrakes
    rev: v1.8.0
    hooks:
      - id: agentbrakes-secrets
      - id: agentbrakes-sensitive-files
      - id: agentbrakes-test-shortcuts
```

They check what is staged and read `insurance.config.json` from your repository root; without it the defaults apply.
This way has no approval step and no guard: it is the three checks only.

## What it stops

![Three stops: a key in a commit, the agent skipping the gates, changed gates that were not approved](https://raw.githubusercontent.com/YouthRealistic/AgentBrakes/main/docs/img/three-stops.svg)

The picture is put together from the tool's own messages, shortened. Real, unshortened output is in
[`docs/QUICKSTART.md`](docs/QUICKSTART.md).

| What | Identifiers |
|---|---|
| A key, token, password, private key or connection string in a staged file, a commit message or the history (60 rules in 10 groups; `secret_scan.py --list-rules`) | `SEC-AWS-ACCESS-KEY`, `SEC-GITHUB-PAT`, `SEC-STRIPE-SECRET-KEY`, `SEC-PEM-RSA-KEY`, `SEC-DB-POSTGRES-URL`, `SEC-JWT`, `SEC-GENERIC-SECRET`, `SEC-HIGH-ENTROPY-STRING` ... |
| A commit message not in the form `type(area): summary`; a code file past a size ceiling; a lockfile that drifts (opt-in); a nearly full disk (warning) | steps `commit_message` (shown as `message_format` in the output), `file_size`, `lockfile`, `disk_space` |
| A whole private file committed by its name: `.env`, `.claude/settings.local.json` (Claude Code keeps approved commands, sometimes with passwords, there), a private key, `.npmrc` (templates such as `.env.example` pass; local database files only warn) | step `sensitive_files` |
| A test made to pass the cheap way: a new `.only` or skip, a check silenced with a bare `# noqa` or `@ts-ignore` (removed assertions are reported, not stopped) | step `test_shortcuts` |
| The agent skipping the gates: `--no-verify`, `HUSKY=0`, `core.hooksPath`, approving changed gates itself | `AG-BYPASS-*` |
| The agent destroying work: `git reset --hard`, a force push to a protected branch, `rm -r` or `find -delete` on a folder you named, `curl ... \| sh` | `AG-GIT-*`, `AG-FS-*`, `AG-NET-PIPE-SHELL` |
| One-way doors, asked about first: deleting or publishing a GitHub repository, publishing a package, `docker compose down -v`, `terraform apply -auto-approve`, `pkill node`, `rm -rf $DIR/` with a variable nothing sets | `AG-GH-IRREVERSIBLE`, `AG-PACKAGE-PUBLISH`, `AG-CLOUD-DESTRUCTIVE`, `AG-PROC-MASS-KILL`, `AG-FS-UNSET-VARIABLE` |
| Quiet ways out of the machine, asked about first: a tunnel (ngrok, cloudflared, `ssh -R`), a public gist, packages from another index or registry | `AG-NET-TUNNEL`, `AG-NET-GIST`, `AG-PACKAGE-SOURCE` |
| Questions to you instead of silent runs: destructive SQL, cloud deletions, database resets of ORMs and hosting tools (`prisma migrate reset`, `supabase db reset`, `fly apps destroy`, `vercel remove`, `heroku pg:reset`), reading `.env` or a key, running decoded text (`base64 -d \| sh`) | `AG-SQL-DESTRUCTIVE`, `AG-CLOUD-DESTRUCTIVE`, `AG-DB-RESET`, `AG-CLOUD-DELETE`, `AG-SECRET-*`, `AG-DECODE-PIPE-SHELL` |
| MCP tool calls, asked about first: destructive SQL in an argument, a tool whose name says delete, drop, destroy, purge or publish, a secret file or a protected path in a path argument. Background commands (`Monitor`) are read like shell commands, a `Glob` for secret files like a search | `AG-MCP-SQL-DESTRUCTIVE`, `AG-MCP-IRREVERSIBLE`, `AG-MCP-PROTECTED-WRITE` |
| The agent starting another Claude Code with no hooks or no permission checks (`claude --bare`, `--settings`, `--dangerously-skip-permissions`), or another agent with its approvals off (`gemini --yolo`, `codex --dangerously-bypass-approvals-and-sandbox`, `q chat --trust-all-tools`) | `AG-SELF-AGENT-NO-HOOKS` |
| The agent editing the insurance itself: git hooks, `.agent-brakes`, the settings, its own settings and the files that list its MCP servers (`.mcp.json`, `~/.claude.json`), the settings of your linter, type check and CI | `AG-SELF-*`, `AG-CHECKCFG-EDIT` |
| Changed gates running unapproved (a pulled branch edits them): the next commit stops until you read the change and approve it | fingerprint check |
| The same gates being skipped in a second `git worktree` copy | worktree gate |

A passing commit prints one line per step; `"output": "quiet"` in the settings file makes that a single line.
Every stop goes to a local journal, so after some weeks you can see which checks ever caught something. The details of
each part: [`core/insurance/README.md`](core/insurance/README.md) (the gates), [`core/agent-guard/README.md`](core/agent-guard/README.md)
(the guard, its 74 rule identifiers, `explain`, `logs`, `doctor`), [`core/STARTER_RULES.md`](core/STARTER_RULES.md) (ten
starter rules for an agent instruction file).

## What it is not

- **It catches mistakes, not attacks.** It reads command text and file paths, not what a script does once it runs, and a
  spelling nobody wrote down yet gets through. Git hooks can be bypassed by a determined person.
- **It works on top of a sandbox or a permission system, not instead of one.** A sandbox limits what a command can reach
  whatever it is called. This adds gates that cannot change without your approval, and reasons in plain words.
- **It does not review code.** A logic bug or a missing access check is for code review and CI. The secret scan knows 60
  rules and a randomness check, and still misses what has no known shape. The gates run when you commit here: commits that
  arrive by a pull or a clean merge are not checked again (`secret_scan.py --history` reads the whole history).
- **The guard speaks Claude Code's hook format of today**; the gates and the pull request check work with anything that
  uses git. It needs `git`, `bash` and `python3` (3.9 or newer, standard library only) and a UTF-8 terminal.
- **Known gaps, by name.** Uploads with `curl` and installs from `git+https://` are not asked about (on a long real history
  nearly all of them were wanted). Not read at all: `kill $(pgrep node)`, `export PIP_INDEX_URL=...` on a line of its own,
  `python -m pip` with another index, `ssh -oRemoteForward...` written as one word, a package source set in a config file;
  cmd commands, and PowerShell beyond a short list of mistakes. The full list: [`CHANGELOG.md`](CHANGELOG.md),
  [`THREAT_MODEL.md`](THREAT_MODEL.md).

Where it runs: macOS and Linux fully, Windows under Git Bash; thirteen releases since 7 December 2026, each checked on all three
in CI. Permission modes, skill shell lines and the exact versions: [`docs/TESTED.md`](docs/TESTED.md).

Found a command it gets wrong? See "Break the guard" above, or open an issue with the command as one line of JSON
([`CONTRIBUTING.md`](CONTRIBUTING.md)): it becomes a bench sample and gets fixed. Questions and ideas: Discussions.
  The license is MIT (`LICENSE`).

## Feedback

If it stops something it should not, or lets through something it should stop, send the command as one line of JSON:
see [`CONTRIBUTING.md`](CONTRIBUTING.md). A sample that breaks the guard is the most useful thing you can send.
