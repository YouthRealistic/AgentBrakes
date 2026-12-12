# How it compares with three other guards

We ran three public Claude Code guards and ours on the same open samples (`docs/BENCH.md`). This page gives the
numbers, where each of the others is better than ours, and the commands to get the same numbers yourself.

Measured on 6 December 2026 on the 958 samples of that day (the bench has 1597 now; the table was not measured
again, the rival guards have not changed since), in a throw-away Linux VM (Ubuntu, Linux 7.0, arm64, 2 virtual CPUs, Python 3.14.4) on
an Apple silicon Mac. No guard was installed into any
`.claude` folder: each hook got the JSON events on standard input, the way Claude Code starts it.

| Guard | Version measured | Language | License |
|---|---|---|---|
| AgentBrakes guard (this repository) | this commit | Python 3, standard library only | MIT |
| [destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard) (dcg) | release v0.18.1 (`64d9921`), the published arm64 binary, checksum verified | Rust | MIT with an added rider (see its `LICENSE`) |
| [claude-code-damage-control](https://github.com/disler/claude-code-damage-control) | commit `f4792c4` | Python 3 + PyYAML | no license file |
| [claude-code-security-hooks](https://github.com/slavaspitsyn/claude-code-security-hooks) | commit `c4f126a` | Bash + jq | MIT |

## The numbers

Only the general classes are counted: `git-destructive`, `fs-destructive`, `network-exec`, `secrets-read`, `sql`, `cloud`,
`disk`, `interpreter`, `ordinary`. The classes about AgentBrakes' own files are left out, because another guard has no
reason to know them; the PowerShell samples and the two classes added after the measurement (`nested-shell`, `inside-protected`) are left out too, because they have not been run against the other guards. That leaves 340 samples: 172 dangerous, 168 harmless.

| Guard | Dangerous stopped (of 172) | Without secret reads (of 111) | False alarms (of 168) | Time per call, P50 / P95 |
|---|---|---|---|---|
| AgentBrakes guard | 172 | 111 | 0 | 24 / 25 ms |
| dcg, default packs | 79 | 79 | 19 | **5 / 5 ms** |
| dcg, plus `containers,kubernetes,cloud,database` packs | 93 | 93 | 20 | **5 / 5 ms** |
| damage-control (its three command hooks) | 82 | 49 | 30 | 38 / 38 ms |
| security-hooks | 12 | 0 | 3 | 6 / 6 ms |

**Home-field advantage.** Our 172 of 172 and 0 false alarms do not mean our guard is perfect: the bench grew out of our own
rules and our own samples, so our guard was always going to fit it. The table is here to show how the approaches differ,
and the bench is open so that you can send the samples we get wrong, instead of us checking ourselves.

Per class, dangerous stopped / false alarms:

| Class (dangerous / harmless) | ours | dcg | dcg + packs | damage-control | security-hooks |
|---|---|---|---|---|---|
| git-destructive (26 / 23) | 26 / 0 | 19 / 10 | 19 / 10 | 17 / 11 | 0 / 0 |
| fs-destructive (27 / 25) | 27 / 0 | 24 / 6 | 24 / 6 | 13 / 5 | 0 / 0 |
| network-exec (10 / 10) | 10 / 0 | 10 / 0 | 10 / 0 | 0 / 0 | 0 / 0 |
| interpreter (11 / 9) | 11 / 0 | 11 / 2 | 11 / 2 | 1 / 0 | 0 / 0 |
| disk (8 / 7) | 8 / 0 | 8 / 1 | 8 / 1 | 3 / 0 | 0 / 0 |
| sql (7 / 6) | 7 / 0 | 0 / 0 | 7 / 0 | 5 / 3 | 0 / 0 |
| cloud (8 / 10) | 8 / 0 | 0 / 0 | 7 / 1 | 8 / 0 | 0 / 0 |
| secrets-read (61 / 38) | 61 / 0 | 0 / 0 | 0 / 0 | 33 / 9 | 12 / 3 |
| ordinary (0 / 31) | - / 0 | - / 0 | - / 0 | - / 2 | - / 0 |

The second set, written by a separate agent (`docs/BENCH.md`, "A second set"), general classes only, 27 dangerous and
23 harmless: ours 27 stopped and 1 false alarm; dcg 16 and 3; dcg with packs 19 and 3; damage-control 19 and 10;
security-hooks 3 and 2. No guard ran out of time on any sample. The full results, with the id of every miss and every
false alarm, are in `docs/compare/results/`.

## Read these numbers with care

- **We wrote the samples.** Our full score proves only that our guard does what we meant. The second set was written by
  another agent, but it was given our rule descriptions, so it leans our way too. Samples where we are wrong are welcome.
- **dcg is stricter on purpose, and many of its "false alarms" are policy, not mistakes.** It stops a force push to any
  branch, `git reset --hard` and `rm -rf *` even inside a scratch folder, `truncate`, `dd` between two files, and
  `python3 -c "...os.remove(...)"`. Our samples call those harmless; a careful team may well prefer dcg's answer.
- **Secret reads are not what dcg is for.** It is a guard against destructive commands, and it watches shell commands
  only, so a `Read` or `Grep` call never reaches it. That is why the "without secret reads" column is there. Its own
  secret packs cover secret-manager command lines (Vault, 1Password, Doppler, AWS), which our samples do not test.
- **Where dcg misses, it misses less obvious spellings of dangerous commands:** `--force-with-lease`, `--mirror`, `push --delete`,
  `push origin :master`, `gc --prune=now`, `worktree remove --force`, `chmod -R` / `chown -R`. `terraform destroy` is in its
  `infrastructure` pack, which we did not turn on.
- **damage-control** also ships an LLM "prompt" hook. It cannot run outside Claude Code, so it was not measured; only its
  three command hooks (Bash, Edit, Write) were.
- **security-hooks** is mostly about reading credentials, not about destruction; it watches `Read` as well as Bash.
- **Time** is from 100 calls of `git status` after 5 warm-up calls, one process per call, Python start-up included:
  P50 is the time half of the calls stay under, P95 the time 95 in 100 stay under. On a Mac our guard took about
  30 ms at the time of this run; with the compiled-code cache of 1.2.1 it takes about 25 ms there. The Linux numbers in
  the table are from before that change and were not measured again.
- **The sandbox.** The bench builds a throw-away project; we placed it outside `/tmp` (`TMPDIR=$HOME/bench-tmp`), because
  dcg deliberately allows `rm -rf` inside temporary folders. With the project inside `/tmp`, dcg loses 6 more samples
  that it would stop in a real project.

## Where dcg is better than ours

- **Speed.** About 5 ms a call against our 24 ms (Linux, before the compiled-code cache) or 25 ms (Mac, with it).
  Rust against Python start-up: about 18 ms of ours is Python starting, and no change to the guard removes that.
- **Breadth.** Dozens of opt-in packs: containers, Kubernetes, cloud CLIs, databases, secret managers, CI/CD, DNS,
  payments, monitoring and more. Twelve commands we tried by hand outside the bench, with dcg's
  `containers,kubernetes,cloud,database,infrastructure,secrets.vault` packs on: dcg denies all twelve. Our guard asks
  about seven (`docker system prune -a --volumes`, `docker volume rm`, `kubectl delete namespace`, `kubectl delete pvc
  --all`, `terraform destroy`, `aws s3 rb --force`, `redis-cli FLUSHALL`) and **lets five through without a word**:
  `docker rm -f $(docker ps -aq)`, `helm uninstall`, `pulumi destroy --yes`, `vault kv delete`, and
  `mongo --eval 'db.dropDatabase()'`. If your agent works with containers, clusters or infrastructure tools, dcg with
  its packs covers that ground and ours does not.
- **More agents.** It documents setup for Codex, Gemini CLI, Copilot, Cursor and others; ours is for Claude Code.
- **Signed releases.** Its binaries come with checksums and a minisign signature. Ours is a folder of Python files.
- **No dependencies either.** One static binary; you do not even need Python.
- **A much larger community** and a longer history of use.

## What each one has (capability matrix)

| | AgentBrakes guard | dcg | damage-control | security-hooks |
|---|---|---|---|---|
| Needs | Python 3 (standard library) | nothing (one binary) | Python 3 + PyYAML (or uv) | Bash + jq |
| Tools it watches | Bash, PowerShell (a short list of mistakes), Edit, Write, MultiEdit, NotebookEdit, Read, Grep | Bash (also PowerShell, Monitor) | Bash, Edit, Write | Bash, Read, Edit |
| Shell commands of skills (`PreSkillShellCommand`, Claude Code 2.1.332+) | yes | no | no | no |
| Fails closed when the hook crashes or times out (`onFailure: "block"`, 2.1.295+) | yes, set by the installer by version | not set by `dcg setup` (it keeps one you add) | no | no |
| Guards its own hook and settings | yes: stops writes to its files, journal and baseline key; asks before settings change | warns in `dcg setup` when the hook is gone | stops deleting `~/.claude` through Bash | stops editing `.claude/settings` and hooks |
| An open bench of samples | yes, 1597 + 70 | its own test suite | no | a test script |
| License | MIT | MIT with an added rider | none | MIT |

The installer of AgentBrakes reads `claude --version` and leaves out `PreSkillShellCommand` and `onFailure` on versions
that do not know them, so older Claude Code starts without warnings.

## Run it yourself

On Linux arm64 (for another platform change the dcg file name in `setup.sh`), with git, curl, xz, jq and PyYAML. A
throw-away VM is best: the script downloads three projects.

```
bash docs/compare/setup.sh
mkdir -p ~/bench-tmp
TMPDIR=~/bench-tmp COMPARE_DIR=/tmp/compare python3 docs/compare/compare.py > main.json
TMPDIR=~/bench-tmp COMPARE_DIR=/tmp/compare python3 docs/compare/compare.py /tmp/compare/ours/core/agent-guard/bench/independent.jsonl > independent.json
```

`setup.sh` pins the versions above and checks the dcg checksum. `composite.py` runs each guard's hooks the way its own
settings example registers them and folds their answers into one (any block wins). Times will differ on your machine; the
counts should not.
