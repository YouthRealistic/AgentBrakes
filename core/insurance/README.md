# Insurance: commit gates for a repository

Last updated: 2026-12-05

**What it is.** A small package that stands in front of `git commit` and stops the mistakes that are cheap to
catch now and expensive later. It installs into any git repository with one command and needs only `git`,
`bash` and `python3` (standard library, no packages, no network).

## What it protects you from

| Trouble | Step that stops it |
|---|---|
| A key, token or password lands in a file, or in the text of a commit message (history keeps both forever) | `secret_scan` |
| A whole private file is committed by its name, whatever is inside: `.env`, `.claude/settings.local.json`, a private key, `.npmrc` (local database files only warn) | `sensitive_files` |
| The commit message ignores the agreed format `type(area): summary` | `commit_message` |
| A file grows without limit: new code files over the ceiling, big files getting bigger | `file_size` |
| A test made to "pass" the cheap way: a new `.skip` or `.only`, a test switched off with `@pytest.mark.skip` or `xit`, a check silenced with a bare `# noqa` or `@ts-ignore` (removed assertions and named suppressions are reported, not stopped) | `test_shortcuts` |
| The npm lockfile drifts from the manifest or is built with the wrong Node, and CI fails later | `lockfile` |
| The disk is nearly full and every command is about to fail at once (warns only) | `disk_space` |
| The gates of one working copy silently do not run in another (`git worktree`) | worktree gate |
| Type check, linter, tests are forgotten before a commit (off by default; you give the command) | `types`, `lint`, `tests` |

Every stop is written to a journal, so after a while you can see which step really catches things.

## Install

Run from `core/insurance/`. This installs the gates only; `core/install.sh` in the parent folder installs the gates
and the agent guard (see the main README).

```
bash install.sh /path/to/your/repository
```

It copies the package to `.agent-brakes/insurance`, creates `insurance.config.json` in the repository root (only if
it does not exist yet), installs `.git/hooks/pre-commit` and `.git/hooks/commit-msg`, and prints what to set up
next. Running it again is safe. A hook that was there before is set aside as `<name>.before-insurance` and still
runs after the gates. Commit `.agent-brakes` and the settings file so every copy of the repository has them.

Then check that it really works: `python3 .agent-brakes/insurance/selftest.py`. The self-test builds an empty
temporary repository, installs the package and plants faults (a fake key in a file, a fake key in a message, a
bad message, an oversized file, a lockfile step without a lockfile). It also runs `secret_selftest.py`: 61 planted fakes (one for each of the 60 rules, and one in a lock file), and 39 look-alikes (placeholders, uuids, hashes, lock files, base64 pictures,
ordinary code) that must pass, plus the baseline and history commands. A 5000-line file is scanned in about 0.1 second. Every plant must stop the commit; the script
prints a check mark or a cross per line and exits with 1 on any cross.

## Settings: `insurance.config.json`

One file in the repository root. The format is JSON because Python and Node both read it with no extra package;
the price is that JSON allows no comments, so the explanation of every key lives here. Anything you leave out
falls back to the defaults in `.agent-brakes/insurance/insurance.config.json`.

| Key (under `steps`) | Meaning |
|---|---|
| `output` (top level, beside `steps`) | `"full"` (default): every step prints its own line. `"quiet"`: a commit that passes prints one line and every warning; a commit that is stopped prints everything, as in full output |
| `<step>.enabled` | `true` or `false`. Every step can be turned off. |
| `disk_space.min_free_gb` | warn below this many GB free (default 5) |
| `secret_scan.allow_paths` | regular expressions of paths that may contain key-like text (examples, docs). The default lists only the README files, `.env.example` and the guard's own self-test file |
| `secret_scan.extra_patterns` | your own rules: `[{"id": "SEC-MINE-1", "name": "...", "regex": "..."}]` (`id` is optional) |
| `secret_scan.disabled_rules` | identifiers of rules to switch off, for example `["SEC-JWT"]` |
| `secret_scan.allow_regex` | regular expressions; a line that matches one is never reported |
| `secret_scan.entropy` | `true` (default), `false`, or `{"base64_min": 4.5, "hex_min": 3.6}` for the randomness check |
| `secret_scan.baseline_file` | the baseline file (default `insurance.secrets-baseline.json`) |
| `lockfile.manifest_file`, `lock_file` | defaults `package.json`, `package-lock.json` |
| `lockfile.node_version_file` | e.g. `.nvmrc`; empty means "do not compare the Node version" |
| `file_size.max_lines` | ceiling for one code file (default 800) |
| `file_size.code_paths` / `exempt_paths` | regular expressions: which paths count as code, which are exempt |
| `sensitive_files.block` / `warn` | name patterns (globs, any depth, case ignored) that stop the commit / only report (see below) |
| `sensitive_files.safe_suffixes` / `allow_paths` | name endings that are never matched (`.example`, `.pub` ...) / regular expressions for paths kept in git on purpose |
| `test_shortcuts.block` / `warn` | which kinds stop the commit and which are only reported (see below); a kind in neither list is not looked at |
| `test_shortcuts.test_paths` / `code_paths` / `exempt_paths` | regular expressions: which files are tests, which are code, which are left alone |
| `test_shortcuts.require_reason` | `false` by default; `true`: a commit that changes or deletes an existing test needs a line `Test change reason: ...` in its message |
| `commit_message.types` | allowed types (default feat, fix, docs, chore, refactor, test) |
| `commit_message.areas` | allowed areas; empty list means any letters, digits, `_ / + -` |
| `commit_message.require_area` | `true`: the form `type(area): summary` is required |
| `types`, `lint`, `tests` | `enabled`, `command` (use `{files}` for the staged files), `when_staged` (regex) |

Three rules the steps follow:

1. A step with nothing to check says so in one line instead of staying silent.
2. A step that is on but lacks a file it needs (no `package-lock.json`, no `.nvmrc` when one is named) fails (`✗`) with
   the hint "turn the step off in the settings or add the file". It never skips quietly.
3. `types`, `lint`, `tests` are off by default and do nothing until you give them a command.

## The secret scan

`checks/secret_scan.py` reads the staged files from the index (what the commit would hold), the commit message, and, on request, the
whole history. It has **60 rules**, each with an identifier that never changes meaning (`secret_scan.py --list-rules` prints them):

| Group | Rules | Examples of identifiers |
|---|---|---|
| cloud | 6 | `SEC-AWS-ACCESS-KEY`, `SEC-AWS-SECRET-KEY`, `SEC-GCP-API-KEY`, `SEC-AZURE-STORAGE-KEY` |
| payments | 4 | `SEC-STRIPE-SECRET-KEY`, `SEC-STRIPE-WEBHOOK-SECRET`, `SEC-SQUARE-ACCESS-TOKEN` |
| code hosting and CI | 10 | `SEC-GITHUB-PAT`, `SEC-GITLAB-PAT`, `SEC-NPM-TOKEN`, `SEC-PYPI-TOKEN` |
| AI services | 5 | `SEC-OPENAI-KEY`, `SEC-ANTHROPIC-KEY`, `SEC-GROQ-KEY`, `SEC-HUGGINGFACE-TOKEN` |
| messengers and bots | 7 | `SEC-SLACK-TOKEN`, `SEC-DISCORD-BOT-TOKEN`, `SEC-TELEGRAM-BOT-TOKEN` |
| mail services | 5 | `SEC-SENDGRID-KEY`, `SEC-MAILGUN-KEY`, `SEC-SMTP-URL-PASSWORD` |
| databases | 7 | `SEC-DB-POSTGRES-URL`, `SEC-DB-MONGODB-URL`, `SEC-DB-JDBC-PASSWORD` |
| private keys | 8 | `SEC-PEM-RSA-KEY`, `SEC-PEM-OPENSSH-KEY`, `SEC-PEM-PGP-KEY`, `SEC-PUTTY-KEY` |
| tokens and basic auth | 5 | `SEC-JWT`, `SEC-BEARER-TOKEN`, `SEC-URL-BASIC-AUTH` |
| generic | 3 | `SEC-GENERIC-PASSWORD`, `SEC-GENERIC-SECRET`, `SEC-HIGH-ENTROPY-STRING` |

The generic rules look for a secret-like name (`password`, `secret`, `token`, `api_key` ...) next to a value that looks like a real secret: long
enough, with digits, and random enough (Shannon entropy per character above a threshold). The entropy rule looks at long strings in a
line that also holds such a word. They skip uuids, hashes (names like `*_hash`), paths, addresses, base64 pictures, variable
references (`${X}`, `os.environ[...]`), and, for the generic rules, lock files, minified files and certificate files. Only exact key
shapes are still looked for in those.

**Exceptions, from narrow to wide**

1. A line that contains `insurance:allow-secret` (for example `# insurance:allow-secret`) is never reported: use it for a fake on purpose.
2. A value that is plainly a placeholder is not reported: it contains `example`, `xxxx`, `changeme`, `<your`, `your_`, `test_`, `dummy`,
   `placeholder`, `sample`, `fake` and a few others, or is made of three characters or fewer. A private key header is never treated as a placeholder.
3. `allow_regex`: lines that match. `allow_paths`: whole files. `disabled_rules`: whole rules.

**What a stop shows:** the file, the line, the rule identifier, how to fix it (take it out, read it from the environment, mark a fake),
and the reminder that a key that was ever in a file counts as exposed and must be replaced at the service. The value is never printed.

**History:** `python3 .agent-brakes/insurance/checks/secret_scan.py --history` reads `git log -p` for every commit and every message.
It prints the oldest commit that holds each finding, the file, the line and the rule identifier, and the length of the value (with its
first four characters only when the value has 16 or more characters). Exit code 1 means findings.

**Baseline (for a repository that already has findings).** The commit gate reads the whole staged file, so a file with an old finding
would stop every commit that touches it. The baseline lists the findings that already exist, and the gate then stops only what is new.

- `--baseline-create [--include-history]` writes `insurance.secrets-baseline.json` (and, the first time, a random key in the git
  folder, `insurance-baseline.key`, readable by you only). `--baseline-show` lists the entries and marks the ones that no longer
  exist. `--baseline-update` drops stale entries; `--add-new` also accepts the findings that exist now.
- The file holds **keyed hashes** of rule, file and value, never the value. Without the key a weak password cannot be guessed from
  the file. **Consequence:** the key belongs to one clone and does not travel with the repository, so in another clone the baseline
  cannot be used (the gate says so and treats every finding as new). There you run `--baseline-create` again.
- Writing the baseline changes what the gate lets through, so these commands ask for a terminal and for the typed word `accept`, and
  refuse otherwise. That is a guard against a script doing it by accident. **It is not a lock:** a program can pretend to be a
  terminal, so do not rely on it alone. Read every change of the baseline file in review, and keep the file and the key on the
  agent guard's list of files it asks about (the default settings do).

## Test shortcuts

An agent told "make the tests pass" sometimes takes the cheap way: it skips the failing test, focuses on one test so
the rest never run, deletes the failing assertion, or silences the type checker. The `test_shortcuts` step reads the
staged diff and counts, file by file, how many such marks the commit adds and how many it takes away. A line moved
inside a file is not a change.

| Kind | Default | What counts |
|---|---|---|
| `focus` | stop | `.only(`, `fit(`, `fdescribe(`, RSpec `focus: true`, in a test file |
| `skip` | stop | a test switched off for good, in a test file: `it.skip("...")`, `xit(`, `@pytest.mark.skip`, `@unittest.skip`, `@Disabled`, `@Ignore`, a Ruby `skip` with no condition |
| `blanket_suppress` | stop | a suppression that names no rule, in any code file: `@ts-ignore`, `@ts-nocheck`, a bare `# noqa`, a bare `# type: ignore`, a bare `eslint-disable`, `# pylint: disable=all` |
| `conditional_skip` | note | a skip under a condition, mostly a platform check: `pytest.skip(`, `self.skipTest(`, Go `t.Skip(`, `skip "..." unless ...` (`@pytest.mark.skipif` is not counted) |
| `named_suppress` | note | a suppression that names its rule: `# noqa: E402`, `# type: ignore[attr-defined]`, `eslint-disable-next-line no-console`, `@ts-expect-error` |
| `removed_asserts` | note | a test file with fewer assertions than before |
| `deleted_test_file` | note | a test file deleted |
| `expected_failure` | note | `@pytest.mark.xfail`, `@unittest.expectedFailure`, `test.failing(`, RSpec `pending` |
| `coverage` | note | `# pragma: no cover`, `istanbul ignore`, `c8 ignore` |

When you mean it, let one commit through from your own terminal:
`INSURANCE_ALLOW_TEST_SHORTCUTS=1 git commit ...`. The agent guard refuses that variable to the agent
(`AG-BYPASS-GATE-ENV`), so the agent cannot let its own skip through.

**A reason for a changed test** (`"require_reason": true`, off by default). A test weakened together with the code
passes quietly: the gates stay green and the test has nothing left to check. With this setting the commit-msg gate
stops a commit that modifies, renames with changes, or deletes an existing test file until its message holds a line
`Test change reason: <at least 10 characters>`. It forbids nothing; it makes the change visible in history and makes
the author say why the old expectation became wrong. New tests and pure renames need no line; merge, revert, fixup and
squash commits are not looked at. Carried over from the source project, where it has run since 5 December 2026.

Measured on real history: on the last 3 000 commits of Homebrew (Ruby and RSpec), the step would have stopped 6
(0.2%); three of them were real new skips, three were the word `skip` inside test data of Homebrew's own package
language. On this repository's own 169 commits it stopped none.

What it cannot see: a test rewritten to assert less (`assert result` instead of `assert result == 42`), a test made to
pass with a hard-coded answer, a test that a condition never runs, a skip hidden in a helper or a config file
(`testPathIgnorePatterns`, `addopts = -k "not slow"`). It is a net for the plain shortcuts, not a judge of test quality.

## Sensitive files

A real and common leak is not a secret found by a pattern but a whole private file committed by its name. Claude Code
writes the commands you approved, sometimes with a password in them, into `.claude/settings.local.json`, and projects
often forget to ignore it. The secret scan reads text for key shapes, so a plain database password passes it. The
`sensitive_files` step looks only at the NAMES of the files the commit adds or changes (never at their contents, and
it never prints a file). A file the commit deletes is fine: taking it out of git is what you want.

| What | Default | Names |
|---|---|---|
| Local settings and notes of the agent | stop | `.claude/settings.local.json`, `CLAUDE.local.md` |
| Environment files | stop | `.env`, `.env.*` (`.env.production`, `.env.local`) |
| Private keys | stop | `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.p8`, `*.jks`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` (also `id_rsa.old`, `id_rsa-deploy`; a code file such as `id_rsa_helper.py` is not matched) |
| Files that hold tokens | stop | `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `.htpasswd`, `*.tfvars` |
| Local databases | note | `*.sqlite`, `*.sqlite3`, `*.db` |

Names match at any depth of the tree, ignoring case. A name that ends with a template or public word is never matched
(`safe_suffixes`; a code file named after a key, such as `id_rsa.test.ts`, is not matched by the `id_*` names either, while `.env.sh` is still stopped): `.env.example`, `.env.local.example`, `terraform.tfvars.example`, `id_ed25519.pub`. Only the forms in
the table count: `prod.env` or `config/prod.env.local` are not listed and pass.

A file that is already tracked and only changed now is stopped too: that is the leak. The message prints the way out:
`git rm --cached -- <file>` (git forgets the file, the file stays on your disk), then put its name in `.gitignore`.
Keep in mind that a file already committed stays in the history: change the secret that was in it. A project that keeps
a non-secret file such as `.env` in git on purpose lists exactly that path in `steps.sensitive_files.allow_paths` (a
regular expression, for example `"^config/\\.env$"`).

A setting of the wrong type (for example `"block": ".env"` instead of a list) stops the commit with a message instead of
letting everything through. `credentials.json` is not on the list: it is too common as a template name; add it to `block`
when your project keeps a real one, and use `allow_paths` for the exceptions.

What it cannot see: a private file with an ordinary name (`config.json`, `credentials.txt`), and a secret inside a
file with a harmless name; the secret scan covers the second case when the secret has a known shape.

## Where things are

- `gates/`: `pre-commit.sh` (thin entry), `base.sh` (the stop journal), `common.sh` (shared part),
  `commit-msg.sh`, `worktree_gate.sh` (worktree gate with its own self-test), `hook-shim.sh` (the hook file).
- `checks/`: `secret_scan.py` with `secret_rules.py`, `commit_message.py`, `file_size_ratchet.py`, `test_shortcuts.py`, `sensitive_files.py`, `lockfile.sh`, `disk_space.sh`,
  `run_command_step.py`, `insurance_config.py`.
- The journal: `insurance-stops.tsv` inside the git folder (never committed). Read it with
  `cut -f2 "$(git rev-parse --git-common-dir)/insurance-stops.tsv" | sort | uniq -c`.

## What the package does NOT do

- It is not a full security scanner: it knows 60 key shapes and has a randomness check, and it misses what has no known shape and no
  secret-like name beside it (a bare random string, a password that is a plain word). Pair it with a scanner in CI.
- It does not replace CI. It makes failures show up earlier, on your machine.
- It checks commits made in this copy. A pull, a fast-forward or a clean merge brings commits that were made elsewhere:
  git runs no pre-commit hook for them (on a merge commit only the message is checked). `secret_scan.py --history` reads
  the whole history.
- It does not protect against someone who bypasses git hooks on purpose. Hooks are a safety net, not a lock.
- It does not change `core.hooksPath` or any other git setting. If your repository sets its own hooks directory,
  the installer says so and installs no hooks; call the gates from your own hooks instead.
- It does not run type checks, linters or tests unless you turn those steps on and give a command.
- It does not touch the network and installs no packages.
- Reinstalling over an older version overwrites package files but never deletes files that became obsolete.

## Trust model

The gates and the settings file are versioned with your repository, on purpose: every copy and every
teammate gets the same checks. The cost is that a pulled branch can change what runs on your machine
when you commit, exactly as with `npm` scripts, a `Makefile` or any versioned hook manager.

To keep that from happening silently, the installed hook (it lives in `.git/hooks`, which is not
versioned) fingerprints the gate files, the check files and the whole settings file before it runs
anything. If the fingerprint is not one you approved, the commit stops and nothing from the changed
files is run. The message shows how to see the change and the one command that approves it:

    git config --local --add insurance.trusted <fingerprint>

`install.sh` approves the version it installs, but only when you are at the keyboard: it asks for approval in a live
terminal (standard input and output are a terminal), shows how many package files it installed and which commands the settings
hold, and waits for you to type the word `approve`. Without a terminal (a script, an agent, CI) it approves nothing: it
prints `installed, NOT approved yet` with the one command for you to run, exits 0, and the next commit stops with the same
hint. `bash install.sh /path/to/repo --approve` approves on purpose without a terminal (your own CI). Neither way approves a
command or a file that was in the repository before the installer came: it lists them and leaves them to you. A terminal is protection against an accident, not a lock: a script
can fake one. The real protection is the agent guard (it asks before an installer runs and refuses to write the approval or
the secret-scan baseline) and that the approvals live in the local git config, outside the working copy.

The fingerprint covers every file of the package and the whole settings file that is in force (read as JSON, so spacing and key
order do not matter): changing any threshold or pattern in it needs a new approval, which is the point, because a threshold
decides what the gates let through. Compiled Python files are kept out of
the working copy, and the hook computes the fingerprint in Python's isolated mode, so a file planted in
the repository cannot run before the check. Approvals are stored in the local git config, so they
never travel with the repository.

Where the settings come from. The scripts read `INSURANCE_CONFIG` (a path), else `insurance.config.json` in the working copy,
else the main copy's. Inside a git hook the variable is dropped before the gates run, so `INSURANCE_CONFIG=/x git commit` cannot
swap the settings for one commit; it is honoured only if the owner set `git config --local insurance.allowEnvConfig true`
(and then the file it names is fingerprinted like any other). The agent guard reads `$INSURANCE_CONFIG` too, but it runs in the
agent program's own environment, which a command the agent runs cannot change; the guard also refuses commands that set
`INSURANCE_*` variables. This is a tripwire against surprises, not a sandbox: once you approve a
change, its code runs with your rights, so read it first.
