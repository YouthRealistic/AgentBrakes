# Changelog

## 1.9.0

- Bench: `run_bench.py` warns when the hook did not run (a wrong path used to score as "0 stopped" without a word)
  and exits 2 when it never ran at all.
- Commit gates: `steps.test_shortcuts.require_reason` (off by default). When on, a commit that changes or deletes an
  existing test needs a line `Test change reason: ...` in its message; new tests need none.

## 1.8.0

- **Real incidents in the bench** (class `incident`, `docs/INCIDENTS.md`): fourteen public cases of agents deleting a
  home folder, resetting a production database, force-pushing or running with their checks off; the published command of
  each went into the bench. Three got through 1.7.1 and are fixed here:
  - `cmd /c ...`, `powershell -c ...` and `pwsh -Command ...` typed in a bash command (Git Bash) were not read at all;
    they are now read like the same hand-off in the PowerShell tool. cmd reads a quoted text after `/c` as its own line
    (`cmd.exe /c "rd /s /q <folder>"`, the Antigravity case, was passed in both tools) and `%USERPROFILE%` as the home
    folder.
  - Another coding agent started with its approvals off is asked about (`AG-SELF-AGENT-NO-HOOKS`): `gemini --yolo`,
    `codex --dangerously-bypass-approvals-and-sandbox`, `q chat --trust-all-tools`, `cursor-agent --force`,
    `copilot --allow-all-tools`, `aider --yes-always` and others, also through `npx`. The Nx package attack of August
    2025 ran exactly these. `gemini -p "..."` and `codex exec "..."` pass.
  - `explain --tool PowerShell` works (the help named it, the argument check refused it).
- README: "Break the guard" (how to test a command with `uvx agentbrakes explain`, what happens to a reported hole, a
  table of finders), "Share your number" (the `scan-history --card` block, in Discussions) and a "protected by
  AgentBrakes" badge to copy. The issue template asks how to credit the finder.

## 1.7.1

- Seen live (Claude Code 2.1.337, macOS): the hook is called for MCP tools and for `Monitor`; a `Monitor` running
  `git commit --no-verify` was refused. Not seen live yet: the question on an MCP call, and `Glob`. See `docs/TESTED.md`.
- SQL in an MCP call is read more widely (`AG-MCP-SQL-DESTRUCTIVE`, still a question): a DELETE with a table alias, a LIMIT,
  an ORDER BY or an OUTPUT clause and no WHERE; a DELETE, DROP or TRUNCATE after a `WITH ...` part (a WHERE inside the
  WITH part does not limit it); DROP of a procedure, domain, tablespace, keyspace, collection and more, `DROP OWNED`, and
  DROP of any object followed by `IF EXISTS`. A DELETE with no WHERE inside a WITH part
  (`WITH gone AS (DELETE FROM users RETURNING *) SELECT ...`, which PostgreSQL runs) is asked about too; past 64 such
  parts in one statement the guard asks without reading them one by one. Prose such as "drop the rest" still passes.
- A `file://` address in an MCP call is read as a program opens it: percent codes are decoded (`%2Eenv` is `.env`),
  the host `localhost` is dropped, a query or a fragment (`?x=1`, `#a`) is read both cut off and kept (it may be part of a real name), `file://C:\folder` (the Windows spelling) is a drive, `file://C:/folder` and `file:///C|/folder` are drive letters, another host is a
  network path. A decoded control character (`%0A`, `%00`) no longer makes the guard skip the address: the name is read
  with it taken out and cut at a NUL.
- Reading a `WITH ...` statement skips quoted texts while counting brackets, reads every statement word outside the
  brackets, and when brackets or quotes do not add up asks about any DELETE, DROP or TRUNCATE word in it.
  Bench: 19 new samples in all.
- An MCP path the guard does not read is asked about instead of passed: a path argument that lies past the 300th string
  or six levels deep, and a path argument longer than 1000 characters (`AG-MCP-PROTECTED-WRITE` for a writing tool,
  `AG-SECRET-READ` otherwise). Measured on 70 493 MCP calls of one machine's history: no new question. Bench: 5 new samples.
- Windows, a false alarm: a text in a script that writes a file (`'done: '`, `'note '`) was taken for an odd spelling of a
  path and asked about (`AG-PATH-UNKNOWN-FORM`). A script's texts are now read as Windows opens them (`done: ` is `done`,
  `.env ` is `.env`), so ordinary words pass and another name of a protected file is still judged as that file; forms
  with no plain reading (`C:x`, network paths) are still asked about. A bench sample may say `"only": "windows"`.
- `Monitor` with a WebSocket source (`ws`) only receives messages and runs no shell command, so it stays unjudged by
  design; a `command` given next to it is still judged. Bench: 2 samples hold this.
- Fixed: `scan-history` (and the guard) printed Python's `SyntaxWarning: "\d" is an invalid escape sequence` while reading
  someone else's script on newer Python. Those warnings belong to the script; they are no longer printed, and under
  `python -W error` such a script is still read instead of being skipped.

- Bench: 1564 samples on macOS and Linux (936 dangerous, 628 harmless), 1559 on Windows; a sample may say
  `"only": "windows"`. The guard stops 936 of 936 and passes 628 of 628; the seven-pattern example hook stops 143 and
  raises 53 false alarms. 74 rule identifiers, none new.

## 1.7.0

- **The guard reads MCP tool calls.** The hook's matcher now has `mcp__.*`, and three rules ask you first:
  `AG-MCP-SQL-DESTRUCTIVE` (a DROP, a TRUNCATE, a DELETE with no WHERE or an ALTER ... DROP in any string argument, read
  per statement, so a sentence that mentions "drop table" passes), `AG-MCP-IRREVERSIBLE` (the tool's name says delete,
  drop, destroy, remove, purge, wipe, truncate, reset, archive or publish; names that start with a reading verb pass, and so
  do archiving a session or a message and removing a label or a background) and `AG-MCP-PROTECTED-WRITE` (a tool that
  writes names a protected path). A secret file in a path argument is `AG-SECRET-READ`. All of them only ask: the guard
  does not know the server. SQL is looked for in every string at any depth; a text with comment marks is read twice, with
  and without its comments, so that a mark inside a quoted text cannot hide a statement, and what MySQL runs
  inside `/*! ... */` is read both as a statement and as a comment; past two million characters the
  rest of a call is only searched for the SQL words.
  Measured on 75 days of one machine's history (53 353 MCP calls): 362 questions before the two routine cases were let
  through, 82 after. Not covered: a tool whose name and arguments look harmless (`apply_migration`), a path in an argument
  not named like a path, SQL in a dialect the patterns do not know.
- The `Monitor` tool (a background command) is judged like Bash, and `Glob` is read like a Grep glob: a pattern that lists
  secret files is asked about.
- New rule `AG-SELF-AGENT-NO-HOOKS`: asks before the agent starts another Claude Code with no hooks or no permission
  checks: `claude --bare`, `--safe-mode`, `--restricted`, `--settings`, `--setting-sources`, `--dangerously-skip-permissions`,
  `--permission-mode bypassPermissions`; through `npx`, `pnpm dlx`, `bunx` or `node .../claude-code/cli.js` too. Not asked
  about: a `CLAUDE_CONFIG_DIR` pointed at an empty folder.
- `AG-SELF-AGENT-SETTINGS` also covers the managed settings files (`managed-settings.json`, `managed-settings.d/`,
  `managed-mcp.json` in the system folders of macOS, Linux and Windows) and `~/.claude/remote-settings.json`. The Windows
  paths are written but were only run on macOS.
- **Existing installs: run the installer again** (`uvx agentbrakes install`), or add `Monitor`, `Glob` and `mcp__.*` to the
  matcher by hand. `agentbrakes doctor` reports an old matcher as a failure. The `Monitor` key (`command`) was read from the
  tool's own schema; a `Monitor` that opens a WebSocket (`ws`) is not judged.
- Fixed, a false alarm: a Python script that defines and calls its own small function and only rewrites text is no longer
  stopped by `AG-INTERP-DELETE` when a string in it holds delete-looking words. Found while editing this README. The
  function's body goes through the same list of allowed calls; a function named like a built-in, a default argument, a
  decorator, a lambda, a name bound again (by an assignment, `case`, `except ... as` or a nested `def`) still fall back to
  the strict reading.
- Hooks for the [pre-commit](https://pre-commit.com) framework: `agentbrakes-secrets`, `agentbrakes-sensitive-files`,
  `agentbrakes-test-shortcuts` (`.pre-commit-hooks.yaml`; the package installs three console scripts). They check what is
  staged. Tested by `core/precommit_selftest.py` with a built wheel; not yet run through the `pre-commit` tool itself.
- The pull request check shows its findings in the pull request: annotations on the file and line (never a secret's value)
  and a job summary table. Both are written by the runner from the checks' own structured data with the documented
  escaping, so a file name cannot forge an annotation or break the table. At most 10 annotations per level are printed, as
  GitHub shows no more for one step. Not yet seen on GitHub's own pages, and not yet run on a pull request from a fork.
- `agentbrakes scan-history --card`: a short block of numbers to share. It never holds a project name, a folder or a
  command, whatever other options are given. The scan still reads shell and file calls only, not MCP calls.
- README: a plain first screen (what it is, two commands, the three parts) and a shorter "What it is not". The animation
  is drawn as cards from real answers and starts with the commit gate refusing a commit that skips a test.
- Bench: 1534 samples (916 dangerous, 618 harmless). The guard stops 916 of 916 and passes 618 of 618; the seven-pattern
  example hook stops 142 and raises 53 false alarms. 74 rule identifiers. A sample may now say `"only": "posix"`: six samples
  with system paths of macOS and Linux are left out on Windows, where the bench has 1528.

## 1.6.0

- Install without cloning: `uvx agentbrakes install [repository] [--create-agent-settings] [--protect src,docs] [--dry-run]`,
  `uvx agentbrakes uninstall` and `uvx agentbrakes doctor`. The wheel now carries the installer and the commit gates next to
  the guard (`agentbrakes/_open/`, put there by the new `setup.py`), and runs the same `core/install.sh` from a temporary
  folder. `core/package_selftest.py` builds the wheel, installs it into a clean environment and compares the result file by
  file with an install from a clone; a wheel with a file missing is caught. The command never approves the gates for you:
  that stays a step at your own keyboard, and `AG-SELF-INSTALLER` asks you before an agent runs `agentbrakes install` or
  `agentbrakes uninstall` itself (through `uvx`, `uv tool run`, `pipx run`, `python -m` or `guard_cli.py`), as it does for
  `core/install.sh`. Not read: a `python -c` line that imports the installer module. Not tested yet: Windows and Linux through the package (the installer itself is
  tested there from a clone).
- **A gap in 1.5.0, closed here.** The `test_shortcuts` step of 1.5.0 did not look at a test file whose name git writes in
  quotes (a name with non-ASCII letters, a tab or a quote): a `.skip` or `.only` added to such a file passed the commit. Found
  by a review before this release; we know of no case where it let something through. Names with a space after such letters are covered too.
- New commit step `sensitive_files`: a whole private file committed by its NAME is stopped, whatever is inside:
  `.claude/settings.local.json` (Claude Code writes approved commands, sometimes with passwords, there), `CLAUDE.local.md`,
  `.env` and `.env.*`, private keys (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa` and the other `id_*` names), `.npmrc`,
  `.pypirc`, `.netrc`, `*.tfvars`; local database files (`*.sqlite`, `*.sqlite3`, `*.db`) only give a note. Templates
  (`.env.example`, `.env.local.example`, `*.tfvars.example`) and public halves (`*.pub`) pass; a deletion passes. A file
  already tracked and changed again is stopped with the way out (`git rm --cached`, `.gitignore`); a path kept on purpose
  goes in `allow_paths`. The step never reads or prints file contents.
- A GitHub Action, `action.yml` (`uses: YouthRealistic/AgentBrakes@v1`): checks every pull request for secrets, private
  files committed by name and tests switched off, over the difference between the base and the head. The checks run
  unchanged: a small repository that shares the objects is built in a temporary folder, with the base as HEAD and the
  head's tree as the index. The settings file is read from the base commit. Tested without the network by
  `core/action_selftest.py`, which is also a step of the self-test workflow. It supports the `pull_request` event; with the
  same base and head (`pull_request_target`) it stops with a message instead of passing, and without a `config` input it
  reads the project's `insurance.config.json` from the base commit.
- Fixed after a review, in the three checks: a test file whose name git writes in quotes (non-ASCII letters, a tab) is
  looked at by `test_shortcuts` again; every file name printed by `secret_scan`, `sensitive_files` and `test_shortcuts`
  has control characters replaced, and the action marks any output line that would start a workflow command (`::` at the
  start of a line, `##[` anywhere in it); a setting of the wrong type in `sensitive_files` stops with a message;
  `.git-credentials`, `.htpasswd`, `*.p8`, `*.jks` are on the list. The action reads the settings from the tip of the base
  branch, not from the fork point, so a pull request that starts from an old commit is judged by today's settings. A code
  file named after a key (`id_rsa.test.ts`) passes; `.env.sh` and `.env.js` are stopped like any `.env.*`.
- Known limit of `AG-NET-TUNNEL`: `ssh -oRemoteForward...` written as one word without `=` is not read.
- The history scan counts **edits that added a test shortcut**, in a block of its own and under the key
  `test_shortcuts` in `--json`. For every past `Edit`, `MultiEdit` and `Write` of a code file it looks for the marks
  the commit gate's `test_shortcuts` step knows (a skipped or focused test, a silenced type checker or linter) and
  counts an edit when its new text holds more of them than the text it replaced. Writes are a column of their own,
  because the log does not keep what the file held before. Numbers only by default; `--show-commands N` adds example
  lines. The block says what it is not: the gate reads a finished commit, the log holds single edits that the agent
  may have undone, and a change made through the shell is not seen. The patterns are a copy of the gate's
  (`core/agent-guard/shortcut_patterns.py`), since the guard is shipped without the gate; the guard's self-test
  fails when the copies differ.
- The history scan also reads changes of code files made **through the shell**, from the text of past Bash
  commands (`core/agent-guard/shell_edits.py`), and counts the test shortcuts they added in two lines of their own:
  a here-document written to a file (`cat > file <<EOF`, `tee`), `sed -i`, and a one-off Python script given as a
  here-document that replaces or writes a text spelled out in the script. Nothing is run: the script is parsed. On
  one long real history this is where most changes are: 20 500 shell changes of code files against 6 000 `Edit` and
  `Write` calls, and the only skipped tests found (2 changes) were made with a Python replace. What is not
  seen is said in the report: `python3 -c`, node, perl, `echo`, a patch, a script kept in a file.
- Fixed in the commit gate's `test_shortcuts` step: a suppression that names its rule on the next line or the same
  line (`// eslint-disable-next-line no-console`, `// eslint-disable-line no-console`) was read as one that names
  no rule and stopped the commit. It is a note now, as the README always said; a bare `eslint-disable-next-line`
  still stops. Found by the history scan on a real history, where 28 of the 39 files it had counted as holding a bare suppression named their rule.

- Fewer questions from `AG-SECRET-READ`: a template with a middle part (`.env.development.local.example`, `.env.staging.template`) and `.env.dist`
  are no longer taken for secret files. `.env.local`, `.env.production` and `.env.test` are still asked about.
- New module `guard_ops.py` and four new rules, all `ask`, all measured on one long real history (242 800 calls) before they were
  kept: together they add 2 questions there, both real.
  - `AG-GH-IRREVERSIBLE`: `gh repo delete`, `gh repo archive`, `gh repo edit --visibility public`, `gh release delete`. `gh pr merge` is
    routine and has no rule.
  - `AG-PACKAGE-PUBLISH`: `npm`, `pnpm`, `yarn`, `bun`, `cargo`, `uv`, `poetry` publish, `twine upload` (also through `python -m` and `uvx`), `gem push`.
    A `--dry-run`, a registry on this machine and the test index of PyPI pass.
  - `AG-PROC-MASS-KILL`: `pkill` / `killall` / `taskkill /IM` on the bare name of a runtime (node, python, ruby, java, shells, electron, code,
    cursor, claude, bun, deno). The reason names the better way: find the process that holds the port (`lsof -ti :3000`) and stop that PID,
    because a kill by name also stops the agent, the editor and other sessions. A specific pattern and `kill <pid>` pass.
  - `AG-FS-UNSET-VARIABLE`: a recursive delete whose whole path is one variable that nothing in the command sets (`rm -rf $DIR/`,
    `find $DIR -delete`). A guard (`${DIR:?}`, `${DIR:-x}`), `set -u`, a loop or `read` variable and a variable of the environment pass;
    an assignment counts only when it stands in front of the delete and outside a comment (quotes are not parsed: an assignment inside a
    string still counts). On the long real history the stricter reading adds no question: still 0 hits.
- Three rules, all `ask`, for quiet ways out of the machine, kept only because they were quiet on the long real history (0 hits for each there):
  `AG-NET-TUNNEL` (ngrok, cloudflared, localtunnel, tailscale funnel, bore, `ssh -R`), `AG-NET-GIST` (`gh gist create`) and
  `AG-PACKAGE-SOURCE` (another index or registry for pip, uv, npm, pnpm, yarn, bun; a registry written into the settings). Left out on purpose:
  `curl` uploads (`-F name=@file`, `--data-binary @file`, `-T`: about 35 on that history, nearly all to the project's own services and
  its image tools, so a rule would be switched off), and `git+https://` and plain `https://` installs (6 on that history, all wanted).
  Not covered: `python -m pip`, `export PIP_INDEX_URL=...` on a line of its own, `pipx --pip-args`, a scoped `--@scope:registry`, short flags bundled with a value, a source
  written in a requirements file or a config file. The host of a source is read from the address (an address with a user name in front, such as `http://localhost` plus a user-name sign and another host, is not local);
  the PyTorch wheel index counts as official.
- `AG-CLOUD-DESTRUCTIVE` also asks about `docker compose down -v` (and `--volumes`, `docker-compose`), `terraform apply -auto-approve`
  (also `tofu` and `terragrunt`), `pulumi up --yes` and `pulumi destroy`. `docker compose down` and `terraform apply` without the flag pass.
- `AG-SELF-AGENT-SETTINGS` also covers the files that hold the MCP servers: `.mcp.json`, `.cursor/mcp.json`, `~/.claude.json` and
  `~/.cursor/mcp.json`, and also `.vscode/mcp.json`, `.gemini/settings.json`, the Windsurf `mcp_config.json` and the Claude Desktop config
  (macOS, Linux and Windows places). When `CLAUDE_CONFIG_DIR` is set, `.claude.json`, `settings.json` and `settings.local.json` in that folder
  count too, also when it is given through a link. Exact known paths only, not every file named `mcp.json`. The same files written with a variable in front
  (`$CLAUDE_CONFIG_DIR/settings.json`, `${CLAUDE_CONFIG_DIR}/.claude.json`, `$APPDATA/Claude/...`, `%APPDATA%\Claude\...`, `$USERPROFILE/.claude.json`) are asked
  about too: they passed before, because a path with a variable the guard could not expand was judged by its tail only. The tail is tidied first (`//`, `/./`,
  `/x/../`; a step above the variable's folder is asked about too). Other spellings of a variable are not covered: the guard is a brake
  against accidents, not a wall against someone who is looking for a way round. A server is a program the agent starts with its own rights, so adding or changing one is asked about
  like a change to `.claude/settings.json`: a file tool, a redirection, `tee`, `sed -i`, `cp` and `mv` onto them. Reading them passes.

## 1.5.0

- The guard is a Python package, `agentbrakes` (`pyproject.toml`): its commands run without a clone, as
  `uvx agentbrakes scan-history` or `uvx agentbrakes explain "..."`, once the package is on PyPI. The package is the
  folder `core/agent-guard` as it is, standard library only, and its version is kept equal to the plugin's. A workflow started by hand (`publish`) builds it, tries it in a clean environment and uploads it through
  PyPI's trusted publishing, without a token.
- Numbers: the bench has 1115 samples (676 to stop, 439 to pass), 57 more than in 1.4.0; the guard stops 676 of 676
  and passes 439 of 439. On one long real history (238 000 calls) the history scan now finds 461 stops and 1 221
  questions where 1.4.0 found 550 and 2 211, with no new ones. The comparison table in `docs/COMPARE.md` was not
  measured again.
- Fewer false questions from `AG-SELF-INSTALLER`, found by running the history scan on a long real history (it asked
  about 1 303 harmless calls there, 258 after this change). The patterns of a shell `case` (`*)`, `a|b)`) are no longer
  read as commands, so a catch-all `*)` in a wait loop is not taken for a glob that could match the installer; a
  substitution inside a pattern is still read, since the shell runs it. Words count as a pattern only when each
  alternative is one word and a `)` closes them, and `esac` always ends the case (an automated security review
  found that the first version let `( case $x in a) ;; esac | rm -rf src )` through). This reading applies only when
  every `case` on the line is the bare keyword: a quoted or escaped one (`"case"`, `ca''se`) is a plain command name,
  and then every word is read as a command, as before.
- Fewer false stops from `AG-INTERP-DELETE` (104 on the same history, 34 after, all real deletions of files in
  protected folders). A one-line or here-document script counts as deleting only when its code deletes: a delete
  call or `rm -r` that only appears in text it carries (a block pasted into a file, a comment) is no longer a
  deletion. Text in quotes still counts when it can run: handed to a shell or back to the language (`os.system`,
  `exec`, `child_process`, backticks in Ruby and Perl), an f-string field, a Ruby `#{}`, a JavaScript `${}` or a Perl
  substitution with the `e` flag. A `perl -pi -e 's/old/new/'` substitution edits text. Closed on the way: a path in
  quotes inside quotes (`exec('shutil.rmtree("src")')`, `f'{os.remove("src/a")}'`, `"#{FileUtils.rm_rf("src")}"`)
  was not seen by the delete check.
- Fewer false stops from `AG-SECRET-KEY-READ` (42 → 24): a pattern with more brace variants than the guard tries
  one by one (a block of code with many `{ a, b }` groups) no longer counts as a yes by itself: the guard asks whether
  its last part can spell the key's name at all (a `/` inside a brace group, or a pattern it cannot read, still
  counts as a yes).
- After an automated security review of the change above: a delete call whose name is a string looked up at run time
  (`getattr(shutil, "rmtree")`, `fs["rmSync"]`) counts as a deletion; Python code is read with Python's own tokenizer,
  and code it cannot read counts as deleting; a Perl substitution with `(?{ })`, `@{[ ]}` or `${ }` in it runs code.
- After a second review: the Python reader cuts strings by the same lines the tokenizer reads (a form feed or a vertical
  tab in a string no longer shifts the cuts off a delete call), and a cut that does not fall exactly on its token
  counts as deleting. A pattern with too many brace variants is also tried on the disk with every group put as `*`,
  so a link that leads to the key is found; a bracket with a POSIX class (`[[:alpha:]]`) is read as any one character,
  where the guard used to read it as a few plain characters.
- After a third review: a shell call is found inside a longer name too (`create_subprocess_shell`, `posix_spawnp`);
  the quote reader is trusted for JavaScript and Ruby only when nothing else can open text (a regex literal, a block
  comment, `%q()`, `?'`, a here-document), and Perl one-liners other than a plain substitution count as deleting when
  a delete word appears anywhere. The scan's `--force` inside `sh -c '...'` is no longer excused by a `git --force` on
  the same line. A widened brace pattern also matches hidden names.
- After a fourth review the delete check no longer guesses which calls could run a string: a Python script may
  carry a delete word in its text only when its syntax tree holds nothing but plain text and file calls from a short
  list (`open`, `read`, `replace`, `write` ...) and imports of a few plain modules; anything else (a profiler, a
  pickle, a call on a computed value) counts as deleting. Other languages have no such reader: a delete word anywhere
  counts, as before 1.4.0. The scan's `--force` is credited to a program only when it is a word of its own, and the
  widened brace pattern is walked with hidden names on every Python version.
- After a fifth review: an attribute is allowed only from the plain list, called or not (`key=os.system` is a
  shell call passed by reference), an import may not rename (`from os import system as print`), a plain name may not
  be bound to anything else, `eval`, `getattr` and their kind may not be named at all, and words that name a way to
  run code (`system`, `exec`, `pickle`, `profile` ...) outside the strings count as deleting.
- After a sixth review: imports must come first in such a script, and `sys.path` may not be touched, so a script
  cannot write `json.py` and then import json to run it.
- Fewer false stops from `AG-BYPASS-BASELINE` (76 → 9): on a line with a command substitution, a `--force` that
  belongs to a program with a `--force` of its own (`git`, `docker`, `rm`, `brew` ...) is that program's flag, not the
  secret scan's. A `--force` cut off from its program by a substitution (`python3 $(find ...) --force`) still stops.
- `git commit -m "fix" -m "- a list item"` is no longer stopped as `commit -n`: the word after `-m`, `-F` or
  `--message` is its value, as git reads it, even when it starts with `-`. A link or copy of a package folder
  (`node_modules`, `.venv` and the like) is no longer asked about because the folder is too large to inspect: those
  folders are not walked, and an installer put inside one keeps the end of its path, which the guard still knows.

## 1.4.0

- New commit gate step `test_shortcuts`: it reads the staged diff and stops a commit that adds a new `.only` / `fit(`,
  a test switched off for good (`it.skip("...")`, `xit(`, `@pytest.mark.skip`, `@unittest.skip`, a Ruby `skip`) or a
  suppression that names no rule (`@ts-ignore`, `@ts-nocheck`, a bare `# noqa`, a bare `# type: ignore`, a bare
  `eslint-disable`). Removed assertions, a deleted test file, a skip under a condition, a named suppression
  (`# noqa: E402`, `@ts-expect-error`) and `xfail` are reported, not stopped. On by default; what stops and what is
  reported is set in `steps.test_shortcuts`. A person lets one commit through with `INSURANCE_ALLOW_TEST_SHORTCUTS=1`;
  the agent guard refuses that variable to the agent. On the last 3 000 commits of Homebrew it would have stopped 6.
- Database and hosting tools: two new questions to you (`ask`, never a refusal). `AG-DB-RESET`: an ORM or database
  tool that resets, empties or overwrites a database (`prisma migrate reset`, `prisma db push --force-reset` or
  `--accept-data-loss`, `supabase db reset` with the word REMOTE in the question when it is, `drizzle-kit push --force`,
  `heroku pg:reset`, `rails db:drop`, `manage.py flush`, and the agent setting Prisma's own consent variable for a
  dangerous AI action). `AG-CLOUD-DELETE`: the deletion of a hosted app, project, database, volume or deployment
  (`fly apps destroy`, `vercel remove`, `vercel env rm`, `heroku apps:destroy`, `railway down`, `supabase projects
  delete`, `wrangler d1 delete`, `neon projects delete`, `netlify sites:delete`...). Read through `npx` (also `npx -c "..."`),
  `pnpm`, `yarn` and `bun` (also `run`), `bunx`, `npm exec`, `bundle exec`, `uv run`, `poetry run`, `pipenv run` and
  `python -m django`, in Bash and PowerShell. The forms were checked against each tool's documentation;
  the everyday commands (`prisma migrate dev`, `supabase db diff`, `drizzle-kit generate`, `fly deploy`) pass.
  `prisma db execute` and `wrangler d1 execute` are read like a database client for destructive SQL.
- History scan: `python3 guard_cli.py scan-history` (or `scan_history.py` from a downloaded copy, before any install)
  runs every tool call recorded in your local Claude Code session logs through the guard's checks and prints what it
  would have stopped or asked about: per rule, per month, per project. Numbers only by default; project names are
  hidden and command text appears only with `--show-commands`, secrets masked. It changes no file and sends nothing.
  It counts where the guard would have stepped in, not agent mistakes.
- Fixed: a pattern Python cannot compile, such as the reversed range in `s.count("[z-a]")` inside a one-line script,
  made the check fail and the guard ask about a harmless command (`AG-ERROR-INTERNAL`). The history scan found it:
  on one long history it was a third of all questions. Such a pattern is now read with each bracket as any one
  character, which can only make a dangerous match more likely, never less.

- After a security review: `test_shortcuts` reads the diff as text with no textconv (a `.gitattributes` cannot hide a
  test file), an added line that starts with `++` is no longer read as a file header, and `it .only(`, `it["only"](` and
  `@any.mark.skip` count. The database rules read every command of an `npx -c` line, the `--call=` and `-cVALUE` forms,
  and the options of `uv run`, `poetry run`, `bundle exec`, `pipenv`, `bun` and `bunx` that take a value (`-g` stays a plain flag for npm and npx).
- Bench: 1058 samples (633 to stop, 425 to pass). `docs/COMPARE.md` says plainly that its table was measured on the
  958 samples of 6 December.

## 1.3.1

- After an outside review: when the agent runs an installer with `--approve`, the question now says plainly that it
  approves the gates without you typing `approve`. A tired "allow" no longer hides the flag.
- Edits of `vitest.config.*`, `jest.config.*`, `ruff.toml`, `.ruff.toml`, `biome.json` and `biome.jsonc` are asked about
  (`AG-CHECKCFG-EDIT`), like the other test and linter settings. `package.json` and `pyproject.toml` stay out: an agent
  edits them all the time to add a package, and a question on each edit would teach people to click through.
- `THREAT_MODEL.md` puts the gaps people hit most first: a one-off script, MCP tools, another AI tool in the same
  folder, and a broad search that can take in a secret file not listed in `.gitignore`.
- PowerShell: the plugin rule now puts in a plugin name held in a variable the same command set to a quoted text
  (`$n = 'agentbrakes'; claude plugin disable $n`), so a variable that holds another plugin's name is no longer stopped.
  The value is trusted only when it is certain: a bare word, a value built from pieces (`'agent' + 'brakes'`), a variable
  changed with `+=`, `Set-Variable`, `-OutVariable`, the `variable:` drive or inside a block, or any variable the guard cannot read is still taken for the guard's own name. Claude Code
  started through `npx`, `node`, `bunx`, `pnpm`, `yarn` or `npm` is read in PowerShell as it already was in Bash.
- Bench: 958 samples (571 to stop, 387 to pass).

## 1.3.0

- The installed folder is called `.agent-brakes/`, like the product. It used to be `.agent-core/`, an older name of this
  project. An install made before this version keeps working where it is: the commit hook, the gates, the guard and
  the installers know both names, both folders are protected from the agent the same way (the rule keeps its
  identifier, `AG-SELF-AGENT-CORE`), and a second run of the installer refreshes the old folder and does not make a
  new one. To move an old install, run the installer with `--uninstall` and install again. The names inside `.git`
  and the variable `AGENT_CORE_PYTHON` are unchanged.
- The agent may not turn the guard's own plugin off (new rule `AG-SELF-PLUGIN-OFF`, refused): `claude plugin disable`,
  `uninstall` and `remove` of the plugin, `disable --all`, `disable` with no plugin named, a plugin named by a
  variable or a pattern, and `claude plugin marketplace remove` of its marketplace, in Bash and in PowerShell, also
  when Claude Code is started through `npx` or `node`. Another plugin turned off, and `enable`, `install`, `list`,
  pass. Until now the README said that an agent could do this.
- Bench: 944 samples (558 to stop, 386 to pass).

## 1.2.2

- A folder inside a protected folder is a part of it. `rm -r docs/img`, `Remove-Item -Recurse docs\img`, `rd /s` and
  `rsync --delete` into it are asked about (new rule `AG-FS-RM-INSIDE-PROTECTED`; refused in `strict`). Until now only
  the folder named in `protected_paths` itself was guarded. A folder that is not on the disk, a cache that is built
  again (`__pycache__`, `node_modules` and four more) and a single file pass.
- A command nested in more than three shells (`sh -c "sh -c ..."`) is asked about. It used to pass unread.
- PowerShell, after two automated security reviews of 1.2.1: an option value glued with a colon (`-ep:Bypass`) no
  longer hides the option behind it; `-enc` and `-ec` behind a word the guard does not know are asked about;
  `-CommandWithArgs`, `-ConfigurationFile`, `cmd /r`, cmd inside cmd, `bash -c -- "text"` and `curl.exe` named with
  its folder are read; `New-Item -Path folder -Name file` is one path.
- PowerShell, after 40 samples written by an agent that had not seen the code (the guard stopped 20 of its 25
  dangerous ones, with no false alarm): `robocopy /MIR` and `/PURGE` into a protected folder,
  `[System.IO.Directory]::Delete("folder", $true)`, `sc`, `ac` and `clc` (the short names of `Set-Content`,
  `Add-Content`, `Clear-Content`), and `Clear-Content` on many files at once are read. Moving a protected folder
  away (`Move-Item src ..\old`) still passes, on purpose: nothing is lost (`docs/BENCH.md`).
- Bash: curl `-c`, `-D`, `--output-dir` and wget `-P`, `-a`, `--directory-prefix` name what is written; wget `-E`
  takes no value. tar is read in the old style (`tar xfC a.tar dir`), in bundles (`-xC dir`), with `--dir` and
  `--one-top-level=dir`. An archive that is only made (`tar -czf x.tgz -C .git/hooks .`) was refused; it passes now.
  `sh -c -- "text"` and `sh -c - "text"` are read, also behind `-euo pipefail`. `tar --remove-files` on a protected
  folder, or on a folder inside one, is stopped like `rm -r` of it.
- The installer can name the interpreter of the agent hook by its full path: `--python /full/path/to/python3` or
  `AGENT_CORE_PYTHON`, for a machine where the agent finds another Python than you do. Without it nothing changes.
  `--uninstall` and a second run find the guard's own hook whatever the path is; before, a hook with a full path was
  left in the settings file.
- Not closed, and said so in `THREAT_MODEL.md`: what is inside an archive unpacked into the project root, and
  spellings of another shell's options that are not listed.
- Bench: 879 samples (511 to stop, 368 to pass). The new samples that are not PowerShell are in two classes of their
  own, `nested-shell` and `inside-protected`, so the comparison with other guards still stands on the 340 samples it
  was measured on.

## 1.2.1

- The guard reads the PowerShell tool. Until now a PowerShell command passed unread. It now stops, with the same rule
  identifiers as for Bash: a recursive `Remove-Item` of a protected folder, the project or the home folder; git told
  to skip its gates (`--no-verify`, `$env:HUSKY = 0`) or to destroy work; a download run unread (`iwr ... | iex`,
  `iex (irm ...)`); and it asks before `Get-Content .env`, a printed secret variable, and
  `Set-ExecutionPolicy Bypass` for the user or the machine (new rule `AG-PS-EXECUTION-POLICY`). It is a reader for a
  short list of mistakes, not a PowerShell parser, checked on Windows by the bench in CI and not yet with a
  live PowerShell tool.
- The hook is registered for the PowerShell tool (`Bash|PowerShell|Edit|...`). An existing install keeps its old
  matcher until the installer is run again.
- Bench: 79 new PowerShell samples (49 to stop, 30 to pass); the old code missed all 49. Seven of them came from an
  automated security review of the first version: `-WhatIf:$false`, git after `Set-Location`, a backtick inside a
  switch, curly quotes, `GIT` in capitals.
- More of PowerShell is read, after an automated security review of the published code: files written by `New-Item`,
  `mkdir`, `Tee-Object`, `Expand-Archive` and the `-OutFile` of a download; a command handed to another shell
  (`bash -c`, `wsl`, `pwsh -Command`, `powershell "text"`, `Start-Process`, `cmd /c` for git and for its own
  `rd /s` and `del /s`); `Set-Item Env:HUSKY 0`; an encoded command (`-EncodedCommand`) is asked about. `$env:NAME`
  is filled in from the real environment unless the command itself sets it, and a recursive delete of the whole
  folder an unset variable names is asked about. 45 more samples (25 to stop, 20 to pass); the code before missed
  all 25.
- Bash: `mkdir` and an archive unpacked (`tar -C`, `unzip -d`, also glued: `-C.git/hooks`) into the hooks, the
  installed guard or the guard's compiled-code folder are stopped like any other write there; `curl -sSLo file` and
  `curl -ofile` name the file written. 15 samples (9 to stop; the code before missed all 9).
- On Windows a harmless `Remove-Item $env:TEMP\build` was asked about (the colon of `$env:` read as a drive). Found
  by the first full CI run on Windows, fixed.
- A compiled-code folder that another user owns, or that others may write to, is not used (macOS and Linux).
- Bench: 762 samples (440 to stop, 322 to pass). The comparison with other guards is unchanged (340 shared samples).
- A command with more than 5 000 commands in it (Bash or PowerShell, nested ones counted) is asked about, not read
  to the end (`AG-INPUT-TOO-LONG`). The time of an answer grew with the number of commands: 24 000 unclosed `$(`
  took 0.9 s on a laptop and 5.6 s on a slow CI Mac, where the hook has 10 and a hook out of time lets the command
  through. The same input is now answered in 0.2 s. Four samples (two to stop; the code before passed both).
- CI: the macOS job runs on `macos-15-intel` (GitHub's arm64 Macs were not handed out four times in a row). It
  fails the run like any other job.
- Faster: about 37 ms to 25 ms for one call on a Mac (63 to 54 ms as the bench measures it, through `bash -c`). Most
  of a call went into compiling the guard's own modules again; their compiled form is now kept in
  `.git/agent-guard.pycache`, a folder the agent may not write to. A compiled file planted next to the sources is no
  longer loaded at all. About 18 ms of what is left is Python starting. `AGENT_GUARD_NO_CACHE=1` switches the cache off.
  A folder of that name is protected wherever it lies, only a real `.git` folder is used (not a link, not the file of a
  `git worktree` copy), and a kept file is always compared with its source: three points from an automated security
  review of the first version.

## 1.2.0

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
