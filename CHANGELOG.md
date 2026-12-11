# Changelog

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
