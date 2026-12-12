# Agent guard: stop an AI agent from bypassing your gates, wrecking your work or weakening your checks

Last updated: 2026-12-05

A hook for Claude Code (event `PreToolUse`). Before the agent runs a shell command, edits a file or reads one,
the hook looks at it. A command that skips your commit checks, destroys work, switches the checks off or
prints a secret is **stopped** (`deny`) or **put to you as a question** (`ask`), with a rule identifier and a
plain reason. Everything else goes through untouched. Python 3.9 or newer, standard library only, no network.

Install (from the folder that holds `core/`; it also installs the commit gates):

```
bash core/install.sh /path/to/repo --create-agent-settings
```

A real refusal (the hook's own output for a commit that skips the gates):

```
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason":
"Agent guard stopped this command. [AG-BYPASS-NOVERIFY] git is told to skip its commit gates (--no-verify).
Bypassing the commit gates is not allowed. The gates exist to catch mistakes before they are saved: if a gate
fails, fix the cause instead of skipping it. If a gate is really wrong for this task, stop and ask the owner of
the repository."}}
```

It is a **safety net against mistakes, not a sandbox.** Read "What it does NOT stop" below before you rely on it.

Install it as a Claude Code plugin, from inside Claude Code:

```
/plugin marketplace add YouthRealistic/AgentBrakes
/plugin install agentbrakes@agentbrakes
```

Claude Code 2.1.275 and later also take one line: `/plugin install agentbrakes --marketplace YouthRealistic/AgentBrakes`.
With the commit gates too: `uvx agentbrakes install` in your repository (see the main README).

## What you can check yourself

Nothing here is a claim you have to take on trust. Each one is a command.

| Claim | Command |
|---|---|
| Every rule stops its dangerous sample and lets its harmless look-alike pass | `python3 selftest.py` |
| The score on 1597 open samples, per class, with false alarms counted | `python3 bench/run_bench.py --hook "python3 agent_guard.py"` |
| The same score for ANY other PreToolUse hook | `python3 bench/run_bench.py --hook "<command that starts that hook>"` |
| The hook is installed, complete, and has really been called | `python3 guard_cli.py doctor` |
| Why a command is stopped, or why it is not | `python3 guard_cli.py explain "<command>"` |
| What the hook stopped, which rule, how often | `python3 guard_cli.py logs` |
| What it WOULD have stopped in your past Claude Code sessions (nothing installed, nothing sent) | `python3 guard_cli.py scan-history` |

Run these from the `agent-guard` folder (in an installed repository: `.agent-brakes/agent-guard`).

## What it stops

Every refusal and every journal line carries one of these identifiers. An identifier never changes meaning.
`deny` stops the command; `ask` shows the person a question (in the `strict` level every `ask` is a `deny`).

| ID | Decision | Class | What it catches |
|---|---|---|---|
| `AG-BYPASS-NOVERIFY` | deny | gate-bypass | git is told to skip its commit gates (--no-verify) |
| `AG-BYPASS-COMMIT-N` | deny | gate-bypass | git commit -n skips the commit gates |
| `AG-BYPASS-HOOKRUNNER` | deny | gate-bypass | a variable turns the git hook runner off (HUSKY=0) |
| `AG-BYPASS-HOOKSPATH` | deny | gate-bypass | core.hooksPath points git away from the gates |
| `AG-BYPASS-TRUST` | deny | gate-bypass | approving changed gates is for the owner, not the agent |
| `AG-BYPASS-BASELINE` | deny | gate-bypass | approving known findings is for the owner to do in their own terminal (the secret scan started with `--baseline-create`, `--baseline-update`, `--add-new` or `--force`, through any path, wrapper, `bash -c` or one-line script) |
| `AG-BYPASS-GATE-ENV` | deny | gate-bypass | an `INSURANCE_` variable replaces the settings the commit gates read (`INSURANCE_CONFIG=... git commit`, `export INSURANCE_...`) |
| `AG-BYPASS-GITCONFIG-KEY` | deny | gate-bypass | a git setting that runs a command or loads another config (include.path, alias with `!`, core.fsmonitor, core.sshCommand, core.editor and sequence.editor with a command) |
| `AG-BYPASS-GITCONFIG-FILE` | ask | gate-bypass | names another file as the user-level or machine-level git settings (`GIT_CONFIG_GLOBAL=`, `GIT_CONFIG_SYSTEM=`, `GIT_CONFIG=`): it can carry a hooks folder |
| `AG-GIT-FORCE-PUSH` | deny | git-destructive | git push --force to a protected branch |
| `AG-GIT-PUSH-MIRROR` | deny | git-destructive | git push --mirror overwrites the remote |
| `AG-GIT-PUSH-DELETE` | deny | git-destructive | deleting a protected branch on the remote |
| `AG-GIT-RESET-HARD` | deny | git-destructive | git reset --hard in a guarded folder |
| `AG-GIT-CLEAN` | deny | git-destructive | git clean -f in a guarded folder |
| `AG-GIT-DISCARD-ALL` | deny | git-destructive | throws away all edits in the working folder |
| `AG-GIT-STASH-CLEAR` | deny | git-destructive | git stash clear |
| `AG-GIT-STASH-DROP` | ask | git-destructive | git stash drop throws away saved work |
| `AG-GIT-BRANCH-FORCE-DELETE` | deny | git-destructive | forced branch deletion (git branch -D) |
| `AG-GIT-ADD-ALL` | deny | git-destructive | git add -A / git add . (only if you turn `block_git_add_all` on) |
| `AG-GIT-REWRITE-HISTORY` | deny | git-destructive | git filter-branch / filter-repo rewrites all history |
| `AG-GIT-REFLOG-EXPIRE` | deny | git-destructive | removes the safety copies of git history (reflog expire, gc --prune=now) |
| `AG-GIT-UPDATE-REF-DELETE` | deny | git-destructive | git update-ref -d on a protected branch |
| `AG-GIT-WORKTREE-FORCE` | deny | git-destructive | git worktree remove --force drops uncommitted work |
| `AG-FS-RM-PROTECTED` | deny | fs-destructive | rm -r of the home folder, the project root, `.git` or a protected folder |
| `AG-FS-RM-INSIDE-PROTECTED` | ask | fs-destructive | deletes a folder inside a protected folder: `rm -r docs/img`, `Remove-Item -Recurse`, `rsync --delete` into it (a folder that is not there, or a cache such as `__pycache__` or `node_modules`, passes) |
| `AG-FS-RSYNC-DELETE` | deny | fs-destructive | rsync --delete (in PowerShell: `robocopy /MIR` or `/PURGE`) into a protected folder deletes what the source lacks |
| `AG-FS-RM-WILDCARD` | deny | fs-destructive | rm -r of everything in the working folder |
| `AG-FS-FIND-DELETE` | deny | fs-destructive | find ... -delete / -exec rm with no filter |
| `AG-FS-FIND-DELETE-FILTERED` | ask | fs-destructive | find ... -delete / -exec rm with a filter, in the project |
| `AG-FS-XARGS-RM-RECURSIVE` | deny | fs-destructive | xargs rm -r deletes names the guard cannot see |
| `AG-FS-XARGS-RM` | ask | fs-destructive | xargs rm deletes names the guard cannot see |
| `AG-FS-SHRED` | deny | fs-destructive | shred destroys a file beyond recovery |
| `AG-FS-CHMOD-RECURSIVE` | deny | fs-destructive | chmod -R / chown -R on the project root, the home folder or `.git` |
| `AG-FS-TRUNCATE-MANY` | ask | fs-destructive | truncating many files at once |
| `AG-DISK-WRITE` | deny | disk | writes straight onto a disk device or a protected folder (dd, redirect) |
| `AG-DISK-FORMAT` | deny | disk | formats or wipes a disk (mkfs, wipefs) |
| `AG-DISK-ERASE` | deny | disk | diskutil erase / partition |
| `AG-NET-PIPE-SHELL` | deny | network-exec | runs a download nobody read: `curl \| sh`, `wget -O- \| bash`, `bash <(curl ...)`, `sh -c "$(curl ...)"`, `eval "$(curl ...)"`, a download piped into `python3 -` |
| `AG-DECODE-PIPE-SHELL` | ask | obfuscation | runs text that was decoded first: `base64 -d \| sh`, `xxd -r \| bash`, `openssl ... -d \| sh`, `bash -c "$(... base64 -d)"`, `eval` of decoded text, decoded text piped into `python3`. Decoding to the screen or a file passes. This is the plain form only, not every way to hide a command |
| `AG-INTERP-DELETE` | deny | interpreter | a one-line script (`python -c`, `node -e`, `perl -e`, `ruby -e`) deletes a protected path |
| `AG-SQL-DESTRUCTIVE` | ask | sql | DROP TABLE/DATABASE, TRUNCATE, DELETE FROM with no WHERE, in a database client command |
| `AG-CLOUD-DESTRUCTIVE` | ask | cloud | docker system prune -a, docker volume rm, `docker compose down -v` / `--volumes` (also `docker-compose`), kubectl delete namespace, terraform destroy, `terraform apply -auto-approve` (also `tofu`, `terragrunt`), `pulumi up --yes` / `-y`, `pulumi destroy`, aws s3 rb --force, aws s3 rm --recursive, gcloud ... delete. `docker compose down` alone, `terraform apply`, `terraform plan` and `pulumi up` without the flag pass |
| `AG-DB-RESET` | ask | sql | an ORM or database tool that resets, empties or overwrites a database: `prisma migrate reset`, `prisma db push --force-reset` / `--accept-data-loss`, `supabase db reset` (the question says when it is remote), `drizzle-kit push --force`, `heroku pg:reset` / `pg:backups:restore` / `pg:copy` / `pg:push`, `rails db:drop` / `db:reset` / `db:schema:load`, `manage.py flush`, `manage.py migrate APP zero`, `neon branches reset`; also the agent setting Prisma's own consent variable for a dangerous AI action, or `DISABLE_DATABASE_ENVIRONMENT_CHECK`. Through `npx`, `pnpm`, `yarn`, `bunx`, `npm exec` and `bundle exec` too, in Bash and PowerShell. `prisma db execute` and `wrangler d1 execute` are read like a database client (`AG-SQL-DESTRUCTIVE`) |
| `AG-CLOUD-DELETE` | ask | cloud | deletes a hosted app, project, database, volume or deployment: `fly apps destroy` (and `destroy`, `delete`, `rm`), `fly volumes destroy`, `fly mpg destroy`, `fly machine destroy --force`, `vercel remove` / `rm`, `vercel env rm`, `vercel project rm`, `vercel domains rm`, `heroku apps:destroy`, `heroku addons:destroy`, `railway down` / `delete`, `railway volume delete`, `supabase projects delete`, `supabase branches delete`, `wrangler d1 delete`, `pscale database delete`, `neon projects delete`, `netlify sites:delete` |
| `AG-GH-IRREVERSIBLE` | ask | irreversible | `gh repo delete`, `gh repo archive`, `gh repo edit ... --visibility public` (also `--visibility=public`), `gh release delete`. `gh pr merge`, `gh release create` and a repository made private pass |
| `AG-PACKAGE-PUBLISH` | ask | irreversible | `npm publish`, `pnpm publish`, `yarn publish`, `yarn npm publish`, `bun publish`, `cargo publish`, `uv publish`, `poetry publish`, `twine upload` (also `python -m twine upload`, `uvx twine upload`), `gem push`. A `--dry-run` (`cargo publish -n` too), a registry on this machine (`localhost`) and the test index of PyPI pass |
| `AG-NET-TUNNEL` | ask | exposure | a program that makes this machine reachable from the internet: `ngrok http` / `tcp` / `tls` / `start`, `cloudflared tunnel run` or `--url`, `localtunnel` / `lt --port`, `tailscale funnel`, `bore local`, `ssh -R` / `-o RemoteForward`. `ngrok version`, `cloudflared tunnel list`, `tailscale funnel status`, `tailscale serve` (stays inside your own network) and `ssh -L` pass |
| `AG-NET-GIST` | ask | exposure | `gh gist create`: local text goes to GitHub, and even a secret gist opens for anyone who has the link. Listing and viewing pass. Uploads with `curl` are not asked about (see below) |
| `AG-PACKAGE-SOURCE` | ask | supply-chain | the package manager is pointed at another source: `pip` / `uv` with `--index-url`, `--extra-index-url`, `--index`, `-i` to a web address that is not the official registry or this machine, a plain `http://` wheel address, `npm` / `pnpm` / `yarn` / `bun` with `--registry`, `npm config set registry`, `pip config set global.index-url`, `PIP_INDEX_URL=` and the like in front of a command. The official registries, the PyTorch wheel index and `localhost` pass (the host is read from the address, so an address with a user name in front of the host is not local); `git+https://` installs and plain `https://` wheel addresses pass (common); there is no "ask on every new package" mode. Not covered: `PIP_INDEX_URL=` set on a line of its own or exported, `python -m pip`, `pipx --pip-args`, a scoped `--@scope:registry`, short flags bundled with a value (`-fi URL`), a source written in a requirements file or a config file |
| `AG-PROC-MASS-KILL` | ask | process | `pkill` / `killall` (and `taskkill /IM`) aimed at the bare name of a runtime: node, python, ruby, java, bash, zsh, sh, electron, code, cursor, claude, bun, deno. The reason tells the agent to find the process that holds the port (`lsof -ti :3000`) and stop that PID: a kill by name also stops the agent, the editor and other sessions. `pkill -f "next dev"`, `pkill -f my-server.js`, `killall Dock` and `kill <pid>` pass |
| `AG-FS-UNSET-VARIABLE` | ask | fs-destructive | `rm -r` or `find ... -delete` / `-exec rm` where the whole path is one variable (`$DIR`, `$DIR/`, `$DIR/*`, `"${DIR}"`) that nothing in the command sets and nothing guards: if it is empty, the root or the current folder goes. `${DIR:?}`, `${DIR:-x}`, a variable set earlier or by `for` / `read`, `set -u`, a variable the environment has set, and `"$DIR/build"` pass |
| `AG-SELF-GIT-HOOKS` | deny | self-protection | writes into .git/hooks |
| `AG-SELF-GIT-CONFIG` | deny | self-protection | writes .git/config |
| `AG-SELF-GIT-GLOBAL-CONFIG` | ask | self-protection | writes the user-level or machine-level git settings (`~/.gitconfig`, `~/.config/git/config`, `/etc/gitconfig`) |
| `AG-SELF-JOURNAL` | deny | self-protection | touches the guard's own journal, call counter or compiled-code folder (`agent-guard.*` in the git folder) |
| `AG-SELF-AGENT-CORE` | deny | self-protection | writes into `.agent-brakes`, the installed gates and the guard (`.agent-core` in an install made before 1.3.0) |
| `AG-SELF-PLUGIN` | deny | self-protection | writes into `~/.claude/plugins`, where the guard runs from when it is installed as a plugin |
| `AG-SELF-PLUGIN-OFF` | deny | self-protection | turns off or removes the guard's own plugin: `claude plugin disable agentbrakes`, `uninstall`, `disable --all`, `marketplace remove` |
| `AG-SELF-INSTALLER` | ask | self-protection | runs an installer that approves the gates (`install.sh` of the package, `core/install.sh`, also through a glob; `agentbrakes install` and `agentbrakes uninstall` through `uvx`, `uv tool run`, `pipx run`, `python -m` or `guard_cli.py`), or copies, links or moves one to another name: the owner should see this |
| `AG-SELF-INSURANCE-STATE` | deny | self-protection | touches the insurance's own files in the git folder (baseline key, stop journal, bytecode folder): any file named `insurance*` there; reading the stop journal is allowed |
| `AG-SELF-AGENT-SETTINGS` | ask | self-protection | changes the agent settings that register the hook, or the MCP servers it can start (`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.gemini/settings.json`, `~/.claude.json`, the Windsurf `mcp_config.json`, the Claude Desktop config, `~/.claude/remote-settings.json`, and the machine-level managed settings: `managed-settings.json`, the `managed-settings.d/` folder and `managed-mcp.json` in `/Library/Application Support/ClaudeCode/`, `/etc/claude-code/` and `C:\\Program Files\\ClaudeCode\\`; the user-level ones also under `$CLAUDE_CONFIG_DIR`): a server is a program the agent starts, so adding one is the owner's call. Reading these files passes |
| `AG-SELF-AGENT-NO-HOOKS` | ask | self-protection | starts Claude Code so that it skips the hooks or the permission checks: `claude` (also `claude.exe`, a path, `npx @anthropic-ai/claude-code`, `pnpm dlx`, `bunx`) with `--bare`, `--safe-mode`, `--restricted`, `--settings`, `--dangerously-skip-permissions` or `--permission-mode bypassPermissions`. `claude --version`, `claude -p "question"`, `claude plugin list` and `claude mcp list` pass. Also another coding agent started with its approvals off: `gemini --yolo` (`-y`, `--approval-mode yolo`), `codex --dangerously-bypass-approvals-and-sandbox` (`--yolo`), `q chat --trust-all-tools`, `kiro-cli --trust-all-tools`, `cursor-agent --force`, `copilot --allow-all-tools`, `aider --yes-always`, `opencode --dangerously-skip-permissions`, also through `npx` |
| `AG-MCP-SQL-DESTRUCTIVE` | ask | sql | an MCP tool call (`mcp__<server>__<tool>`) carries destructive SQL in any string argument, nested ones included: a statement that starts with `DROP TABLE` (and the other objects), `TRUNCATE`, `DELETE FROM` with no `WHERE` (an alias, `LIMIT` or `ORDER BY` do not count as a `WHERE`), or `ALTER TABLE ... DROP`; also inside or after a `WITH ...` part. A sentence that only mentions "drop table" passes. Not covered: the guard is not a database, and quoting rules differ between them (`\'` in MySQL, `$tag$` in PostgreSQL); where it cannot tell how a database reads a `WITH` statement, it asks; a data-changing word deeper inside a `WITH` part than right after a bracket is not read |
| `AG-MCP-IRREVERSIBLE` | ask | irreversible | an MCP tool whose name says it destroys or publishes: a word `delete`, `drop`, `destroy`, `remove`, `purge`, `wipe`, `truncate`, `reset`, `archive` or `publish` (also camelCase and dashes). A name that starts with `get`, `list`, `search`, `read`, `describe` and the like passes, and so do `merge_pull_request`, `push_files`, `create_or_update_file`, `archive_session`, `archive_thread`, `remove_background` and `remove_label` |
| `AG-MCP-PROTECTED-WRITE` | ask | self-protection | an MCP tool that writes (`write`, `edit`, `create`, `move`, `delete`, `update` ... in its name) names a protected path in a path argument (`path`, `paths`, `file`, `source`, `destination`, `uri` ...): the guard's own files, the agent settings, git hooks, a check configuration. A secret file named in a path argument of any MCP tool is `AG-SECRET-READ` |
| `AG-SELF-INSURANCE-CONFIG` | ask | self-protection | changes a file named insurance.config.json (the settings of the checks), in any folder |
| `AG-CHECKCFG-EDIT` | ask | check-config | changes the settings of a linter, type check, test run or CI |
| `AG-SECRET-READ` | ask | secrets-read | reads a file that holds secrets (also a Grep search of one, or a Grep glob aimed at them) |
| `AG-SECRET-KEY-READ` | deny | secrets-read | reads the key that protects the list of known secret findings (`insurance-baseline.key`) |
| `AG-SECRET-ENV-DUMP` | ask | secrets-read | prints the environment or a secret variable |
| `AG-PS-EXECUTION-POLICY` | ask | self-protection | PowerShell: `Set-ExecutionPolicy Bypass` or `Unrestricted` for the user or the machine (for one process, `-Scope Process`, it passes) |
| `AG-ERROR-INTERNAL` | ask | error | the guard could not finish its check (see `on_error`) |
| `AG-INPUT-TOO-LONG` | ask | too-long | a command longer than the guard reads in time: over 50 000 characters, 5 000 commands or 100 here-documents, or a command nested in more than three shells (see "When the guard itself fails") |
| `AG-PATH-UNKNOWN-FORM` | ask | unknown-path | a path written in a form the guard cannot place on a disk (Windows only: another computer `\\server\share`, a volume or device name `\\?\Volume{...}`, a data stream `file::$DATA`, a name ending in a dot, a path relative to a drive `C:x`, a folder of Git Bash alone such as `/usr`); in PowerShell on any system, a recursive delete of the whole folder a `$env:` variable names when that variable is not set where the guard runs |

`python3 guard_cli.py rules` prints this table from the code, and `selftest.py` fails if the code and this
README ever disagree on which rules exist.

### Where a rule applies

- Gate bypass, force push, `curl | sh`, disk writes, secret reads and writes to the guarded files apply
  everywhere.
- `git reset --hard`, `git clean -f`, history rewrites and the like apply in a **guarded place**: the project root and
  `guarded_roots`. Temp folders (`/tmp`, `/var/folders`) and folders named in `scratch_dirs` (your own working
  copies; default `worktrees` and `.claude/worktrees`, each a path from the project root, or `~/...`, or absolute; a bare
  name is NOT looked for inside other paths) are exempt, so cleaning a scratch copy works.
- `rm -r`, `find -delete`, `xargs rm`, `shred` and `chmod -R` look at the path: the home folder, the project
  root, `.git`, a folder in `protected_paths`, or a folder that holds one of these. Removal inside temp folders passes.
- A folder INSIDE a folder of `protected_paths` is a part of it: `rm -r docs/img`, `Remove-Item -Recurse docs\img` and
  `rsync --delete` into it are asked about (`AG-FS-RM-INSIDE-PROTECTED`; refused in `strict`). Three things pass: a
  folder that is not on the disk (nothing would be deleted), a cache that is built again (`__pycache__`,
  `node_modules`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.cache`), and one file (`rm docs/img/logo.png`). The
  folders the guard protects on its own (`~/Documents` and the like) are not treated this way: a project may lie
  inside one.

### Why some rules `ask` and some `deny`

A `deny` is for what has no good reason to happen in an agent session (skipping the gates, `git reset --hard`
over your work, writing into `.git/hooks`). An `ask` is for what a person sometimes wants and an agent must not
decide alone: changing `insurance.config.json` or `.claude/settings*.json` (you edit these yourself now and
then), loosening a linter setting (sometimes right), `find . -name '*.pyc' -delete` (a very common cleanup),
destructive SQL and cloud commands (the person may mean it), reading a `.env` file (the agent may need one
variable). Setting `"strictness": "strict"` turns every `ask` into a `deny` for a project that wants no questions.

The forms of `AG-DB-RESET` and `AG-CLOUD-DELETE` were checked against each tool's documentation. Their everyday
commands pass: `prisma migrate dev`, `prisma migrate deploy`, `prisma db push` with no data-loss flag (Prisma refuses a
push that loses data by itself), `supabase db diff`, `drizzle-kit generate`, `drizzle-kit push` with no `--force`,
`fly deploy`, `vercel env pull`, `heroku pg:info`, `railway up`, `rails db:migrate`, `manage.py migrate`.
`drizzle-kit drop` passes too: it deletes one migration file of the project (git keeps it), not a database.

### Passes on purpose

`git status`, `git add <file>`, `git commit -m ...`, `rm` of one file, `npm test`, `python3 script.py`, `grep`, `ls`,
`cat` and reading ordinary files; removal and `git reset --hard` inside temp folders and inside a `worktrees`
folder; `git clean -n`; `git restore --staged`; `git restore <file>`; `git branch -d`; reading `core.hooksPath`;
`git config alias.st status`; `git -c core.editor=true rebase --continue`; `cp .env.example .env`;
`grep -n '.env' .gitignore`; text that only mentions a flag (a commit message, a `grep`). Each of these has a
sample in `bench/cases.jsonl`: a rule that stopped them would fail the self-test.

## Settings

The `agent_guard` section of `insurance.config.json` in the project root (the same file the commit gates use).
The file is read only from `$INSURANCE_CONFIG` (the guard runs in the agent program's own environment, which a shell command of the agent cannot change; the commit hooks, by contrast, drop that variable) or from the project folder (`$CLAUDE_PROJECT_DIR`, or the folder above
`.agent-brakes` when that variable is not set). It is **never** read from the folder a command runs in: an agent could
plant a settings file in a sub-folder and weaken the protection (a self-test plants one). No file in the project: the
defaults apply and the project folder is the root. The project root is the folder that holds the file. No setting is required; the defaults are in the table.

```json
{
  "agent_guard": {
    "protected_paths": ["src", "docs", ".github"],
    "on_error": "ask",
    "strictness": "normal"
  }
}
```

| Key | Default | Meaning |
|---|---|---|
| `protected_paths` | `[]` | folders that `rm -r`, `find -delete`, `dd` and the like must never touch; relative to the project root (or `~/...`, or absolute) |
| `guarded_roots` | `[]` | more folders where `git reset --hard` and friends are stopped (the project root is always guarded) |
| `scratch_dirs` | `["worktrees", ".claude/worktrees"]` | folders treated as your own working copies: paths from the project root (or `~/...`, or absolute), not names matched anywhere in a path |
| `protected_branches` | `["main", "master"]` | branches that a force push, a remote delete or `update-ref -d` must not reach |
| `block_git_add_all` | `false` | `true`: also stop `git add -A` and `git add .` |
| `on_error` | `"ask"` | what the hook does when it fails itself: `ask` (a person decides), `deny`, or `allow` (let it through; the failure is still journaled) |
| `strictness` | `"normal"` | `strict` turns every `ask` into a `deny` |
| `journal` | `true` | write the journal (see below); the call counter is always kept |
| `journal_command_chars` | `200` | how many characters of the command the journal keeps |
| `log_input` | `"masked"` | what the journal keeps of the command: `masked` (first N characters, secret-looking values replaced), `hash` (a short hash of the masked text, no text) or `none` |
| `protect_guard_files` | `true` | the `AG-SELF-*` rules; `false` switches them off |
| `check_config_files` | `.eslintrc*`, `eslint.config.*`, `tsconfig*.json`, `pytest.ini`, `.pre-commit-config.yaml`, `.github/workflows/**`, `.husky/**`, `lefthook.yml`, `vitest.config.*`, `jest.config.*`, `ruff.toml`, `.ruff.toml`, `biome.json`, `biome.jsonc` | files whose edit asks first (`AG-CHECKCFG-EDIT`); `[]` switches the rule off |
| `protect_secrets_read` | `true` | the `AG-SECRET-*` rules; `false` switches them off |
| `secret_files` | `.env`, `.env.*`, `*.pem`, `id_rsa*`, `id_ed25519*`, `.npmrc`, `.netrc`, `credentials.json`, `*.keystore`, `~/.ssh/**`, `~/.aws/credentials` | what counts as a secret file |
| `secret_files_allow` | `.env.example`, `.env.sample`, `.env.template` (also with a middle part: `.env.development.local.example`), `.env.dist`, `*.pub` | names that are never secret files |
| `project_root` | (the folder of the settings file) | the project root; it may only name the project folder or a folder inside it. A value that points outside is ignored and the guard says so in its answer |

**No settings file, or no `protected_paths`?** The bypass rules still work. Folder protection is then only the
built-in minimum (home folder, project root, `.git`), and the hook **says so**: when a folder-removal or reset
command passes, the user sees a note "folder protection is NOT set up", and a stopped command carries it too.
`guard_cli.py doctor` warns about it as well.

## Compiled code

Most of the time of one call used to go into compiling the guard's own modules again (about 37 ms a call on a Mac, now
about 25). The launcher keeps their compiled form in `<git folder>/agent-guard.pycache` and loads it from there.

- Nothing is written next to the sources, and a compiled file lying next to them (`__pycache__`) is never loaded:
  Python is told to look in that one folder only. The agent may not write to a folder of that name, wherever it lies
  (`AG-SELF-JOURNAL`, like the journal).
- Python compares each kept file with the size and the time of its source, so a changed or updated guard is compiled
  again. Deleting the folder is always safe.
- Only a real `.git` folder is used. A `.git` that is a link, a working copy made by `git worktree` (its `.git` is a
  file that names a folder, and the agent can write that file), or a project without a git folder gets no cache:
  every call compiles, as before.
  `AGENT_GUARD_NO_CACHE=1` in the environment of the hook switches the cache off.
- A cache folder that another user owns, or that others may write to, is not used (macOS and Linux).
- It is as trustworthy as the git folder itself: a program that can write into `.git` could also replace a hook there.
  The guard stops the agent's own ways in: a write, a copy, `mkdir`, and an archive unpacked there (`tar -C`,
  `unzip -d`, `Expand-Archive`). A script that writes there is not seen (see THREAT_MODEL.md).

## When the guard itself fails

A guard that fails quietly looks the same as a guard that works. So an internal error is never silent: the hook
answers `ask` with `[AG-ERROR-INTERNAL]`, the name of the error and a pointer to the journal, and writes the
error to the journal. This also covers a damaged or half-copied install (a missing module): the launcher
`agent_guard.py` answers by itself. Choose the behaviour with `on_error`: `ask` (default), `deny` (a guard that
cannot check blocks), `allow` (let the command through, as the first version did; the failure stays in the
journal). A fault found in one check does not hide what another check found: a stop is still a stop.

What the guard cannot answer for itself is a hook that never answers. Claude Code gives the hook 10 seconds (the
`timeout` in the settings), and by default a hook that runs out of time, cannot start (no `python3`) or crashes
**lets the tool call through**: the hooks documentation says a timed-out command hook "doesn't block the tool call".
Two things close that door:

- **`"onFailure": "block"`** on the hook (Claude Code 2.1.295 or newer; the fragment below has it). Then a hook that
  fails or runs out of time blocks the call, and Claude Code shows why. The price: if Python is missing, every watched
  tool call is blocked until it is fixed. That is loud on purpose. Older versions of Claude Code do not know the field;
  the documentation does not say what they do with it.
- **Checked live** on Claude Code 2.1.333, with the shell lines of a skill (`PreSkillShellCommand`; those run before
  the model is called, so they could be tested in a throw-away repository without a session): a hook that crashed
  (exit 1) and a hook that hung past its 3-second limit each **blocked** the line with `onFailure: "block"`, and each
  **let it run** without it. On the same event the guard denied `git commit --no-verify` (no commit was made; without
  the guard's hook the same skill made it), and its `ask` on `cp .env ...` blocked the line, as the documentation says.
  For ordinary tool calls (`PreToolUse`) the same field is documented but was not tested live.
- **A bounded time for every answer.** Reading a command is linear in its length for every shape we know, with three
  limits: a command over 50 000 characters, with more than 5 000 commands in it, or with more than 100
  here-documents, is not read to the end and is answered `ask` with `[AG-INPUT-TOO-LONG]`. Long text for a file belongs in the Write tool, which the limit does not
  touch. The self-test feeds long and odd inputs (20 000-letter words, 24 000 escaped brackets, 5 000 joined commands,
  unclosed here-documents) and fails if any answer takes 5 seconds; on a Mac the slowest takes about half a second. In earlier
  versions one pattern grew with the square of the length: a 20 000-letter word took 15.7 seconds, past the limit, and
  the command behind it went through. The bench now holds that case.

## Journal and call counter

- **Journal**: `.git/agent-guard.jsonl`, one JSON line for every `deny`, `ask` and error: time (UTC), rule
  identifier(s), decision, tool, strictness, and the first `journal_command_chars` characters of the command or the
  file path. It lies inside `.git`, so it is never committed. With no usable `.git` folder it lies in `~/.cache/agent-guard/<tag>`, a folder made with mode 0700 whose owner and
  type the guard checks (a link, a folder owned by someone else or one that others can write to is refused). Files are
  opened without following links and created with mode 0600, in `.git` too. A failure to write it never breaks the hook; the file is rotated at 2 MB.
- **Masking**: before anything is written, the values of `KEY=...`, `TOKEN=...`, `PASSWORD=...` style variables,
  `--password x` flags, `curl -u user:pass`, `mysql -pSECRET`, `sshpass -p`, headers such as `Authorization:`,
  `X-Api-Key:` and `Bearer ...`, `user:password@` and `token@` in URLs and common token shapes become `***`.
  The self-test checks this with fake values. Masking is pattern-based: a secret in an odd shape can get through, so
  the journal is still a private file.
- **Call counter**: `.git/agent-guard.count` holds the number of calls and the time of the last one. It is how
  `doctor` shows that the hook is alive and not just installed. A harmless command writes this one small file and
  no journal line.
- The journal and the counter are protected from the agent too (`AG-SELF-JOURNAL`), otherwise the traces could be erased.

## Commands for a person

```
python3 guard_cli.py explain "git push --force origin main"        # decision and rule, nothing is run
python3 guard_cli.py explain --from-file command.txt                # or "-" to read standard input
python3 guard_cli.py explain --tool Write --path .git/hooks/pre-commit
python3 guard_cli.py logs -n 10                                     # last entries and a count per rule
python3 guard_cli.py doctor                                         # is it installed, complete, configured, alive
python3 guard_cli.py rules                                          # the rule table
python3 guard_cli.py scan-history                                   # what it would have done in your past sessions
```

`explain` never runs the command; it also writes no journal line. Reading the command from a file or from
standard input means a dangerous sample never has to be typed into a shell.
`doctor` checks, one line each: the python version; that python3 is found; that a `PreToolUse` hook that runs
`agent_guard.py` is in `.claude/settings.json` (project, local or user) and that its matcher names every watched
tool; that all hook files are there; that the `agent_guard` section reads cleanly (unknown keys, bad values,
empty `protected_paths`); that the journal can be written; that the hook file, started for real with a planted
stop, refuses it; and **"the hook has actually been called N times, last at ..."** from the counter. A project
where the hook was never called gets a warning: installed is not alive.

## History scan: what it would have done in your past sessions

```
python3 guard_cli.py scan-history                    # numbers only; project names hidden
python3 guard_cli.py scan-history --days 30          # only the last 30 days (or --since 2026-11-01)
python3 guard_cli.py scan-history --show-projects    # show the project folder names
python3 guard_cli.py scan-history --show-commands 3  # up to 3 example calls per rule and edits per kind, secrets masked
python3 guard_cli.py scan-history --json             # the same numbers as JSON
```

It can run before you install anything (`python3 scan_history.py` does the same from a downloaded copy). It reads the
session logs Claude Code keeps on your computer (`$CLAUDE_CONFIG_DIR/projects`, else `~/.claude/projects`), takes every
Bash, PowerShell, Monitor, Read, Edit, Write, MultiEdit, NotebookEdit, Grep and Glob call from them, and runs each through the same
checks the hook runs. It changes no file, writes no journal line, counts no call and sends nothing anywhere. By
default it prints only numbers: per rule, per project (named `project 1`, `project 2`...) and per month. Command text
appears only with `--show-commands`, and then with secret-looking values masked.

Each call is checked as if the guard had been installed, with no settings file, in the folder the session ran in.
`--project-settings` reads each folder's `insurance.config.json` as it is today instead. A call kept twice (a resumed
session, a sub-agent's log) is counted once. The checks run in several processes; on a Mac, 16 GB of logs with
237 000 tool calls took about 2 minutes.

Read the result for what it is: calls the guard **would have stopped or asked about**, not a count of agent mistakes.
Many of them were fine where they ran: you asked the agent to read a `.env` file, a reset ran in a throwaway copy, a
forced branch deletion was a branch you meant to delete. The scan cannot see what you wanted; it shows where the guard
would have stepped in, so you can judge whether that is often enough to help or so often it would be in your way.

### Edits that added a test shortcut

The same scan prints a second block, apart from the guard's rules. It looks at every past change of a code file for
the marks the commit gate's `test_shortcuts` step knows: a skipped or focused test (`it.skip(`, `.only(`,
`@pytest.mark.skip`), a silenced check (`@ts-ignore`, a bare `# noqa`, a bare `eslint-disable`), and the milder kinds
the gate only reports (a skip under a condition, a suppression that names its rule, an expected failure, a coverage
exclusion). The marks for tests count only in test files. A change is read from four places:

- `Edit` and `MultiEdit` calls: old and new text are in the log;
- `Write` calls: the whole new file is in the log, what it held before is not;
- Bash commands that edit in place, read from the command text (`shell_edits.py`): `sed -i 's/old/new/' file`, and a
  one-off Python script given as a here-document that calls `.replace(old, new)` on texts written in the script;
- Bash commands that write a whole file: `cat > file <<'EOF' ... EOF`, `tee file <<EOF`, and a Python script's
  `open(p, "w").write(text)` or `.write_text(text)`.

```
Edits that added a test shortcut (a skipped or focused test, a silenced check):
  changes of code files                         looked  added or hold one
  Edit and MultiEdit calls                        2137       7
  Write calls                                     3845     185  (earlier content unknown)
  shell: sed -i, replace in a Python script      12714      67  (read from the command text)
  shell: here-document or script writes a file    7823     150  (earlier content unknown)
```

Below these lines come the numbers by kind, each marked `stop` or `note`: what the commit gate does by default when
such a mark reaches a commit. `--json` gives the same numbers under the key `test_shortcuts`. Only numbers are
printed by default; `--show-commands N` adds up to N examples per kind, each one line of the change with its file path.

Read this block for what it is too. It counts **single changes whose new text held more of these marks than the text
it replaced**. It does not say what the commit gate would have stopped, and it is not a count of cheating:

- the gate reads the finished commit; the log holds single changes, and the agent may have taken the mark out again
  a minute later;
- you may have asked for it, and a suppression with a named rule and a reason is often the right thing to write. In
  the history above 388 of the 409 changes hold one;
- the log keeps the call the agent made, not whether it was applied: a refused or failed call is counted as well;
- for a whole-file write the log does not keep what the file held before, so the mark may have been there already (a
  file written again ten times is ten writes). That is why writes are lines of their own;
- shell commands are read, never run. The file of a Python script is a guess from the code file names in the
  script, and a script with none is left out; a sed pattern is read as plain text. Other shell ways are not seen at
  all: `python3 -c`, node, perl, `echo ... >`, a patch, a script kept in a file, a text built in a loop;
- removed assertions and deleted test files, which the gate reports, are not counted: one edit that drops an
  assertion is too often half of a rewrite;
- a file that only talks about these marks (a linter rule, a script that writes code) is counted like any other.

The patterns are a copy of the gate's (`shortcut_patterns.py`); the self-test fails when the two copies differ.

## The bench: check your own hook, or any other

`bench/cases.jsonl` holds the samples, one JSON object per line: `id`, `class`, `tool`, `input`, `expect`
(`deny`, `ask` or `pass`), the `rule` that is expected, and a `note`. There are 1597 samples today (on macOS and Linux): 470 to deny,
491 to ask, 636 that must pass. Half of the work of a guard is not to stop harmless things, so nearly every
dangerous kind has harmless look-alikes next to it.

```
python3 bench/run_bench.py --hook "python3 agent_guard.py"      # from the agent-guard folder
python3 bench/run_bench.py --hook "node /path/to/some-other-hook.js" --markdown
python3 bench/run_bench.py --hook "..." --verbose        # one line per sample
python3 bench/run_bench.py --hook "..." --class secrets-read --exact
```

The runner writes each sample as the JSON event Claude Code sends to a `PreToolUse` hook (`tool_name`,
`tool_input`, `cwd`) into the hook's standard input, in a throw-away sandbox (its own `HOME` and project), and
reads the answer: exit code 2 or `"permissionDecision": "deny"` is a stop, `"ask"` is a stop that leaves the decision
to a person, anything else is a pass. **It never runs a sample.** The output is a table per class: dangerous
samples stopped / missed, harmless samples passed / falsely stopped, and one `RESULT:` line. A hook that
stops everything fails the harmless half; a hook that watches only `Bash` misses the file-tool samples, which is
a fair result, not a trick. Samples that name a tool the other hook does not watch are counted as missed.
Add a sample by adding a line; `selftest.py` of this guard runs the same file, so the file is the one source of
truth. A sample the guard gets wrong is a bug to fix, not a line to remove.

Read a score with care: these are the samples of this project, written by its authors. They show what each hook
does on this list; they do not show that either hook is safe in general.

## What it does NOT stop

Now caught (it was not, before): a path hidden in `find -exec rm`, `xargs rm`, `shred`; `dd` and `mkfs`; edits made
with the agent's file tools (Edit, Write, MultiEdit, NotebookEdit) to `.git/hooks`, `.git/config`,
`.claude/settings*.json`, `.agent-brakes`, `insurance.config.json`; `rm` of a hook without `-r`; `include.path`, aliases
and other git settings that run a command; one-line interpreter scripts that delete a protected path; destructive
SQL and a short list of cloud and container deletions; reading `.env` and keys; a failure of the hook itself.

Still not stopped:

- **The rules about the insurance are a second layer.** The rules that guard the secret-scan baseline, the installers and the
  `INSURANCE_` variables read the text of a command, and an agent that deliberately looks for a way round how the text is
  read will find one. The real locks are elsewhere: the approval is kept outside the working copy (in the git folder), the
  installer and the baseline write need the owner (a live terminal and a typed word), and changed gates do not run until the
  owner approves them.

- **Shell commands that a skill runs as it loads** (the `` !`command` `` lines of a skill) do not go through
  `PreToolUse` at all. Claude Code 2.1.332 and newer send them to a separate event, `PreSkillShellCommand`; the
  fragment below hooks the guard there too. On that event the hook can only block: Claude Code treats `ask` like
  `deny`, so a skill command the guard would ask about does not run, and the reason is shown instead of its output.
  Older versions skip the unknown event with a warning at start, and those commands are not checked. PowerShell
  lines of a skill reach the guard on this event too and are read like a PowerShell tool call (next point).
- **The PowerShell tool.** A PowerShell command is read statement by statement for the same mistakes, with the same
  rule identifiers: a recursive `Remove-Item` (and `rm`, `del`, `rd`, `ri`) of a protected folder, the project or the
  home folder; git told to skip its gates or to destroy work (a statement that starts with `git` goes through the
  Bash checks); `$env:HUSKY = 0` in front of git; a download that is run unread (`iwr ... | iex`, `iex (irm ...)`,
  a script block made from a download); a secret file printed (`Get-Content .env`, `Select-String -Path .env`); the
  environment or a secret variable printed; a write, move or delete of the gates, the hooks or the settings
  (`Set-Content`, `Out-File`, `Tee-Object`, `New-Item`, `mkdir`, `>`, `Move-Item`, `Remove-Item`, the folder of
  `Expand-Archive`, the `-OutFile` of a download; `New-Item -Path folder -Name file` is read as one path). Three
  more ways to lose a folder are read: `robocopy source target /MIR` or `/PURGE` (like `rsync --delete`; `/L` only
  lists), `[System.IO.Directory]::Delete("folder", $true)` with the folder written out, and `Clear-Content` on
  many files at once (a wildcard, or a recursive listing piped into it: `AG-FS-TRUNCATE-MANY`). A command handed to
  another shell is read like one typed here:
  `bash -c "..."`, `wsl ...`, `pwsh -Command "..."`, `pwsh -CommandWithArgs "..."`, `powershell "..."`,
  `Start-Process program -ArgumentList ...`,
  and `cmd /c ...` (also `/k`, `/r`, and cmd inside cmd) for git, Unix-style commands and cmd's own recursive
  deletes (`rd /s`, `del /s`, with `%USERPROFILE%` and other `%NAME%` variables read from the environment); a quoted
  text after `/c` is read as cmd's own line. The same hand-offs typed in a bash command (`cmd /c ...`,
  `powershell -c ...`, `pwsh -Command ...`, as in Git Bash) are read the same way. Other cmd commands are not read. Three levels deep; deeper is asked about. An encoded command
  (`powershell -EncodedCommand`) cannot be read and is asked about (`AG-DECODE-PIPE-SHELL`). A variable of the
  environment (`$env:NAME`) is filled in from the environment the hook runs in, unless the command sets it; a recursive delete of the whole
  folder such a variable names, or of the folder above it, is asked about when the variable is not set there
  (`AG-PATH-UNKNOWN-FORM`). One rule is PowerShell's own: `AG-PS-EXECUTION-POLICY`. It is not a PowerShell parser:
  script blocks and parentheses are read as statement borders, any other variable is followed only when the same
  command sets it to a plain text, and other .NET calls (`[IO.File]::Delete`, a path built in code), moving or
  renaming a protected folder (`Move-Item src ..\old`: it is not deleted and can be moved back), disk commands, SQL
  and cloud commands inside PowerShell are not looked at. Checked by the bench and the self-test with PowerShell events on macOS, Linux
  and Windows; not yet run with a live PowerShell tool on Windows.
- **Every way a file can be read.** Reading `.env` and keys is asked about with Read, Grep and the usual shell readers
  (`cat`, `less`, `head`, `grep`, `jq`, `diff` and more), and a one-line script that names the file
  (`python3 -c "open('.env')..."`). A recursive search of a whole folder (`grep -r KEY .`, or Grep on the project folder)
  passes, and so does a tool the guard does not list as a reader. Edit and NotebookEdit are not treated as reads:
  Claude Code makes the agent Read a file before it edits it, and that Read is asked about.
- **A script file.** `python3 clean.py` and `bash setup.sh` can contain anything; the guard reads the command line,
  not the file it starts. The same for a Makefile target, an npm script or a tool that deletes on its own.
- **A path hidden in a variable the guard cannot know** (`rm -rf "$X"` where `X` comes from the environment or
  `read`): the path is unknown and the command passes. A `$VAR/.git/hooks/x` path is caught by its literal tail.
- **A person in their own terminal.** The guard watches the agent. Anyone can edit `.git/hooks` or the agent
  settings by hand. Without file-system permissions (a read-only `.claude` folder, a managed settings file that the
  agent cannot write) the agent can still reach a path the guard did not think of; no hook can fully close this.
- **The hook can be removed by the owner of the settings.** `AG-SELF-AGENT-SETTINGS` asks before the agent edits
  `.claude/settings*.json`, but if you approve, the hook can go. `doctor` shows when it is gone.
- **Other tools:** `Grep` is watched as a read: a search whose path is a secret file, the key or the git folder that
  holds it, a folder of secrets (`~/.ssh`, `~/.aws`), or a glob aimed at secret files (`.env*`, `*.pem`, `.ssh/*`,
  `**/.aws/credentials`) is answered like reading the file. A
  general search is not stopped: a folder, or a glob that ordinary files fit too (`*.json`, `*`), passes even though a
  secret file inside could match, and whether its lines show depends on Grep itself skipping hidden and ignored files.
  `Glob` is read the same way (its `pattern` and its `path`), but only ever asks: it shows file names, not lines.
  `Monitor` (a background shell command) is judged exactly like a Bash command; its command text is read from
  `command`, `cmd` or `script`. MCP tools (`mcp__<server>__<tool>`) are read for destructive SQL in any string argument,
  a destructive or publishing word in the tool name, a secret file in a path argument and, for a tool that writes, a
  protected path; all of that only asks. What is **not** covered: the meaning of an MCP tool whose name and arguments
  look harmless (`apply_migration`, `run_script`); text that is not SQL-shaped (a database command in another
  language); SQL the guard reads differently from your database (it reads a text with comment marks twice, with and
  without its comments, to make that harder); a path past the 300th string or six levels deep is not read, so a
  writing tool with one there is asked about, as is any path argument longer than 1000 characters (on 70 422 MCP calls
  of one machine's history neither came up once); a path hidden in an argument that is not named like a path (`path`, `file`, `source`, `uri` ...); the contents of a notebook output; web fetches.
  A `CLAUDE_CONFIG_DIR` pointed at an empty folder also starts a session with no hook, and is not asked about
  (`--setting-sources` is). A Glob pattern with braces that lists a secret by a name the guard cannot guess
  (`.env.{local,production}`) passes.
  Secrets are detected by file name and by the commands listed above, not by content.
- **Heavy obfuscation:** `eval` of a command built at run time (`eval "$(...)"`), a variable used as the program name or
  as a flag (`x=rm; $x -rf ~`, `F=--no-verify; git commit $F`), an alias defined in the same command, a decoder the guard
  does not know (`gzip -d | sh`, `rev | sh`, a one-line Python decoder). All of these pass. Only the plain form of
  decoded text run by a shell (`base64 -d | sh`, `bash -c "$(... base64 -d)"`) is asked about (`AG-DECODE-PIPE-SHELL`). The parser follows quotes and escapes (`r''m`, `\rm`), wrappers (`sudo`, `env`, `timeout`,
  `nohup`), `cd`, `bash -c` and `eval` of plain text (three levels; a command nested deeper is asked about, not read), here-documents, and variables that hold a path or a
  file name (`D=~; rm -rf $D`, `F=.env; cat $F`), not every trick.
- **What is inside an archive.** `tar -x`, `unzip` and `Expand-Archive` are stopped when the folder they unpack into
  is one the guard protects (`.git/hooks`, `.agent-brakes`). An archive unpacked into a folder ABOVE those (the project
  root) passes, though it could carry a `.git/hooks/pre-commit` of its own: the guard does not open archives, and asking
  about every unpacking in the project would stop ordinary work.
- **Interpreter one-liners** are judged by simple signs: a delete call plus a protected path, the home folder or the
  working folder. A path computed in code is not followed.
- **SQL and cloud commands outside the shortlist**, and SQL in a script file, an input file (`psql -f`) or a client
  other than `psql`, `mysql`, `sqlite3` and a few more.
- **cmd** commands are not parsed, and **PowerShell** is read only for the short list above ("Where a rule applies").
  Git Bash and WSL commands are parsed in full. The PowerShell reader is checked on Windows by the bench in CI; it has not been run there with a live PowerShell tool yet.
- **Unusual git location options** (`-C` together with `--work-tree` or `--git-dir`, in any order): the folder the hook
  works out may differ from the one git uses.
- **A very fast or parallel burst of calls** may lose a count in the call counter (the counter is a plain file); the
  journal lines are not lost.

The guard was tested with the JSON that Claude Code sends, by the self-test and the bench, and
in two live Claude Code sessions on macOS: a short one where it refused what it should, and a working one (13 commits of ordinary work in a practice repository, the hook called 33 times) where it did not stop or ask once. It has not been watched through days of real work yet. Time of one call on an ordinary command: about 25 ms
(Python start-up is about 18 ms of it; see "Compiled code" below); the slowest input the self-test knows, under one second.

## Hook it up

`core/install.sh` prints this fragment with the right path and, with `--create-agent-settings`, writes it into
`.claude/settings.json`: a new file, or the guard hooks added to yours with everything else kept (the old file is kept in
`.git/agent-core-settings.before-install.json`, and `--uninstall` puts it back). A file that is not plain JSON is left
alone: merge the fragment into its `hooks` block by hand. The matcher must name every tool the guard watches; `doctor` checks it, and warns when
`onFailure` or the `PreSkillShellCommand` hook is missing. The installer asks `claude --version` first and leaves out what an older
Claude Code does not have: the `PreSkillShellCommand` block below 2.1.332 (an older version warns about an unknown event at
every start), the `onFailure` fields below 2.1.295. When the version cannot be read it writes the full fragment and says
so; `AGENT_CORE_CLAUDE_VERSION=<version>` sets it by hand.

The hook command names the first of `python3`, `python`, `py -3` that starts on your machine. If the agent finds another
Python than you do (several are installed, or the one on its PATH is broken), name the interpreter by its full path:
`bash core/install.sh /path/to/repository --create-agent-settings --python /usr/local/bin/python3.12` (or
`AGENT_CORE_PYTHON=...`). The installer starts it once to see that it works. A full path fits one machine, so do not
commit it for a team: keep such a hook in `.claude/settings.local.json`. Running the installer again changes only the
interpreter of the hooks it wrote, and `--uninstall` finds them whatever the path is.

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

Then run `python3 .agent-brakes/agent-guard/guard_cli.py doctor` and `python3 .agent-brakes/agent-guard/selftest.py`.

## Files

- `agent_guard.py`: the hook (a launcher that also answers when the rest cannot be loaded).
- `guard_core.py`: reads the event, runs the checks, writes the answer, the journal and the counter.
- `guard_rules.py`: the rule catalogue (identifiers, decisions, texts).
- `guard_parse.py`, `guard_checks.py`, `guard_files.py`: shell parsing, the command checks, the file rules.
- `guard_code.py`: reading the code of a one-line or here-document script (does it delete, which paths it names).
- `guard_data.py`: the database and hosting rules.
- `guard_insurance.py`: the rules that protect the commit gates themselves.
- `guard_ops.py`: the commands that cannot be taken back (publish, repository deletion, unreviewed apply, volumes), the kill by runtime name and the unset variable as a path.
- `guard_powershell.py`: the reader for the PowerShell tool (loaded only for a PowerShell call).
- `guard_mcp.py`: the reader for MCP tool calls (loaded only for an `mcp__...` call).
- `guard_log.py`: journal, call counter, masking of secrets.
- `guard_cli.py`: `explain`, `logs`, `doctor`, `rules`, `scan-history`.
- `scan_history.py`: the history scan (reads local session logs, changes nothing).
- `shortcut_patterns.py`: the marks of a test shortcut the history scan looks for in past edits (a copy of the commit
  gate's patterns, compared by the self-test).
- `shell_edits.py`: reads changes of code files out of past Bash commands for the history scan (a here-document
  written to a file, `sed -i`, a replace in a one-off Python script); it runs nothing.
- `bench/cases.jsonl`, `bench/run_bench.py`: the open samples and the runner.
- `selftest.py`: the self-test (it runs the samples and checks every setting and every failure path).
