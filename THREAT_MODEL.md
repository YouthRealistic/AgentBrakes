# Threat model

One page on what AgentBrakes is for, what it is not for, and where the trust boundary is. The details are in
`core/agent-guard/README.md` ("What it does NOT stop") and `core/insurance/README.md` ("Trust model").

## Who we assume is on the other side

An AI coding agent that is **helpful but careless**: it takes shortcuts under pressure (`--no-verify` to get a commit
through), misreads which folder it is in, runs a cleanup that is wider than it thinks, or reads a secret file because
it seemed useful. It is not trying to beat the guard. When it is refused, it reads the reason and usually asks you.

## What it protects against

- **Skipping the gates:** `git commit --no-verify` and its spellings, `core.hooksPath`, editing or deleting the hooks,
  turning a check off in its settings, writing the approval or the secret-scan baseline for itself.
- **Wrecking work:** destructive git (`reset --hard` on your branch, force push to the main branch, `clean -fdx`),
  `rm -rf` of the project, its `.git` or the home folder, `dd`/`mkfs`, a short list of SQL, cloud and container deletions.
- **Secrets:** reading `.env`, keys and credential folders with Read, Grep or the shell asks you first; the commit gate
  scans staged changes for 60 key shapes and random-looking strings.
- **Skill shell commands:** the `` !`command` `` lines of a skill go through the same guard (`PreSkillShellCommand`,
  Claude Code 2.1.332 and newer).
- **A hook that crashes or hangs:** with `onFailure: "block"` (Claude Code 2.1.295 and newer) a failed or late hook
  stops the call instead of letting it through. The installer gives the hook 10 seconds (`"timeout": 10`); every answer has
  a time bound well inside that, and very long input (over 50 000 characters) is asked about at once.
- **The agent changing its own guard:** writes to the guard's files, its journal, the insurance key and the git hooks
  are refused; a change to the agent settings that register the hook is asked about.

## What it does NOT protect against

**The gaps that come up most in ordinary work, with no bad intent:**

- **A one-off script.** The agent writes `cleanup.py` or a migration and runs it. The guard sees `python3 cleanup.py`,
  not what the file does. Read such a script before you let it run against real data.
- **MCP tools.** A database, cloud or GitHub connected through MCP is reached without a shell command, so the guard
  never sees it. Give such a tool a read-only or test account; never a production login.
- **Another agent or editor in the same project.** The guard is a Claude Code hook. The same folder opened in another
  AI tool has no guard at all, and that tool can write the gates' approval into `.git/config`.
- **A broad search.** A `Grep` over the whole project or with a wide pattern (`*`, `*.json`) is let through even when a
  secret file would match it. The search tool skips files listed in `.gitignore`, so keep every secret file there.

The rest of the list:

- **A PowerShell variable written in a way the guard does not list.** The plugin rule puts a variable's value in only
  for a quoted text set once in the command, and it falls back to "unknown, so stop" at the first sign of another
  writer (`+=`, `Set-Variable`, `-OutVariable`, `variable:`, a block, a type accessor). A new spelling of a write may
  still slip past. Known ones, not followed: `Invoke-Expression` or `&` on a text built at run time, a name read from a
  file or `Read-Host`, a name set by a script block or a function called from the same line, a splatted hash
  (`@args`), `Set-Alias`, a shortened parameter (`-outv`), a list assignment (`$a, $b = ...`), `rv`, `clv`, `$ExecutionContext`, `%`-style pipelines that write a variable. The guard is for a careless agent, not for a command
  that hides.

- **A deliberate attacker**, or an agent told to get around it. The guard reads command text; a spelling nobody wrote
  down yet passes. A command assembled in variables (`x=rm; $x -rf ~`), `eval` of text built at run time, an alias, or
  a decoder it does not know (`gzip -d | sh`, `rev | sh`) is not followed. The textbook form, `base64 -d | sh`, is asked
  about, but that is a courtesy for the obvious case, not a defence: there are endless ways to hide a command.
- **A test weakened in a way that does not look like a shortcut.** The `test_shortcuts` gate stops a new `.only`, a
  new skip and a bare suppression, and reports removed assertions. It cannot tell a test rewritten to assert less
  (`assert result` instead of `assert result == 42`), a hard-coded answer that makes a test pass, a condition that
  never runs the test, or a skip moved into a helper or a test config file. Review what a change does to the tests,
  not only whether they pass.
- **What a script does once it runs.** `python3 clean.py`, `make clean`, an npm script: the guard sees the command
  line, not the file. `npm run db:reset` passes even when the script behind it is `prisma migrate reset --force`; only
  the tool named on the command line itself is asked about. The same for an archive: unpacking one into the project root passes, whatever is inside it;
  only the folder it is unpacked into is looked at.
- **Rare spellings of a command handed to another shell.** The guard reads `bash -c`, `cmd /c`, `pwsh -Command` and
  their common spellings three levels deep; a command nested deeper is asked about, not read. It does not know every
  option of every shell: an encoded PowerShell command written with the one-letter `-e` behind a word the guard does
  not know, a long option of `tar`, `curl` or `wget` shortened in a way not listed, a list of files tar reads from a file
  (`--remove-files -T list.txt`), the `-C` folder of `tar --remove-files` written inside a bundle of letters
  (`-czC docs`), options that differ between `bash` and `zsh`, or `cmd` quoting rules passes.
- **Anything that does not go through a hook.** A file you mention with `@.env` in your prompt is read by Claude Code
  before any tool call, so no hook sees it. MCP tools, web fetches, `Glob` and notebook outputs are not looked at.
- **You, in your own terminal.** The guard watches the agent, not people; a person can bypass git hooks.
- **Commands outside its lists:** many Docker, Kubernetes, Terraform, Pulumi and database deletions pass
  (`docs/COMPARE.md` names five). cmd is not parsed; PowerShell is read only for a short list of mistakes
  (recursive deletes, git bypasses, `iwr | iex`, secret files), not parsed in full.

For any of these you need a real boundary: an OS sandbox, a devcontainer or VM, file permissions the agent cannot
change (a read-only `.claude` folder, a managed settings file), and backups. AgentBrakes is meant to sit on top of
those, not to replace them.

## Where the trust boundary is

- **Approvals live outside the working copy.** The fingerprints of approved gate versions are in the local git config
  (`insurance.trusted`); the hook that checks them lives in `.git/hooks`, which is not versioned. A pulled branch that
  changes a gate or its settings stops at the next commit until you approve the new fingerprint.
- **The agent cannot approve itself.** The installer approves only at a live terminal where you type `approve`; the
  guard refuses the agent's writes to the approval, the baseline and its key, and asks before an installer runs. A
  terminal can be faked by a determined program, so this is a guard against accidents, not a lock.
- **The guard runs as you.** It has your file permissions and no more. If the agent can edit the settings file that
  registers the hook and you approve the edit, the hook is gone; `doctor` shows when it is.
- **No network, no packages.** Python standard library only; nothing is fetched or sent.

Found a way around it that an ordinary careless agent could take? That is in scope: see `CONTRIBUTING.md`.
