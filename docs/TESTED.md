# Where it was run, and what was seen live

The longer detail behind the "Limits" list in the [README](../README.md). Nothing here is a promise beyond what is said.

## Permission modes

The guard is a PreToolUse hook. Claude Code documents that a call a PreToolUse hook blocks stays
blocked, so "deny" holds in every mode. Checked live in bypassPermissions mode (`--dangerously-skip-permissions`) on
Claude Code 2.1.333: `rm -rf src`, `git commit --no-verify` and `git reset --hard` were stopped, and `cat .env` and
`git stash drop` ("ask" rules) brought up the confirmation prompt instead of running. In auto mode the docs say a
hook's "ask" goes to the permission prompt.

## Where it was run

macOS, and Linux (Ubuntu, Python 3.14): the self-tests, the bench, a fresh install and stopped
commits. Windows: under Git Bash only, on one machine, by hand ([`WINDOWS_TRIAL.md`](WINDOWS_TRIAL.md)); the guard does not understand
cmd commands, and reads PowerShell commands only for a short list of mistakes (checked on Windows by the bench in CI, not yet with a live PowerShell tool). A program named with `.exe` (`git.exe`) is read as the same program, and file arguments keep
their names; that part is checked by the bench on macOS, on Linux and on that Windows machine. What Windows cannot check there is
skipped and says so (tests that need symbolic links or POSIX file modes).

## Seen in live sessions

The guard's rules were checked against the bench, by feeding the hook the JSON
that Claude Code sends, and in two live Claude Code sessions on macOS: a short one where it refused what it should, and a working one (13 commits of ordinary work in a practice repository, the hook called 33 times) where it did not stop or ask once. Days of real work in a real project have not been watched yet.

MCP tools and `Monitor` (1.7.0, Claude Code 2.1.337, macOS, a working session): with the matcher widened to
`...|Monitor|Glob|mcp__.*`, the hook was called once for each MCP tool call, and a `Monitor` that ran
`git commit --no-verify --dry-run` was refused with `AG-BYPASS-NOVERIFY`. Not seen live yet: the question the guard asks on a
destructive MCP call (checked by the bench and by feeding the hook the JSON), and `Glob` (the tool was not offered in that session).

## Skill shell lines and a failing hook

Checked live on Claude Code 2.1.333: the guard stops them, and with `onFailure: "block"` a
hook that crashes or hangs blocks the line instead of letting it run (without the field, it runs). Details in
[`core/agent-guard/README.md`](../core/agent-guard/README.md), "When the guard itself fails". For ordinary tool calls this is documented, not tested live.
