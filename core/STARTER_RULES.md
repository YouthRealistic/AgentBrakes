# Ten starter rules for an AI coding agent

Copy this file into your project as `CLAUDE.md` (or paste the rules into the one you have). The agent reads it
at the start of every session. Ten rules are few enough to be read; add an eleventh only after a mistake of your
own.

Each rule came from a mistake that happened in real work with one agent. Several of them are enforced by the
packages of this repository (`core/insurance` and `core/agent-guard`); the rest are words you hold the agent to.

1. **A mechanism that runs is not a mechanism that works.** After anything automatic runs for the first time,
   look at the data it should have changed and compare before and after.
2. **Say "done" only when the source of truth says so.** Not a timer, not a finished background command, not a
   success status. Read the state of the thing itself.
3. **A check counts only after it failed on a planted fault.** Break the thing the way the real bug does, see
   the check go red, then restore it. (Run `python3 .agent-brakes/insurance/selftest.py` to watch this happen.)
4. **Commit by paths.** `git add <paths>`, then `git commit -m "..." -- <paths>`. Never a bare commit after a
   refused one: look at what is staged first.
5. **Do not put a check behind a pipe.** `check | tail` hides the exit code of `check`. Redirect the output to a
   file and test the exit code, or a push will go through on a failed check.
6. **No customers' personal data in git.** Use placeholders in tests and documents; keep real data in an ignored
   file or read it from the database.
7. **A secret that appeared in a chat, a log or a screenshot is exposed.** Do not trace scripts that handle
   secrets, do not screenshot pages with secrets in fields, and tell the owner at once so the secret can be rotated.
8. **What a customer will see or receive is shown to the owner first and ships switched off.** A filled-in
   form is not consent.
9. **Places on the red list need a question before the edit, however small.** Keep a short list of things the
   agent must not do without the owner's "yes" (money, messages in the owner's name, deletion, customers' data)
   and write its location in this file. Meeting one means stop and ask.
10. **A task longer than about ten tool calls gets a note in a file.** Goal, "done when", decisions and reasons,
    what is done and how it was checked, next step. Update it before you answer, so a new session can pick it up.

## What this is

Ten rules from practice, written to stand on their own. It is not a complete method and not a
guarantee: these are the rules that turned out to matter in one setting. Some assume things you may not have
(a shared working tree, background jobs, a database); skip a rule that does not match how you work.
