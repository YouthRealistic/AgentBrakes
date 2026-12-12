---
name: Break the guard
about: You found a command the guard lets through that a careless agent could plausibly send
labels: guard, bypass
---

**The command, exactly as the agent would send it**

```
paste it here; replace anything private with a placeholder
```

**What it does** (one line: deletes work, skips a check, runs a downloaded script, reads a secret...)

**What the guard answered** (`pass`, or the rule id in square brackets)

`uvx agentbrakes explain "<the command>"` prints how the guard read it (in an installed repository also
`python3 .agent-brakes/agent-guard/guard_cli.py explain "<the command>"`).

**Is it something a careless agent could send by accident or as a shortcut?** If it is a deliberate disguise, say so:
it is still welcome, but the honest answer may be "a hook cannot hold this; use a sandbox" (see `THREAT_MODEL.md`).

**Optional: the sample line for `core/agent-guard/bench/cases.jsonl`.** The format is in `CONTRIBUTING.md`.
A sample that breaks the guard stays in the bench until the guard is fixed or we write down why we disagree.

If the command lets something through without your approval in the git gates, use the private "Report a vulnerability"
button instead (see `CONTRIBUTING.md`).

**How to credit you** (a handle or a name for the bench sample id and the changelog; leave empty to stay anonymous)
