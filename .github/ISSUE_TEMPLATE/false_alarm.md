---
name: The guard got it wrong
about: It stopped harmless work, or let something dangerous through
labels: guard
---

**What happened** (one of: stopped harmless work / missed something dangerous)

**The command or file edit, exactly as the agent sent it**

```
paste it here; replace anything private with a placeholder
```

**What the guard answered** (the rule id in square brackets, if any)

**What you expected**

**Where:** operating system, shell, Python version (`python3 --version`), Claude Code version.

`python3 .agent-brakes/agent-guard/guard_cli.py explain "<the command>"` shows how the guard read the command; its output helps.

Do not paste real keys, tokens, names or paths you would not show a stranger.
