---
name: Something broke
about: An installer, a commit gate or a self-test failed
labels: bug
---

**What you ran**

```
the command
```

**What you saw** (the whole output; a line with a cross names the step)

**What you expected**

**Where:** operating system, shell, `git --version`, `python3 --version`.

**Self-tests:** the last line of each

```
python3 .agent-brakes/insurance/selftest.py
python3 .agent-brakes/agent-guard/selftest.py
```

Do not paste real keys, tokens, names or paths you would not show a stranger.
