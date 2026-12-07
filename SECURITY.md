# Security policy

AgentBrakes catches mistakes an AI agent makes; it is not a sandbox and does not hold back someone who is looking for a
way around it. What it does and does not protect against is written down in [THREAT_MODEL.md](THREAT_MODEL.md).

## Reporting

- **A way around the gates or the guard** (something gets through without your approval, not just a command spelling
  the guard does not know yet): please report it privately with the **Report a vulnerability** button on the
  repository's Security tab. Include the command or the steps, the operating system, and the Claude Code version.
- **A command the guard gets wrong** (stops something harmless, or lets a careless mistake through): open an ordinary
  issue with the command. It becomes a bench sample, as [CONTRIBUTING.md](CONTRIBUTING.md) describes.

## What to expect

This is a small project kept by one person. A private report gets an answer as soon as it can, usually within a few
days. A confirmed problem is fixed with a bench sample that fails on the old code, and the fix is described in
[CHANGELOG.md](CHANGELOG.md).

## Supported versions

Only the latest release and the `main` branch get fixes.
