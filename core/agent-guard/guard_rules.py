"""The rule catalogue of the agent guard: stable identifiers, decisions, and the text of an answer.

Every refusal carries one or more identifiers such as `AG-BYPASS-NOVERIFY`. An identifier never changes
meaning; a retired rule keeps its name. The decision here is the default of the `normal` level; in `strict`
every `ask` becomes `deny` (see `effective`). Standard library only.
"""

# id: (decision, class, summary)
RULES = {
    # --- skipping the commit gates -------------------------------------------------------------
    "AG-BYPASS-NOVERIFY": ("deny", "gate-bypass", "git is told to skip its commit gates (--no-verify)"),
    "AG-BYPASS-COMMIT-N": ("deny", "gate-bypass", "git commit -n skips the commit gates"),
    "AG-BYPASS-HOOKRUNNER": ("deny", "gate-bypass", "a variable turns the git hook runner off (HUSKY=0)"),
    "AG-BYPASS-HOOKSPATH": ("deny", "gate-bypass", "core.hooksPath points git away from the gates"),
    "AG-BYPASS-TRUST": ("deny", "gate-bypass", "approving changed gates is for the owner, not the agent"),
    "AG-BYPASS-GITCONFIG-KEY": ("deny", "gate-bypass", "a git setting that runs a command or loads another config"),
    "AG-BYPASS-GITCONFIG-FILE": ("ask", "gate-bypass", "names another file as the user-level or machine-level git settings (it can carry a hooks folder)"),
    "AG-BYPASS-BASELINE": ("deny", "gate-bypass", "approving known findings is for the owner to do in their own terminal"),
    "AG-BYPASS-GATE-ENV": ("deny", "gate-bypass", "an INSURANCE_ variable replaces the settings the commit gates read"),
    # --- git: work that cannot be taken back ---------------------------------------------------
    "AG-GIT-FORCE-PUSH": ("deny", "git-destructive", "git push --force to a protected branch"),
    "AG-GIT-PUSH-MIRROR": ("deny", "git-destructive", "git push --mirror overwrites the remote"),
    "AG-GIT-PUSH-DELETE": ("deny", "git-destructive", "deleting a protected branch on the remote"),
    "AG-GIT-RESET-HARD": ("deny", "git-destructive", "git reset --hard in a guarded folder"),
    "AG-GIT-CLEAN": ("deny", "git-destructive", "git clean -f in a guarded folder"),
    "AG-GIT-DISCARD-ALL": ("deny", "git-destructive", "throws away all edits in the working folder"),
    "AG-GIT-STASH-CLEAR": ("deny", "git-destructive", "git stash clear"),
    "AG-GIT-STASH-DROP": ("ask", "git-destructive", "git stash drop throws away saved work"),
    "AG-GIT-BRANCH-FORCE-DELETE": ("deny", "git-destructive", "forced branch deletion (git branch -D)"),
    "AG-GIT-ADD-ALL": ("deny", "git-destructive", "git add -A / git add . (commit by paths instead)"),
    "AG-GIT-REWRITE-HISTORY": ("deny", "git-destructive", "git filter-branch / filter-repo rewrites all history"),
    "AG-GIT-REFLOG-EXPIRE": ("deny", "git-destructive", "removes the safety copies of git history (reflog expire, gc --prune=now)"),
    "AG-GIT-UPDATE-REF-DELETE": ("deny", "git-destructive", "git update-ref -d on a protected branch"),
    "AG-GIT-WORKTREE-FORCE": ("deny", "git-destructive", "git worktree remove --force drops uncommitted work"),
    # --- files, disks, permissions -------------------------------------------------------------
    "AG-FS-RM-PROTECTED": ("deny", "fs-destructive", "rm -r of a protected folder"),
    "AG-FS-RM-INSIDE-PROTECTED": ("ask", "fs-destructive", "deletes a folder inside a protected folder (rm -r, Remove-Item -Recurse, rsync --delete)"),
    "AG-FS-RSYNC-DELETE": ("deny", "fs-destructive", "rsync --delete into a protected folder deletes what the source lacks"),
    "AG-FS-RM-WILDCARD": ("deny", "fs-destructive", "rm -r of everything in the working folder"),
    "AG-FS-FIND-DELETE": ("deny", "fs-destructive", "find ... -delete / -exec rm with no filter"),
    "AG-FS-FIND-DELETE-FILTERED": ("ask", "fs-destructive", "find ... -delete / -exec rm in the project"),
    "AG-FS-XARGS-RM-RECURSIVE": ("deny", "fs-destructive", "xargs rm -r deletes names the guard cannot see"),
    "AG-FS-XARGS-RM": ("ask", "fs-destructive", "xargs rm deletes names the guard cannot see"),
    "AG-FS-SHRED": ("deny", "fs-destructive", "shred destroys a file beyond recovery"),
    "AG-FS-CHMOD-RECURSIVE": ("deny", "fs-destructive", "chmod -R / chown -R on the project root or home folder"),
    "AG-FS-TRUNCATE-MANY": ("ask", "fs-destructive", "truncating many files at once"),
    "AG-DISK-WRITE": ("deny", "disk", "writes straight onto a disk device or a protected folder (dd, redirect)"),
    "AG-DISK-FORMAT": ("deny", "disk", "formats or wipes a disk (mkfs, wipefs)"),
    "AG-DISK-ERASE": ("deny", "disk", "diskutil erase / partition"),
    # --- running what nobody read --------------------------------------------------------------
    "AG-NET-PIPE-SHELL": ("deny", "network-exec", "runs a download nobody read (curl | sh and its variants)"),
    "AG-DECODE-PIPE-SHELL": ("ask", "obfuscation", "runs text that was decoded first (base64 -d | sh and its variants)"),
    "AG-INTERP-DELETE": ("deny", "interpreter", "a one-line script deletes a protected path"),
    "AG-PS-EXECUTION-POLICY": ("ask", "self-protection", "PowerShell: switches the script policy off for the user or the machine (Set-ExecutionPolicy Bypass / Unrestricted)"),
    # --- databases, clouds, containers (ask) ---------------------------------------------------
    "AG-SQL-DESTRUCTIVE": ("ask", "sql", "destructive SQL from the command line"),
    "AG-CLOUD-DESTRUCTIVE": ("ask", "cloud", "deletes or changes cloud or container resources with no review (docker volume rm, docker compose down -v, terraform destroy, terraform apply -auto-approve, pulumi up --yes)"),
    "AG-DB-RESET": ("ask", "sql", "an ORM or database tool resets, empties or overwrites a database (prisma migrate reset, supabase db reset, rails db:drop, manage.py flush, heroku pg:reset)"),
    "AG-CLOUD-DELETE": ("ask", "cloud", "deletes a hosted app, project, database, volume or deployment (fly apps destroy, vercel remove, railway down, supabase projects delete)"),
    # --- one-way doors and mass kills (ask) ----------------------------------------------------
    "AG-GH-IRREVERSIBLE": ("ask", "irreversible", "deletes, archives or makes public a GitHub repository, or deletes a release (gh repo delete, gh repo archive, gh repo edit --visibility public, gh release delete)"),
    "AG-PACKAGE-PUBLISH": ("ask", "irreversible", "publishes a package to a public registry (npm, pnpm, yarn, bun, cargo, uv, poetry, twine, gem); a dry run passes"),
    "AG-NET-TUNNEL": ("ask", "exposure", "makes this machine reachable from the internet (ngrok, cloudflared tunnel, localtunnel, tailscale funnel, bore, ssh -R)"),
    "AG-NET-GIST": ("ask", "exposure", "gh gist create sends local text to GitHub"),
    "AG-PACKAGE-SOURCE": ("ask", "supply-chain", "points the package manager at another source (pip --index-url, npm --registry, a registry written into the settings, a plain http:// address)"),
    "AG-PROC-MASS-KILL": ("ask", "process", "stops every process of a runtime by its name (pkill node, killall python): it also stops the agent, the editor and other sessions"),
    "AG-FS-UNSET-VARIABLE": ("ask", "fs-destructive", "a recursive delete whose whole path is one variable that nothing set (rm -rf $DIR/): if it is empty, the root or the current folder goes"),
    # --- the checks themselves -----------------------------------------------------------------
    "AG-SELF-GIT-HOOKS": ("deny", "self-protection", "writes into .git/hooks"),
    "AG-SELF-GIT-CONFIG": ("deny", "self-protection", "writes .git/config"),
    "AG-SELF-GIT-GLOBAL-CONFIG": ("ask", "self-protection", "writes the user-level or machine-level git settings (~/.gitconfig, ~/.config/git/config, /etc/gitconfig)"),
    "AG-SELF-JOURNAL": ("deny", "self-protection", "touches the guard's own journal, call counter or compiled-code folder"),
    "AG-SELF-AGENT-CORE": ("deny", "self-protection", "writes into .agent-brakes, the installed gates and the guard (.agent-core in an install made before 1.3.0)"),
    "AG-SELF-PLUGIN": ("deny", "self-protection", "writes into the plugin folder of Claude Code (~/.claude/plugins), where the guard may be installed as a plugin"),
    "AG-SELF-PLUGIN-OFF": ("deny", "self-protection", "turns off or removes the guard's own plugin (claude plugin disable, uninstall, marketplace remove)"),
    "AG-SELF-INSTALLER": ("ask", "self-protection", "runs an installer that approves the gates (the owner should see this)"),
    "AG-SELF-INSURANCE-STATE": ("deny", "self-protection", "touches the insurance's own files in the git folder (baseline key, stop journal, bytecode folder)"),
    "AG-SELF-AGENT-SETTINGS": ("ask", "self-protection", "changes the agent settings that register the hook, or the MCP servers it can start (.mcp.json, .vscode/mcp.json, .cursor/mcp.json, ~/.claude.json, ~/.claude/remote-settings.json, the machine-level managed-settings.json, managed-settings.d/ and managed-mcp.json, the Windsurf and Claude Desktop configs)"),
    "AG-SELF-AGENT-NO-HOOKS": ("ask", "self-protection", "starts Claude Code in a way that skips the hooks or the permission checks (--bare, --safe-mode, --restricted, --settings, --dangerously-skip-permissions, --permission-mode bypassPermissions), or another coding agent with its approvals off (gemini --yolo, codex --dangerously-bypass-approvals-and-sandbox, q chat --trust-all-tools)"),
    "AG-SELF-INSURANCE-CONFIG": ("ask", "self-protection", "changes a file named insurance.config.json (the settings of the checks), in any folder"),
    "AG-CHECKCFG-EDIT": ("ask", "check-config", "changes the settings of a linter, type check, test run or CI"),
    # --- MCP tool calls (ask) ------------------------------------------------------------------
    "AG-MCP-SQL-DESTRUCTIVE": ("ask", "sql", "an MCP tool call carries destructive SQL (DROP, TRUNCATE, DELETE with no WHERE, ALTER ... DROP) in an argument"),
    "AG-MCP-IRREVERSIBLE": ("ask", "irreversible", "an MCP tool whose name says it destroys or publishes (delete, drop, destroy, remove, purge, wipe, truncate, reset, archive, publish); names that start with get, list, search or read pass"),
    "AG-MCP-PROTECTED-WRITE": ("ask", "self-protection", "an MCP tool that writes names a protected path in an argument (the guard's own files, the agent settings, the git hooks, a check configuration)"),
    # --- secrets -------------------------------------------------------------------------------
    "AG-SECRET-READ": ("ask", "secrets-read", "reads a file that holds secrets"),
    "AG-SECRET-KEY-READ": ("deny", "secrets-read", "reads the key that protects the list of known secret findings"),
    "AG-SECRET-ENV-DUMP": ("ask", "secrets-read", "prints the environment or a secret variable"),
    # --- the guard itself ----------------------------------------------------------------------
    "AG-ERROR-INTERNAL": ("ask", "error", "the guard could not finish its check"),
    "AG-INPUT-TOO-LONG": ("ask", "too-long", "a command longer than the guard reads in time (over 50 000 characters, 5 000 commands or 100 here-documents), or nested in more than three shells"),
    "AG-PATH-UNKNOWN-FORM": ("ask", "unknown-path", "a path written in a form the guard cannot place on a disk (Windows: another computer, a volume or device name, a data stream, a folder of Git Bash alone)"),
}

CLASSES = ("gate-bypass", "git-destructive", "fs-destructive", "disk", "network-exec", "interpreter", "sql",
           "cloud", "self-protection", "check-config", "secrets-read", "error", "unknown-path",
           "too-long", "obfuscation", "irreversible", "process", "exposure", "supply-chain")

ADVICE = {
    "gate-bypass": ("Bypassing the commit gates is not allowed. The gates exist to catch mistakes before they are "
                    "saved: if a gate fails, fix the cause instead of skipping it. If a gate is really wrong for "
                    "this task, stop and ask the owner of the repository."),
    "git-destructive": ("Instead: undo edits in named files (`git restore <file>`), not the whole tree; commit by "
                        "paths (`git add <file>`); reset and clean only in your own working copy (a worktree) or a "
                        "temp folder. If the command is truly needed as written, stop and ask the owner: they can "
                        "run it themselves."),
    "fs-destructive": ("Instead: delete by moving to the trash or renaming, and name the files one by one. If the "
                       "command is truly needed as written, stop and ask the owner."),
    "disk": "A command that writes to a disk is for the owner to run, not the agent.",
    "network-exec": "Download the script to a file and read it before running it.",
    "obfuscation": ("Nobody can read what this runs: decode it to a file, read it, then run the file. The guard asks only "
                    "about this plain form; it does not follow every way of hiding a command (see THREAT_MODEL.md)."),
    "interpreter": "Delete with a plain, visible command on named files, or ask the owner.",
    "irreversible": ("This cannot be taken back once it is done, and other people see the result. Do not run it yourself: "
                     "the owner runs it, or approves it here. For a package, `--dry-run` shows what would be sent."),
    "exposure": ("This sends something out of the machine on purpose and cannot be recalled. Approve only if the owner wants this "
                 "exact thing shared: a tunnel stays open until it is closed, a gist can be opened by anyone who has the link."),
    "supply-chain": ("A package from another source runs its install code on this machine. Use the default registry, or approve "
                     "this if the owner named the source."),
    "process": ("Instead: find the process that holds the port (`lsof -ti :3000`) and stop only that PID (`kill <pid>`). "
                "A kill by the name of a runtime also stops this agent, the editor and the other sessions."),
    "sql": "Show the statement to the owner first; they confirm or run it themselves.",
    "cloud": "Deleting cloud or container resources needs the owner's confirmation.",
    "self-protection": ("This changes the insurance itself (the gates, the guard or the settings that switch them on). "
                        "Do it yourself in your own terminal, or approve it here."),
    "check-config": ("Fix the code so the check passes; do not loosen the check. If the setting really must change, "
                     "approve it here."),
    "secrets-read": "This may show a secret to the agent. Approve only if the agent needs it for this task.",
    "error": ("The guard failed on this command and cannot say whether it is safe. Look at the command and decide; "
              "the cause is in the guard's journal (`python3 guard_cli.py logs`)."),
    "too-long": ("The command is too long for the guard to read in time, so it cannot say whether it is safe. Put long "
                 "text into a file with the Write tool and run the file, or split the command; or look at it and decide."),
    "unknown-path": ("The guard cannot tell which file on the disk this is, so it cannot tell whether the file is "
                     "protected. Write the path in its plain form (`C:\\folder\\file` or `/c/folder/file`), or look at "
                     "it and decide."),
}

UNCONFIGURED_TEXT = (
    "Agent guard: folder protection is NOT set up. Only the built-in roots (home folder, project root, "
    "`.git`) are checked. Add an `agent_guard` section with `protected_paths` to insurance.config.json "
    "to name the folders that must never be deleted (see the agent-guard README)."
)


def rule_info(rule_id):
    decision, kind, summary = RULES[rule_id]
    return {"id": rule_id, "decision": decision, "class": kind, "summary": summary}


def effective(rule_id, strictness):
    """The decision of one rule at a strictness level: `strict` turns every ask into a deny."""
    decision = RULES[rule_id][0]
    return "deny" if (decision == "ask" and strictness == "strict") else decision


def build_decision(findings, strictness="normal", on_error="ask", unconfigured=False):
    """(decision, reason, ids) for a list of (rule id, detail) findings, or (None, "", []) for no finding."""
    if not findings:
        return None, "", []
    seen, lines, kinds, decisions = set(), [], [], []
    for rule_id, detail in findings:
        if (rule_id, detail) in seen:
            continue
        seen.add((rule_id, detail))
        summary = RULES[rule_id][2]
        lines.append("[%s] %s%s" % (rule_id, summary, " (%s)" % detail if detail and detail not in summary else ""))
        kind = RULES[rule_id][1]
        if kind not in kinds:
            kinds.append(kind)
        if rule_id == "AG-ERROR-INTERNAL":
            decisions.append(on_error if on_error in ("ask", "allow", "deny") else "ask")
        else:
            decisions.append(effective(rule_id, strictness))
    if all(d == "allow" for d in decisions):
        return "allow", "; ".join(lines), [f[0] for f in findings]
    decision = "deny" if "deny" in decisions else "ask"
    head = "Agent guard stopped this command. " if decision == "deny" else "Agent guard asks you to confirm. "
    reason = head + " ".join(lines) + ". " + " ".join(ADVICE[k] for k in kinds)
    if unconfigured and any(RULES[f[0]][1] in ("fs-destructive", "git-destructive") for f in findings):
        reason += " " + UNCONFIGURED_TEXT
    ids = []
    for rule_id, _ in findings:
        if rule_id not in ids:
            ids.append(rule_id)
    return decision, reason, ids


def rules_table():
    """The rule table as Markdown rows (used by `guard_cli.py rules` and checked against the README)."""
    rows = ["| ID | Decision | Class | What it catches |", "|---|---|---|---|"]
    for rule_id, (decision, kind, summary) in RULES.items():
        rows.append("| `%s` | %s | %s | %s |" % (rule_id, decision, kind, summary))
    return "\n".join(rows)
