"""Database and hosting tools that lose data or take a service down with one command: an ORM's reset, a database
tool's forced push, the deletion of a hosted app, project, database or volume. Each is asked about (`ask`), never
refused: in a development folder most of them are routine, and only the person knows which database the command
reaches. Standard library only.

The forms were checked against each tool's own documentation (December 2026). Harmless commands of the same tools
(`prisma migrate dev`, `prisma migrate deploy`, `supabase db diff`, `drizzle-kit generate`, `fly deploy`, `vercel env ls`,
`heroku pg:info`, `railway up`) are left alone. `drizzle-kit drop` is left alone too: it deletes a migration file of
the project, which git keeps, and never touches a database.
"""
import os
import re
import shlex

# Programs that start another program: `npx prisma ...`, `pnpm exec prisma ...`, `bundle exec rails ...`.
STARTERS = ("npx", "pnpx", "bunx", "pnpm", "yarn", "bun", "npm", "bundle", "uv", "poetry", "pipenv")
STARTER_VALUE_OPTIONS = {"-p", "--package", "-c", "--call", "--filter", "-F", "--cwd", "-C", "--dir", "-w", "--workspace"}
# Options that take a value only for these starters: `-g` is a plain flag for npm, a value for bundle.
OWN_VALUE_OPTIONS = {
    "uv": {"--python", "--with", "--with-requirements", "--with-editable", "--env-file", "--directory", "--project",
           "--group", "--extra", "--index", "--index-url", "--extra-index-url"},
    "poetry": {"--directory", "--project", "-E", "--extras", "--only", "--without", "--with", "-C"},
    "bundle": {"-g", "--gemfile"},
    "pipenv": {"--python"},
    "bun": {"--env-file", "--preload", "-r", "--tsconfig-override"},
    "bunx": {"--env-file"},
}
# Options of these tools that take the next word as their value: the value is not a subcommand.
VALUE_OPTIONS = {"--schema", "--config", "--url", "--workdir", "--profile", "--project-ref", "--db-url", "-a", "--app",
                 "-r", "--remote", "-o", "--org", "-t", "--token", "--access-token", "--scope", "-S", "--team", "-T",
                 "--cwd", "--local-config", "-A", "--global-config", "-Q", "-s", "--service", "-e", "--environment",
                 "-p", "--project", "--database", "--settings", "--context", "--branch", "--env"}
TOOL_NAMES = ("prisma", "supabase", "drizzle-kit", "fly", "flyctl", "vercel", "heroku", "railway", "rails", "rake",
              "manage.py", "django-admin", "wrangler", "pscale", "neon", "neonctl", "netlify")
DELETE_WORDS = ("destroy", "delete", "remove", "rm")
CONSENT_VARIABLE = re.compile(r"^PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION=")
RAILS_DROP = ("db:drop", "db:drop:all", "db:reset", "db:migrate:reset", "db:schema:load", "db:purge", "db:truncate_all")


PACKAGE_TOOLS = {"@railway/cli": "railway", "@neondatabase/cli": "neon", "netlify-cli": "netlify",
                 "@planetscale/cli": "pscale", "@flydotio/flyctl": "fly"}
SHELL_TEXT = "\0shell"  # `npx -c "prisma migrate reset"`: the value is a command line of its own


def tool_name(token):
    """`prisma`, `prisma@6.1.0` and `./node_modules/.bin/prisma` are prisma; `@railway/cli` is railway."""
    lowered = token.lower()
    for package, tool in PACKAGE_TOOLS.items():
        if lowered == package or lowered.startswith(package + "@"):
            return tool
    name = os.path.basename(token.replace("\\", "/")).lower()
    for ending in (".cmd", ".exe", ".bat", ".ps1"):
        if name.endswith(ending):
            name = name[:-len(ending)]
    return re.sub(r"(?<=.)@[^/]*$", "", name)


def python_tool(args):
    """`python3 manage.py flush` is the tool `manage.py`; `python -m django flush` is `django-admin`."""
    i = 0
    while i < len(args):
        token = args[i]
        if token == "-m" and i + 1 < len(args):
            return ("django-admin", args[i + 2:]) if args[i + 1] == "django" else ("", [])
        if token.startswith("-m") and len(token) > 2:
            return ("django-admin", args[i + 1:]) if token[2:] == "django" else ("", [])
        if token in ("-W", "-X"):
            i += 2
            continue
        if token == "-c" or (token.startswith("-") and "c" in token[1:] and not token.startswith("--")):
            return "", []  # a one-line script: the interpreter rules read it
        if token.startswith("-"):
            i += 1
            continue
        return ("manage.py", args[i + 1:]) if tool_name(token) == "manage.py" else ("", [])
    return "", []


def unwrap(name, args):
    """(tool, its arguments) once the programs that only start it are taken off; ('', []) when no tool is started."""
    for _ in range(4):  # `uv run pnpm exec prisma` is odd but not wrong
        if re.fullmatch(r"python[\d.]*|py", name) or name in ("python.exe", "python3.exe", "py.exe"):
            return python_tool(args)
        if name not in STARTERS:
            return tool_name(name), args
        i = 0
        while i < len(args) and args[i].startswith("-") and args[i] != "--":
            if name in ("npx", "npm", "pnpx"):
                if args[i] in ("-c", "--call") and i + 1 < len(args):
                    return SHELL_TEXT, [args[i + 1]]
                if args[i].startswith("--call="):
                    return SHELL_TEXT, [args[i][len("--call="):]]
                if args[i].startswith("-c") and len(args[i]) > 2 and not args[i].startswith("--"):
                    return SHELL_TEXT, [args[i][2:]]
            i += 2 if args[i] in STARTER_VALUE_OPTIONS | OWN_VALUE_OPTIONS.get(name, set()) else 1
        if i < len(args) and args[i] == "--":
            i += 1
        rest = args[i:]
        if not rest:
            return "", []
        if name in ("npm",):
            if rest[0] not in ("exec", "x"):
                return "", []  # `npm run db:reset` runs a script the guard cannot read
            rest = rest[1:]
        elif name in ("pnpm", "yarn", "bun") and rest[0] in ("exec", "dlx", "x", "run"):
            rest = rest[1:]  # `yarn run prisma ...` falls back to the program when no script has that name
        elif name in ("bundle", "uv", "poetry", "pipenv"):
            if rest[0] not in ("exec", "run"):
                return "", []
            rest = rest[1:]
        while rest and rest[0].startswith("-") and rest[0] != "--":
            rest = rest[2:] if rest[0] in STARTER_VALUE_OPTIONS | OWN_VALUE_OPTIONS.get(name, set()) else rest[1:]
        if rest and rest[0] == "--":
            rest = rest[1:]
        if not rest:
            return "", []
        name, args = rest[0], rest[1:]
    return tool_name(name), args


def words_of(args):
    """The subcommand words: arguments that are not options and not the value of an option."""
    out, i = [], 0
    while i < len(args):
        token = args[i]
        if token == "--":
            out.extend(args[i + 1:])
            break
        if token.startswith("-") and len(token) > 1:
            i += 2 if token in VALUE_OPTIONS else 1
            continue
        out.append(token.lower())
        i += 1
    return out


def has(args, *flags):
    lowered = [a.lower().split("=", 1)[0] for a in args]
    return any(f in lowered for f in flags)


def findings(name, args, depth=0):
    """(rule, detail) pairs for one command: AG-DB-RESET for lost data, AG-CLOUD-DELETE for a deleted hosted thing."""
    tool, args = unwrap(name, args)
    if tool == SHELL_TEXT:
        if depth >= 3:
            return []
        found = []
        for part in re.split(r"&&|\|\||[;|&\n]", args[0]):  # the value is a whole command line: read every part
            try:
                words = shlex.split(part)
            except ValueError:
                words = part.split()
            if words:
                found += findings(words[0], words[1:], depth + 1)
        return found
    if tool not in TOOL_NAMES:
        return []
    w = words_of(args)
    first, second = (w + ["", ""])[:2]
    found = []

    def db(detail):
        found.append(("AG-DB-RESET", detail))

    def cloud(detail):
        found.append(("AG-CLOUD-DELETE", detail))

    if tool == "prisma":
        if [first, second] == ["migrate", "reset"]:
            db("prisma migrate reset drops the database and applies the migrations again")
        elif [first, second] == ["db", "push"] and has(args, "--force-reset"):
            db("prisma db push --force-reset empties the database")
        elif [first, second] == ["db", "push"] and has(args, "--accept-data-loss"):
            db("prisma db push --accept-data-loss drops what the schema no longer has")
    elif tool == "supabase":
        remote = has(args, "--linked", "--db-url", "--remote", "--project-ref")
        if [first, second] == ["db", "reset"]:
            db("supabase db reset %s" % ("on a REMOTE database (all user schemas are dropped)" if remote
                                         else "drops the local database and builds it again"))
        elif first in ("projects", "project") and second == "delete":
            cloud("supabase projects delete (irreversible)")
        elif first in ("branches", "branch") and second == "delete":
            cloud("supabase branches delete")
    elif tool == "drizzle-kit":
        if first == "push" and has(args, "--force"):
            db("drizzle-kit push --force accepts every statement that loses data")
    elif tool in ("fly", "flyctl"):
        if first in ("apps", "app") and second in DELETE_WORDS or first == "destroy":
            cloud("fly apps destroy")
        elif first in ("volumes", "volume", "vol", "v") and second in DELETE_WORDS:
            cloud("fly volumes destroy (the data on the volume is lost)")
        elif first in ("mpg", "postgres", "pg") and second in DELETE_WORDS:
            cloud("fly %s destroy" % first)
        elif first in ("machine", "machines", "m") and second in ("destroy", "remove", "rm") and has(args, "--force", "-f"):
            cloud("fly machine destroy --force")
    elif tool == "vercel":
        if first in ("remove", "rm"):
            cloud("vercel remove (deployments, or a whole project)")
        elif first == "env" and second in ("rm", "remove"):
            cloud("vercel env rm")
        elif first in ("project", "projects") and second in ("rm", "remove", "delete"):
            cloud("vercel project rm (the project and all its deployments)")
        elif first in ("domains", "domain") and second in ("rm", "remove"):
            cloud("vercel domains rm")
    elif tool == "heroku":
        if first in ("pg:reset", "pg:backups:restore", "pg:copy", "pg:push"):
            db("heroku %s overwrites or empties a database" % first)
        elif first in ("apps:destroy", "destroy", "apps:delete", "addons:destroy", "addons:remove", "data:pg:destroy"):
            cloud("heroku %s" % first)
    elif tool == "railway":
        if first == "down":
            cloud("railway down removes the running deployment")
        elif first == "delete":
            cloud("railway delete (the whole project)")
        elif first in ("environment", "env", "volume", "volumes", "service") and second in ("delete", "remove", "rm"):
            cloud("railway %s delete" % first)
    elif tool in ("rails", "rake"):
        dropped = [t.lower() for t in args if t.lower() in RAILS_DROP]  # every word: a task can follow any option
        if dropped:
            db("%s %s" % (tool, dropped[0]))
    elif tool in ("manage.py", "django-admin"):
        # The subcommand is the first known one among all the words (`manage.py -v 2 flush`).
        lowered = [t.lower() for t in args]
        command = next((t for t in lowered if t in ("flush", "reset_db", "migrate")), "")
        after = words_of(args[lowered.index(command) + 1:]) if command else []
        if command in ("flush", "reset_db"):
            db("%s %s deletes every row" % (tool, command))
        elif command == "migrate" and len(after) >= 2 and after[1] == "zero":
            db("%s migrate %s zero reverts every migration of the app" % (tool, after[0]))
    elif tool == "wrangler":
        if [first, second] == ["d1", "delete"]:
            cloud("wrangler d1 delete")
    elif tool == "pscale":
        if first in ("database", "db", "branch") and second == "delete":
            cloud("pscale %s delete" % first)
    elif tool in ("neon", "neonctl"):
        if first in ("projects", "project", "branches", "branch") and second == "delete":
            cloud("neon %s delete" % first)
        elif first in ("branches", "branch") and second == "reset":
            db("neon branches reset replaces the branch with its parent's data")
    elif tool == "netlify":
        if first in ("sites:delete", "sites:remove"):
            cloud("netlify sites:delete")
    return found


def runs_sql(name, args):
    """A command that sends SQL to a database (`prisma db execute`, `wrangler d1 execute`): the SQL rule reads it."""
    tool, args = unwrap(name, args)
    w = words_of(args)
    return (tool == "prisma" and w[:2] == ["db", "execute"]) or (tool == "wrangler" and w[:2] == ["d1", "execute"])


def check_segment(g, seg, name, args):
    """Findings for one command of a shell line; `seg` is the whole command with the words in front of it."""
    for token in seg:
        if CONSENT_VARIABLE.match(token):
            g.add("AG-DB-RESET", "the agent sets Prisma's consent for a dangerous AI action itself")
            break
        if token.startswith("DISABLE_DATABASE_ENVIRONMENT_CHECK="):
            g.add("AG-DB-RESET", "turns off the Rails check that keeps a production database from being dropped")
            break
    g.extend(findings(name, args))
    if runs_sql(name, args):
        g.sql_client = True


def is_data_tool(program, rest):
    """For the PowerShell reader: does this command start one of the tools above (directly or through npx...)?"""
    tool, _ = unwrap(program, list(rest))
    return tool in TOOL_NAMES
