#!/usr/bin/env python3
"""Self-test of the secret scanner (checks/secret_scan.py): every group of rules catches its planted fakes,
every exception lets its look-alike through, ordinary code raises no alarm, and the commands work.

  python3 secret_selftest.py

All samples are fake and are assembled from pieces at run time, so no scanner (ours or another) flags this file.
Each check prints a check mark or a cross; the exit code is 1 if any cross appears. Standard library only.
"""
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import time

# UTF-8 everywhere (see selftest.py): on Windows the default is the console code page. Children inherit it.
os.environ["PYTHONUTF8"] = "1"
# Show each line as it is printed. Through a pipe (and in some Windows terminals) Python holds the output back
# until the end, and a two-minute run then looks like a hang.
os.environ["PYTHONUNBUFFERED"] = "1"
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)
if not getattr(sys.flags, "utf8_mode", 1):
    sys.exit(subprocess.call([sys.executable, "-X", "utf8"] + sys.argv))

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(HERE, "checks"))
import secret_rules as sr  # noqa: E402
import secret_scan as ss  # noqa: E402

SCRIPT = os.path.join(HERE, "checks", "secret_scan.py")
failures = []
counts = {"catch": 0, "pass": 0}
UP, LOW, DIG = "ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghjkmnpqrstuvwxyz", "23456789"
B62 = UP + LOW + DIG
B64URL = B62 + "_-"
HEX = "0123456789abcdef"


def report(ok, name, detail=""):
    print(("✓ " if ok else "✗ ") + name)
    if not ok:
        failures.append(name)
        if detail:
            print("    " + detail.strip().replace("\n", "\n    ")[-500:])


def rnd(seed, size, alphabet=B62):
    """Deterministic random-looking text: the same fake on every run."""
    gen = random.Random(seed)
    return "".join(gen.choice(alphabet) for _ in range(size))


def samples():
    """{rule id: a line that holds a fake of that rule}, built from pieces."""
    r = rnd
    pem = "-----" + "BEGIN "
    return {
        "SEC-AWS-ACCESS-KEY": "id = " + "AK" + "IA" + r(1, 16, UP + DIG),
        "SEC-AWS-SECRET-KEY": "aws_secret" + "_access_key = " + r(2, 40, B62),
        "SEC-GCP-API-KEY": "key=" + "AI" + "za" + r(3, 35, B64URL),
        "SEC-GCP-OAUTH-TOKEN": "t = ya" + "29." + r(4, 40, B64URL),
        "SEC-AZURE-STORAGE-KEY": "Account" + "Key=" + r(5, 86, B62) + "==",
        "SEC-DIGITALOCEAN-TOKEN": "t = do" + "p_v1_" + r(6, 64, HEX),
        "SEC-STRIPE-SECRET-KEY": "k = sk" + "_live_" + r(7, 30),
        "SEC-STRIPE-WEBHOOK-SECRET": "k = wh" + "sec_" + r(8, 36),
        "SEC-SQUARE-ACCESS-TOKEN": "t = EA" + "AA" + r(9, 60, B64URL),
        "SEC-SHOPIFY-TOKEN": "t = sh" + "pat_" + r(10, 32, HEX),
        "SEC-GITHUB-PAT": "t = gh" + "p_" + r(11, 36),
        "SEC-GITHUB-FINE-GRAINED-PAT": "t = github" + "_pat_" + r(12, 82, B62 + "_"),
        "SEC-GITHUB-OAUTH-TOKEN": "t = gh" + "o_" + r(13, 36),
        "SEC-GITHUB-APP-TOKEN": "t = gh" + "s_" + r(14, 36),
        "SEC-GITLAB-PAT": "t = gl" + "pat-" + r(15, 20, B64URL),
        "SEC-GITLAB-PIPELINE-TOKEN": "t = gl" + "ptt-" + r(16, 40, HEX),
        "SEC-NPM-TOKEN": "t = np" + "m_" + r(17, 36),
        "SEC-PYPI-TOKEN": "t = py" + "pi-AgEIcHlwaS5vcmc" + r(18, 60, B64URL),
        "SEC-RUBYGEMS-TOKEN": "t = ruby" + "gems_" + r(19, 48, HEX),
        "SEC-DOCKERHUB-PAT": "t = dc" + "kr_pat_" + r(20, 30, B64URL),
        "SEC-OPENAI-PROJECT-KEY": "k = sk" + "-proj-" + r(21, 60, B64URL),
        "SEC-OPENAI-KEY": "k = sk" + "-" + r(22, 48),
        "SEC-ANTHROPIC-KEY": "k = sk" + "-ant-api03-" + r(23, 90, B64URL),
        "SEC-GROQ-KEY": "k = gs" + "k_" + r(24, 52),
        "SEC-HUGGINGFACE-TOKEN": "k = hf" + "_" + r(25, 34),
        "SEC-SLACK-TOKEN": "t = xo" + "xb-" + r(26, 12, DIG) + "-" + r(27, 13, DIG) + "-" + r(28, 24),
        "SEC-SLACK-APP-TOKEN": "t = xa" + "pp-1-" + r(29, 11, UP + DIG) + "-" + r(30, 12, DIG) + "-" + r(31, 64, HEX),
        "SEC-SLACK-WEBHOOK": "u = https://hooks." + "slack.com/services/" + "T" + r(32, 10, UP + DIG) + "/B" + r(33, 10, UP + DIG) + "/" + r(34, 24),
        "SEC-DISCORD-BOT-TOKEN": "t = M" + r(35, 23, B64URL) + "." + r(36, 6, B64URL) + "." + r(37, 30, B64URL),
        "SEC-DISCORD-WEBHOOK": "u = https://discord" + ".com/api/webhooks/" + r(38, 18, DIG) + "/" + r(39, 64, B64URL),
        "SEC-TELEGRAM-BOT-TOKEN": "t = " + r(40, 9, DIG) + ":AA" + r(41, 33, B64URL),
        "SEC-TWILIO-API-KEY": "k = S" + "K" + r(42, 32, HEX),
        "SEC-SENDGRID-KEY": "k = S" + "G." + r(43, 22, B64URL) + "." + r(44, 43, B64URL),
        "SEC-MAILGUN-KEY": "k = ke" + "y-" + r(45, 32, HEX),
        "SEC-MAILCHIMP-KEY": "k = " + r(46, 32, HEX) + "-" + "us" + "14",
        "SEC-BREVO-KEY": "k = xkey" + "sib-" + r(47, 64, HEX) + "-" + r(48, 16),
        "SEC-SMTP-URL-PASSWORD": "u = smtp" + "://mailer:" + r(49, 12, LOW + DIG) + "@mail.invalid",
        "SEC-DB-POSTGRES-URL": "u = postgres" + "ql://app:" + r(50, 14, LOW + DIG) + "@db.invalid/app",
        "SEC-DB-MYSQL-URL": "u = my" + "sql://app:" + r(51, 14, LOW + DIG) + "@db.invalid/app",
        "SEC-DB-MONGODB-URL": "u = mongo" + "db+srv://app:" + r(52, 14, LOW + DIG) + "@db.invalid/app",
        "SEC-DB-REDIS-URL": "u = red" + "is://:" + r(53, 14, LOW + DIG) + "@cache.invalid:6379",
        "SEC-DB-AMQP-URL": "u = am" + "qp://app:" + r(54, 14, LOW + DIG) + "@queue.invalid/",
        "SEC-DB-MSSQL-STRING": "c = Server=db.invalid;Database=app;User Id=app;Pass" + "word=" + r(55, 14, LOW + DIG) + ";",
        "SEC-DB-JDBC-PASSWORD": "u = jdbc:" + "postgresql://db.invalid/app?user=app&pass" + "word=" + r(56, 14, LOW + DIG),
        "SEC-PEM-RSA-KEY": pem + "RSA PRIVATE" + " KEY-----",
        "SEC-PEM-EC-KEY": pem + "EC PRIVATE" + " KEY-----",
        "SEC-PEM-OPENSSH-KEY": pem + "OPENSSH PRIVATE" + " KEY-----",
        "SEC-PEM-DSA-KEY": pem + "DSA PRIVATE" + " KEY-----",
        "SEC-PEM-PGP-KEY": pem + "PGP PRIVATE" + " KEY BLOCK-----",
        "SEC-PEM-PKCS8-KEY": pem + "PRIVATE" + " KEY-----",
        "SEC-PEM-ENCRYPTED-KEY": pem + "ENCRYPTED PRIVATE" + " KEY-----",
        "SEC-PUTTY-KEY": "PuTTY-User-" + "Key-File-3: ssh-ed25519",
        "SEC-JWT": "t = ey" + "J" + r(57, 20, B64URL) + ".ey" + "J" + r(58, 30, B64URL) + "." + r(59, 40, B64URL),
        "SEC-BEARER-TOKEN": "Author" + "ization: Bearer " + r(60, 40, B64URL),
        "SEC-BASIC-AUTH-HEADER": "Author" + "ization: Basic " + r(61, 24, B62) + "==",
        "SEC-URL-BASIC-AUTH": "u = https" + "://deploy:" + r(62, 12, LOW + DIG) + "@host.invalid/r.git",
        "SEC-CURL-USER-PASSWORD": "curl -u admin:" + r(63, 12, LOW + DIG) + " https://host.invalid/",
        "SEC-GENERIC-PASSWORD": 'db_pass' + 'word = "' + r(64, 12, LOW + DIG) + '"',
        "SEC-GENERIC-SECRET": 'client_sec' + 'ret = "' + r(65, 28, B62) + '"',
        "SEC-HIGH-ENTROPY-STRING": "x-api-" + "key header value " + r(66, 44, B62),
    }


class Fresh:
    """A scanner with default settings, or with the settings given."""
    def __init__(self, **settings):
        self.scanner = ss.Scanner(settings)

    def ids(self, line, path="src/a.py"):
        return [f.rule for f in self.scanner.scan_text(line + "\n", path)]


def check_groups():
    plain = Fresh()
    fakes = samples()
    missing = [rule for rule in sr.RULE_NAMES if rule not in fakes]
    report(not missing, "there is one planted fake for every rule (%d rules)" % len(sr.RULE_NAMES), "no sample for: %s" % missing)
    for group in sr.GROUPS:
        ids = [rule for rule in sr.RULE_NAMES if sr.RULE_GROUPS[rule] == group]
        bad = []
        for rule in ids:
            counts["catch"] += 1
            got = plain.ids(fakes[rule])
            if rule not in got:
                bad.append("%s -> %s" % (rule, got))
        report(not bad, "group '%s': all %d planted fakes are caught" % (group, len(ids)), "\n".join(bad))
    # The generic and entropy rules must not be the only reason a specific key is caught: a specific rule comes first.
    report("SEC-GITHUB-PAT" in plain.ids(fakes["SEC-GITHUB-PAT"]), "a known key shape is named by its own rule")


def check_exceptions():
    plain = Fresh()
    fakes = samples()
    token = fakes["SEC-GITHUB-PAT"]
    # Planted fault: a key deep inside one very long line (a minified file). The line must not be skipped whole.
    for label, line in (("in the middle of a very long line", "x" * 30000 + " " + token + " " + "y" * 30000),
                        ("across the border of two pieces of a very long line", "x" * 19990 + " " + token + " " + "y" * 500)):
        report("SEC-GITHUB-PAT" in plain.ids(line),
               "planted fault: a key %s is found" % label)
    marker = "insurance:allow-secret"
    cases = [
        ("a line comment marker (hash)", token + "  # " + marker),
        ("a line comment marker (slashes)", token + "  // " + marker),
        ("a marker on a private key header", fakes["SEC-PEM-RSA-KEY"] + " # " + marker),
        ("the word example in the value", "k = AK" + "IA" + "IOSFODNN7" + "EXAMPLE"),
        ("xxxx as the value", "t = gh" + "p_" + "x" * 36),
        ("changeme in a database address", "u = postgres" + "ql://app:" + "changeme12" + "@db.invalid/app"),
        ("an angle-bracket placeholder", "aws_secret" + "_access_key = <your-secret-key-goes-here-000000000>"),
        ("a your_ placeholder", "api_key = 'your_api_key_" + "1234567890abcdef'"),
        ("a test_ value", "k = 'test_" + rnd(70, 30) + "'"),
        ("a dummy value", "client_sec" + "ret = \"dummy" + rnd(71, 24) + "\""),
        ("a repeated-character value", "db_pass" + "word = \"aaaaaaaaaaaa\""),
        ("an environment reference", "api_key = ${" + "API_KEY_FROM_ENV}"),
        ("a template reference", "token: {{ secrets." + "deploy_token }}"),
        ("a value read from the environment", 'secret = os.environ["' + 'APP_SECRET_KEY_1"]'),
        ("a url with a placeholder password", "u = https" + "://user:" + "PASSWORD@host.invalid"),
        ("a password only of letters", 'db_pass' + 'word = "correcthorsebatterystaple"'),
        ("a name that says it is not a secret", 'token_url = "' + rnd(72, 30) + '"'),
        ("a hash named as a hash", 'password_hash = "' + rnd(73, 64, HEX) + '"'),
    ]
    for name, line in cases:
        counts["pass"] += 1
        report(plain.ids(line) == [], "exception: %s" % name, "%s -> %s" % (line[:60], plain.ids(line)))
    # Settings: a path, a rule, a line expression.
    allowed = Fresh(allow_paths=[r"^docs/"])
    report(allowed.scanner.path_allowed("docs/a.md") and not allowed.scanner.path_allowed("src/a.py"),
           "exception: a path in allow_paths is skipped, another is not")
    off = Fresh(disabled_rules=["SEC-GITHUB-PAT"])
    report("SEC-GITHUB-PAT" not in off.ids(token), "exception: a rule listed in disabled_rules is off")
    by_line = Fresh(allow_regex=[r"fixture"])
    report(by_line.ids(token + " fixture") == [] and by_line.ids(token) != [], "exception: allow_regex skips a matching line only")
    custom = Fresh(extra_patterns=[{"id": "SEC-OWN-1", "name": "own", "regex": "own" + "-[0-9]{6}"}])
    report(custom.ids("v = own" + "-123456") == ["SEC-OWN-1"], "a rule of your own in extra_patterns is used, with its own identifier")
    no_entropy = Fresh(entropy=False)
    line = samples()["SEC-HIGH-ENTROPY-STRING"]
    report(sr.HIGH_ENTROPY_ID in plain.ids(line) and sr.HIGH_ENTROPY_ID not in no_entropy.ids(line),
           "the entropy check can be switched off in the settings")


def check_ordinary_code():
    plain = Fresh()
    sha = rnd(80, 40, HEX)
    uuid = "-".join([rnd(81, 8, HEX), rnd(82, 4, HEX), rnd(83, 4, HEX), rnd(84, 4, HEX), rnd(85, 12, HEX)])
    image = "data:image/png;base64," + rnd(86, 3000, B62 + "+/")
    ordinary = [
        "def get_token(user):\n    return user.token\n",
        "password = input('Password: ')",
        "self.api_key = settings.API_KEY",
        "token: Optional[str] = None",
        "max_tokens = 4096",
        "for key in sorted(secrets_found): print(key)",
        "const secret = process.env.APP_SECRET;",
        "git checkout " + sha,
        "commit " + sha + " token refresh",
        "id = '" + uuid + "'",
        "api_key = '" + uuid + "'",
        'img = "' + image + '" token',
        "// the authentication token is read at start-up from the environment",
        "SELECT * FROM users WHERE password IS NULL;",
        "x = 'https://example.com/docs/authentication/tokens/getting-started-with-api-keys'",
        "import hashlib; digest = hashlib.sha256(data).hexdigest()",
        "path = '/usr/local/lib/python3.9/site-packages/some_long_package_name_for_tokens/module'",
        "integrity sha512-" + rnd(87, 86, B62 + "+/") + "==",
    ]
    for text in ordinary:
        counts["pass"] += 1
        report(plain.ids(text) == [], "no alarm: " + text.splitlines()[0][:56], str(plain.ids(text)))
    lock = "\"resolved\": \"https://registry.invalid/x/-/x-1.0.0.tgz\", \"token\": \"" + rnd(88, 40, B62) + "\""
    counts["pass"] += 1
    report(plain.ids(lock, "package-lock.json") == [] and plain.ids(lock, "src/a.json") != [],
           "no generic alarm inside a lock file (the same text in a source file is reported)")
    mini = "var a={secret:\"" + rnd(89, 40, B62) + "\"};"
    counts["pass"] += 1
    report(plain.ids(mini, "dist/app.min.js") == [], "no generic alarm inside a minified file")
    counts["catch"] += 1
    report("SEC-GITHUB-PAT" in plain.ids(samples()["SEC-GITHUB-PAT"], "package-lock.json"),
           "an exact key shape is still caught inside a lock file")
    counts["pass"] += 1
    report(plain.ids("\n".join(["x = 1"] * 50)) == [], "50 lines of plain code: no alarm")


def run(args, cwd, env, text_in=None):
    done = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, input=text_in, encoding="utf-8",
                          errors="replace", stdin=None if text_in is not None else subprocess.DEVNULL)
    return done.returncode, done.stdout + done.stderr


def run_tty(args, cwd, env, answer):
    """Run a command with a pseudo-terminal as its input and output, and type `answer` into it (the owner at a keyboard)."""
    import pty
    import select
    master, slave = pty.openpty()
    proc = subprocess.Popen(args, cwd=cwd, env=env, stdin=slave, stdout=slave, stderr=subprocess.PIPE)
    os.close(slave)
    os.write(master, (answer + "\n").encode())
    chunks = []
    deadline = time.time() + 30
    while time.time() < deadline:
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                data = os.read(master, 4096)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
        elif proc.poll() is not None:
            break
    proc.wait(timeout=30)
    os.close(master)
    return proc.returncode, b"".join(chunks).decode("utf-8", "replace") + proc.stderr.read().decode("utf-8", "replace")


def make_env(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and not k.startswith("INSURANCE_")}
    config = os.path.join(home, "gitconfig")
    with open(config, "w") as handle:
        handle.write("[user]\n\tname = selftest\n\temail = selftest@example.com\n[commit]\n\tgpgsign = false\n"
                     "[init]\n\tdefaultBranch = main\n[gc]\n\tauto = 0\n")
    env["GIT_CONFIG_GLOBAL"] = config
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def check_commands():
    fakes = samples()
    secret = fakes["SEC-GITHUB-PAT"].split("= ")[1]
    with tempfile.TemporaryDirectory(prefix="secret-selftest-") as home:
        env = make_env(home)
        repo = os.path.join(home, "repo")
        os.mkdir(repo)
        git = lambda *a: run(["git"] + list(a), repo, env)
        git("init", "-q")

        def write(path, text):
            full = os.path.join(repo, path)
            os.makedirs(os.path.dirname(full) or repo, exist_ok=True)
            with open(full, "w") as handle:
                handle.write(text)

        def scan(*flags):
            return run([sys.executable, SCRIPT] + list(flags), repo, env)

        write("ok.py", "x = 1\n")
        git("add", "ok.py")
        git("commit", "-q", "-m", "feat(a): start")
        # The old secret enters history, then is removed from the tree.
        write("old.py", 'token = "%s"\n' % secret)
        git("add", "old.py")
        git("commit", "-q", "-m", "feat(a): add old")
        git("rm", "-q", "old.py")
        git("commit", "-q", "-m", "fix(a): drop old")
        write("msg.txt", "x\n")
        git("add", "msg.txt")
        git("commit", "-q", "-m", "fix(a): leaked %s in a message" % secret)

        code, out = scan("--history")
        report(code == 1 and "SEC-GITHUB-PAT" in out and "old.py" in out and "commit message" in out,
               "--history finds a secret that was removed later, and one in a commit message", out)
        report(secret not in out and secret[:8] not in out and "(40 characters)" in out,
               "--history never prints the value (the first four characters and the length at most)", out)
        first = [l for l in out.splitlines() if "old.py" in l]
        head = git("rev-list", "--reverse", "HEAD")[1].split()
        report(bool(first) and first[0].split()[1] == head[1][:12], "--history names the oldest commit that holds the secret", out)

        # Baseline: written only by a person at a terminal, with keyed hashes.
        try:
            import pty  # noqa: F401
            have_tty = True
        except ImportError:
            have_tty = False
        owner = lambda *flags, answer="accept": run_tty([sys.executable, SCRIPT] + list(flags), repo, env, answer)
        base_file = os.path.join(repo, ss.BASELINE_DEFAULT)
        key_file = os.path.join(repo, ".git", ss.KEY_NAME)
        code, out = scan("--baseline-create", "--include-history")
        report(code == 2 and "owner" in out and not os.path.exists(base_file) and not os.path.exists(key_file),
               "--baseline-create without a terminal is refused, with the reason, and writes nothing (an agent cannot approve a finding)", out)
        code, out = scan("--baseline-update", "--add-new")
        report(code == 2 and not os.path.exists(base_file), "--baseline-update --add-new without a terminal is refused too", out)
        if not have_tty:
            print("  (no pseudo-terminal on this system: the baseline write tests are skipped)")
        else:
            code, out = owner("--baseline-create", "--include-history", answer="yes")
            report(code == 2 and not os.path.exists(base_file), "at a terminal, any answer but the word accept writes nothing", out)
            code, out = owner("--baseline-create", "--include-history")
            report(code == 0 and os.path.isfile(base_file) and os.path.isfile(key_file), "at a terminal, --baseline-create writes the baseline and the key", out)
            report(oct(os.stat(key_file).st_mode & 0o777) == "0o600", "the key file is private to its owner (mode 0600)")
            with open(base_file) as handle:
                text = handle.read()
            entry = json.loads(text)["entries"][0]
            plain = hashlib.sha256(("%s\0%s\0%s" % (entry["rule"], entry["path"], secret)).encode()).hexdigest()
            report(secret not in text and secret[:8] not in text and json.loads(text)["entries"] and plain not in text
                   and "hmac" in text, "the baseline holds keyed hashes: not the value, and not a plain hash that could be guessed at")
            code, out = scan("--history")
            report(code == 0 and "known from the baseline" in out, "--history is quiet about what the baseline knows", out)
            code, out = owner("--baseline-create")
            report(code == 2 and "already exists" in out, "--baseline-create does not overwrite an existing baseline without --force", out)

            # The gate: an old finding is accepted by the baseline, a new one stops.
            write("keep.py", 'token = "%s"\n' % secret)
            git("add", "keep.py")
            code, out = scan()
            report(code == 1 and "keep.py" in out and "SEC-GITHUB-PAT" in out and secret not in out,
                   "the gate stops a staged secret and names file, line and rule without the value", out)
            report("insurance:allow-secret" in out and "exposed" in out and "environment" in out,
                   "the gate says how to fix it (remove, move to the environment, mark a fake) and that the key counts as exposed", out)
            report("--baseline" not in out and "accept" not in out and "baseline" not in out,
                   "the gate does not suggest putting the finding into the baseline", out)
            code, out = owner("--baseline-update", "--add-new")
            report(code == 0 and "1 added" in out, "at a terminal, --baseline-update --add-new accepts the current findings", out)
            code, out = scan()
            report(code == 0 and "known from the baseline" in out, "after the finding is in the baseline the gate lets it through", out)
            other = fakes["SEC-NPM-TOKEN"].split("= ")[1]
            write("new.py", 'x = "%s"\n' % other)
            git("add", "new.py")
            code, out = scan()
            report(code == 1 and "new.py" in out and "keep.py" not in out, "the gate stops only the new finding", out)
            git("reset", "-q", "new.py")
            # A clone without the key cannot use a baseline it did not make.
            os.rename(key_file, key_file + ".moved")
            code, out = scan()
            report(code == 1 and "no key" in out and "keep.py" in out, "without this clone's key the baseline is not used, and the gate says why", out)
            os.symlink(key_file + ".moved", key_file)
            code, out = scan()
            report(code == 1 and "no key" in out, "a key reached through a symbolic link is not trusted", out)
            os.remove(key_file)
            os.rename(key_file + ".moved", key_file)
            git("rm", "-q", "--cached", "keep.py")
            os.remove(os.path.join(repo, "keep.py"))
            code, out = scan("--baseline-show")
            report(code == 0 and "no longer found" in out and "SEC-GITHUB-PAT" in out, "--baseline-show lists entries and marks stale ones", out)
            code, out = owner("--baseline-update")
            report(code == 0 and "removed" in out, "--baseline-update drops entries that no longer exist", out)
        # The commit message check.
        write("m.txt", "key %s\n" % secret)
        code, out = scan("--text", os.path.join(repo, "m.txt"))
        report(code == 1 and "commit message" in out and secret not in out, "--text stops a secret in a message without printing it", out)
        code, out = scan("--list-rules")
        report(code == 0 and "rules in total" in out and "SEC-AWS-ACCESS-KEY" in out, "--list-rules prints the identifiers", out)


def check_renames():
    """A secret added to a file in the same commit that renames it, or to a file that changes its type, is still scanned."""
    secret = samples()["SEC-GITHUB-PAT"].split("= ")[1]
    with tempfile.TemporaryDirectory(prefix="secret-rename-") as home:
        env = make_env(home)
        repo = os.path.join(home, "repo")
        os.mkdir(repo)
        git = lambda *a: run(["git"] + list(a), repo, env)
        git("init", "-q")
        body = "".join("line number %d of a plain text file\n" % n for n in range(40))
        with open(os.path.join(repo, "notes.txt"), "w") as handle:
            handle.write(body)
        try:
            os.symlink("notes.txt", os.path.join(repo, "link.txt"))
            have_link = True
        except (OSError, NotImplementedError, AttributeError):
            have_link = False  # Windows without the privilege to create symbolic links
        git("add", "notes.txt", *(["link.txt"] if have_link else []))
        if have_link and (git("config", "--get", "core.symlinks")[1].strip() == "false"
                          or not git("ls-files", "-s", "link.txt")[1].startswith("120000")):
            have_link = False  # git stores the link as a plain file here (core.symlinks is off, as on Windows)
        git("commit", "-q", "-m", "feat(a): start")
        git("mv", "notes.txt", "renamed.txt")
        with open(os.path.join(repo, "renamed.txt"), "a") as handle:
            handle.write('token = "%s"\n' % secret)
        git("add", "renamed.txt")
        kinds = git("diff", "--cached", "-M", "--name-status")[1]
        code, out = run([sys.executable, SCRIPT], repo, env)
        report(kinds.startswith("R") and code == 1 and "renamed.txt" in out,
               "a secret added to a renamed file is caught (the commit shows it as a rename)", kinds + out)
        git("reset", "-q", "--hard")
        if have_link:
            os.remove(os.path.join(repo, "link.txt"))
            with open(os.path.join(repo, "link.txt"), "w") as handle:
                handle.write('token = "%s"\n' % secret)
            git("add", "link.txt")
            kinds = git("diff", "--cached", "--name-status")[1]
            code, out = run([sys.executable, SCRIPT], repo, env)
            report(kinds.startswith("T") and code == 1 and "link.txt" in out,
                   "a secret in a file that changed its type (link to regular file) is caught", kinds + out)
            git("reset", "-q", "--hard")
        else:
            print("  (skipped: no symbolic links here) a secret in a file that changed its type (link to regular file) is caught")
        git("mv", "notes.txt", "moved.txt")
        git("add", "moved.txt")
        code, out = run([sys.executable, SCRIPT], repo, env)
        report(code == 0, "a plain rename of a clean file passes", out)


def check_speed():
    fakes = samples()
    lines = []
    gen = random.Random(5)
    for i in range(5000):
        kind = i % 5
        if kind == 0:
            lines.append("def function_%d(arg, token=None):  # the token is optional" % i)
        elif kind == 1:
            lines.append("    value = compute(%d, %s)" % (i, rnd(i, 10, LOW)))
        elif kind == 2:
            lines.append("    secret_key = settings.get('secret_key', None)  # read from settings")
        elif kind == 3:
            lines.append("    return '%s'" % rnd(i, gen.randint(10, 60), B62))
        else:
            lines.append("    url = 'https://example.com/path/%d' + auth_header(user, password_hint)" % i)
    lines[2500] = fakes["SEC-GITHUB-PAT"]
    text = "\n".join(lines) + "\n"
    scanner = ss.Scanner({})
    start = time.time()
    found = scanner.scan_text(text, "big.py")
    took = time.time() - start
    print("  (5000 lines scanned in %.2f seconds)" % took)
    report([f.rule for f in found] == ["SEC-GITHUB-PAT"] and found[0].line == 2501,
           "a 5000-line file: the one planted secret is found, nothing else is reported", str([(f.rule, f.line) for f in found][:5]))
    report(took < 2.0, "a 5000-line file is scanned in under 2 seconds", "%.2f s" % took)


def main():
    check_groups()
    check_exceptions()
    check_ordinary_code()
    check_commands()
    check_renames()
    check_speed()
    print()
    print("planted fakes that must be caught: %d; look-alikes that must pass: %d" % (counts["catch"], counts["pass"]))
    if failures:
        print("✗ %d check(s) failed" % len(failures))
        return 1
    print("✓ all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
