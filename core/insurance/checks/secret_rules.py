#!/usr/bin/env python3
"""The rules of the secret scanner: identifiers, groups, patterns, and the helpers that cut false alarms.

Used by secret_scan.py. Standard library only. Nothing here reads a file or runs git.

Every rule has an identifier of the form SEC-<WHAT> that never changes meaning, a group, a pattern and a few options:
  hint      a lowercase text that must be in the line before the pattern is tried (it makes the scan fast)
  fake      True: a value that looks like a placeholder (example, xxxx, changeme, dummy, test_ ...) does not count
  entropy   the least Shannon entropy (bits per character) the value must have
  check     an extra function for the generic rules
The pattern may name the secret part (?P<v>...); without it the whole match is the value.

Only formats that are publicly documented or widely known are listed. A key shape that changes often, or one
that cannot be told from an ordinary identifier, is left out on purpose: a false alarm on every commit teaches
people to switch the scanner off.
"""
import math
import re
from collections import namedtuple

Rule = namedtuple("Rule", "id group name regex hint fake entropy check")

CLOUD = "cloud"
PAYMENTS = "payments"
CODE_CI = "code hosting and CI"
AI = "AI services"
MESSENGERS = "messengers and bots"
MAIL = "mail services"
DATABASES = "databases"
KEYS = "private keys"
TOKENS = "tokens and basic auth"
GENERIC = "generic"
GROUPS = (CLOUD, PAYMENTS, CODE_CI, AI, MESSENGERS, MAIL, DATABASES, KEYS, TOKENS, GENERIC)

PEM = r"-----BEGIN "  # kept apart from the rest of the header so that this file holds no complete header
START = r"(?<![A-Za-z0-9_-])"   # the key does not start in the middle of a longer word
END = r"(?![A-Za-z0-9])"        # a fixed-length key does not continue
END_DASH = r"(?![A-Za-z0-9_-])"
PASSWORD_CHARS = r"[A-Za-z0-9%._~+/=!-]"
# A password inside a connection string: 8+ characters with at least one lowercase letter or digit,
# otherwise a placeholder such as PASSWORD in an example would trip the scanner on every commit.
URL_PASSWORD = r"(?P<v>(?=%s*[a-z0-9])%s{8,})" % (PASSWORD_CHARS, PASSWORD_CHARS)

# Names that make a value look like a secret, and names that say the value is not a secret after all.
NAME_WORDS = r"(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?key|credential)"
NOT_A_SECRET_NAME = re.compile(
    r"(?:hash|digest|checksum|fingerprint|etag|integrity|salt|tokenizer|schema|"
    r"(?:^|[_.-])(?:id|url|uri|path|file|name|type|count|ttl|expiry|expires|length|len|header|field|label|prompt|"
    r"endpoint|env|var|param|placeholder|regex|pattern|input|policy|rotation|manager)(?:$|[_.-]))", re.I)
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_ONLY = re.compile(r"^[0-9a-fA-F]+$")
PASSWORD_NAME = re.compile(r"passw|pwd", re.I)
IDENTIFIER_PATH = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")

FAKE_MARKERS = (
    "example", "xxxx", "changeme", "change_me", "change-me", "<your", "your_", "your-", "yourkey", "test_",
    "dummy", "placeholder", "sample", "fake", "redacted", "foobar", "todo", "replace", "insert", "${", "{{",
    "<", "%s", "****", "....", "_here", "password", "secret", "token", "none", "null",
)


def entropy(value):
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    size = float(len(value))
    return -sum((n / size) * math.log(n / size, 2) for n in counts.values())


def is_fake(value):
    """True for a value that is obviously a placeholder, not a real secret."""
    low = value.lower()
    if any(marker in low for marker in FAKE_MARKERS):
        return True
    return len(value) >= 8 and len(set(value)) <= 3


def mask(value):
    """What may be shown of a value: the first four characters only when it is long, and always the length."""
    if len(value) >= 16:
        return "%s... (%d characters)" % (value[:4], len(value))
    return "(%d characters)" % len(value)


def _generic_check(match):
    """The extra test of the generic rule: is the value after a secret-like name really random enough."""
    name = match.group("name")
    value = match.group("v")
    quoted = bool(match.group("q"))
    if NOT_A_SECRET_NAME.search(name):
        return False
    if value[0] in "$%{/~<@#" or value.startswith(("./", "../")) or "://" in value or "\\" in value:
        return False
    if UUID.match(value):
        return False
    password = bool(PASSWORD_NAME.search(name))
    if password:
        least = 8 if quoted else 12
    else:
        least = 16 if quoted else 20
    if len(value) < least:
        return False
    if not quoted and IDENTIFIER_PATH.match(value) and (name != name.upper() or "." in value):
        return False  # code such as `passwd = self.get_passwd`, not a value; an upper-case name (.env style) is kept
    digits = sum(ch.isdigit() for ch in value)
    letters = sum(ch.isalpha() for ch in value)
    if not letters:
        return False
    if password:
        if digits == 0 and not any(not ch.isalnum() for ch in value):
            return False  # only letters: most likely a word or a variable name
        return entropy(value) >= 2.5
    if digits < 2 and len(value) < 32:
        return False  # a long identifier, not a random key
    return entropy(value) >= (3.0 if HEX_ONLY.match(value) else 3.5)


GENERIC_ASSIGNMENT = (
    r"(?<![A-Za-z0-9_.-])(?P<name>[A-Za-z0-9_.-]*%s[A-Za-z0-9_.-]*)[\"']?\s*(?::=|=>|=|:)(?!=)\s*(?P<q>[\"']?)"
    r"(?P<v>[^\s\"'`,;<>(){}\[\]]{8,})" % NAME_WORDS)

ENTROPY_CONTEXT = re.compile(
    r"secret|token|passw|pwd|api[_-]?key|apikey|auth|credential|private|bearer|signature|access[_-]?key", re.I)
ENTROPY_NOT_SECRET_CONTEXT = re.compile(r"commit|sha\d*|hash|rev\b|checksum|digest|integrity|etag|fingerprint|uuid", re.I)
ENTROPY_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=_-])(?P<v>[A-Za-z0-9+/_-]{32,}={0,2})(?![A-Za-z0-9+/_-])")


def entropy_candidates(line, base64_min, hex_min):
    """Long random-looking strings in a line that also holds a word that points at a secret.
    Returns the strings. Hashes, uuids, paths and integrity strings are left out."""
    if not ENTROPY_CONTEXT.search(line) or ENTROPY_NOT_SECRET_CONTEXT.search(line):
        return []
    found = []
    for match in ENTROPY_CANDIDATE.finditer(line):
        value = match.group("v")
        start = match.start("v")
        if start and line[start - 1] in "/~\\":
            continue  # a piece of a path or an address
        # the word that points at a secret must stand outside the string itself (random text holds "auth" by chance)
        if not ENTROPY_CONTEXT.search(line[:start] + " " + line[match.end("v"):]):
            continue
        if UUID.match(value) or re.match(r"sha\d+-", value) or value.count("/") >= 3:
            continue
        if not any(ch.isdigit() for ch in value) or not any(ch.isalpha() for ch in value):
            continue
        if is_fake(value):
            continue
        floor = hex_min if HEX_ONLY.match(value) else base64_min
        if entropy(value) >= floor:
            found.append(value)
    return found


def _r(rule_id, group, name, regex, hint=None, fake=True, entropy_min=None, check=None, flags=0):
    hints = (hint,) if isinstance(hint, str) else hint
    return Rule(rule_id, group, name, re.compile(regex, flags), hints, fake, entropy_min, check)


RULES = [
    # --- cloud ---
    _r("SEC-AWS-ACCESS-KEY", CLOUD, "AWS access key id", START + r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}" + END,
       ("akia", "asia", "abia", "acca")),
    _r("SEC-AWS-SECRET-KEY", CLOUD, "AWS secret access key",
       r"aws_?secret_?(?:access_?)?key[\"']?\s*[=:]\s*[\"']?(?P<v>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", "aws", flags=re.I),
    _r("SEC-GCP-API-KEY", CLOUD, "Google API key", START + r"AIza[0-9A-Za-z_-]{35}" + END_DASH, "aiza"),
    _r("SEC-GCP-OAUTH-TOKEN", CLOUD, "Google OAuth access token", START + r"ya29\.[0-9A-Za-z_-]{20,}", "ya29."),
    _r("SEC-AZURE-STORAGE-KEY", CLOUD, "Azure storage account key", r"AccountKey=(?P<v>[A-Za-z0-9+/]{86}==)", "accountkey"),
    _r("SEC-DIGITALOCEAN-TOKEN", CLOUD, "DigitalOcean token", START + r"do[por]_v1_[a-f0-9]{64}" + END, "_v1_"),
    # --- payments ---
    _r("SEC-STRIPE-SECRET-KEY", PAYMENTS, "Stripe live secret or restricted key", START + r"[sr]k_live_[0-9a-zA-Z]{24,}", "_live_"),
    _r("SEC-STRIPE-WEBHOOK-SECRET", PAYMENTS, "Stripe webhook signing secret", START + r"whsec_[A-Za-z0-9]{32,}", "whsec_"),
    _r("SEC-SQUARE-ACCESS-TOKEN", PAYMENTS, "Square access token", START + r"EAAA[A-Za-z0-9_-]{60}" + END_DASH, "eaaa"),
    _r("SEC-SHOPIFY-TOKEN", PAYMENTS, "Shopify access token", START + r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}" + END, "shp"),
    # --- code hosting and CI ---
    _r("SEC-GITHUB-PAT", CODE_CI, "GitHub personal access token", START + r"ghp_[A-Za-z0-9]{36}" + END, "ghp_"),
    _r("SEC-GITHUB-FINE-GRAINED-PAT", CODE_CI, "GitHub fine-grained token",
       START + r"github_pat_[A-Za-z0-9_]{82}" + END_DASH, "github_pat_"),
    _r("SEC-GITHUB-OAUTH-TOKEN", CODE_CI, "GitHub OAuth token", START + r"gho_[A-Za-z0-9]{36}" + END, "gho_"),
    _r("SEC-GITHUB-APP-TOKEN", CODE_CI, "GitHub app, user-to-server or refresh token", START + r"gh[usr]_[A-Za-z0-9]{36}" + END,
       ("ghu_", "ghs_", "ghr_")),
    _r("SEC-GITLAB-PAT", CODE_CI, "GitLab personal access token", START + r"glpat-[A-Za-z0-9_-]{20}" + END_DASH, "glpat-"),
    _r("SEC-GITLAB-PIPELINE-TOKEN", CODE_CI, "GitLab pipeline trigger token", START + r"glptt-[0-9a-f]{40}" + END, "glptt-"),
    _r("SEC-NPM-TOKEN", CODE_CI, "npm access token", START + r"npm_[A-Za-z0-9]{36}" + END, "npm_"),
    _r("SEC-PYPI-TOKEN", CODE_CI, "PyPI upload token", START + r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}", "pypi-"),
    _r("SEC-RUBYGEMS-TOKEN", CODE_CI, "RubyGems API key", START + r"rubygems_[0-9a-f]{48}" + END, "rubygems_"),
    _r("SEC-DOCKERHUB-PAT", CODE_CI, "Docker Hub access token", START + r"dckr_pat_[A-Za-z0-9_-]{27,}", "dckr_pat_"),
    # --- AI services ---
    _r("SEC-OPENAI-PROJECT-KEY", AI, "OpenAI project, service account or admin key",
       START + r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}", "sk-"),
    _r("SEC-OPENAI-KEY", AI, "OpenAI API key",
       START + r"sk-(?:[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}|[A-Za-z0-9]{48}" + END + ")", "sk-"),
    _r("SEC-ANTHROPIC-KEY", AI, "Anthropic API or admin key", START + r"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{60,}", "sk-ant-"),
    _r("SEC-GROQ-KEY", AI, "Groq API key", START + r"gsk_[A-Za-z0-9]{52}" + END, "gsk_"),
    _r("SEC-HUGGINGFACE-TOKEN", AI, "Hugging Face access token", START + r"hf_[A-Za-z0-9]{34}" + END, "hf_"),
    # --- messengers and bots ---
    _r("SEC-SLACK-TOKEN", MESSENGERS, "Slack bot, user or workspace token",
       START + r"xox[bpars]-(?:[0-9]{8,}-){1,3}[A-Za-z0-9]{20,}", "xox"),
    _r("SEC-SLACK-APP-TOKEN", MESSENGERS, "Slack app-level token",
       START + r"xapp-\d-[A-Z0-9]{8,}-\d{8,}-[a-f0-9]{40,}", "xapp-"),
    _r("SEC-SLACK-WEBHOOK", MESSENGERS, "Slack incoming webhook address",
       r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{20,}", "hooks.slack.com"),
    _r("SEC-DISCORD-BOT-TOKEN", MESSENGERS, "Discord bot token",
       START + r"[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}" + END_DASH, None, entropy_min=4.0),
    _r("SEC-DISCORD-WEBHOOK", MESSENGERS, "Discord webhook address",
       r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}", "/api/webhooks/"),
    _r("SEC-TELEGRAM-BOT-TOKEN", MESSENGERS, "Telegram bot token", START + r"[0-9]{8,10}:AA[A-Za-z0-9_-]{32,35}" + END_DASH, ":aa"),
    _r("SEC-TWILIO-API-KEY", MESSENGERS, "Twilio API key", START + r"SK[0-9a-f]{32}" + END, "sk", entropy_min=3.0),
    # --- mail services ---
    _r("SEC-SENDGRID-KEY", MAIL, "SendGrid API key", START + r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}" + END_DASH, "sg."),
    _r("SEC-MAILGUN-KEY", MAIL, "Mailgun private API key", START + r"key-[0-9a-f]{32}" + END, "key-"),
    _r("SEC-MAILCHIMP-KEY", MAIL, "Mailchimp API key", START + r"[0-9a-f]{32}-us[0-9]{1,2}" + END, "-us"),
    _r("SEC-BREVO-KEY", MAIL, "Brevo (Sendinblue) API key", START + r"xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}", "xkeysib-"),
    _r("SEC-SMTP-URL-PASSWORD", MAIL, "mail server address with a password (smtp://user:password@host)",
       r"(?:smtps?|imaps?|pop3s?)://[^:/@\s$<{]+:(?P<v>[^@/\s$<{]{6,})@", "://"),
    # --- databases ---
    _r("SEC-DB-POSTGRES-URL", DATABASES, "PostgreSQL connection string with a password",
       r"postgres(?:ql)?(?:\+[a-z0-9]+)?://[^:/@\s]*:" + URL_PASSWORD + "@", "postgres"),
    _r("SEC-DB-MYSQL-URL", DATABASES, "MySQL or MariaDB connection string with a password",
       r"(?:mysql|mariadb)(?:\+[a-z0-9]+)?://[^:/@\s]*:" + URL_PASSWORD + "@", ("mysql", "mariadb")),
    _r("SEC-DB-MONGODB-URL", DATABASES, "MongoDB connection string with a password",
       r"mongodb(?:\+srv)?://[^:/@\s]*:" + URL_PASSWORD + "@", "mongodb"),
    _r("SEC-DB-REDIS-URL", DATABASES, "Redis connection string with a password",
       r"rediss?://[^:/@\s]*:" + URL_PASSWORD + "@", "redis"),
    _r("SEC-DB-AMQP-URL", DATABASES, "AMQP (RabbitMQ) connection string with a password",
       r"amqps?://[^:/@\s]*:" + URL_PASSWORD + "@", "amqp"),
    _r("SEC-DB-MSSQL-STRING", DATABASES, "SQL Server connection string with a password",
       r"(?:server|data source)=[^;\"'\n]+;[^\"'\n]*?(?:password|pwd)=(?P<v>[^;\"'\s]{6,})", ("password=", "pwd="), flags=re.I),
    _r("SEC-DB-JDBC-PASSWORD", DATABASES, "JDBC address with a password",
       r"jdbc:[a-z0-9]+:[^\s\"']*?[?&;](?:password|pwd)=(?P<v>[^&;\s\"']{6,})", "jdbc:", flags=re.I),
    # --- private keys ---
    _r("SEC-PEM-RSA-KEY", KEYS, "RSA private key", PEM + r"RSA PRIVATE KEY", "begin rsa", fake=False),
    _r("SEC-PEM-EC-KEY", KEYS, "EC private key", PEM + r"EC PRIVATE KEY", "begin ec", fake=False),
    _r("SEC-PEM-OPENSSH-KEY", KEYS, "OpenSSH private key", PEM + r"OPENSSH PRIVATE KEY", "begin openssh", fake=False),
    _r("SEC-PEM-DSA-KEY", KEYS, "DSA private key", PEM + r"DSA PRIVATE KEY", "begin dsa", fake=False),
    _r("SEC-PEM-PGP-KEY", KEYS, "PGP private key block", PEM + r"PGP PRIVATE KEY BLOCK", "begin pgp", fake=False),
    _r("SEC-PEM-PKCS8-KEY", KEYS, "private key (PKCS#8)", PEM + r"PRIVATE KEY", "begin private", fake=False),
    _r("SEC-PEM-ENCRYPTED-KEY", KEYS, "encrypted private key", PEM + r"ENCRYPTED PRIVATE KEY", "begin encrypted", fake=False),
    _r("SEC-PUTTY-KEY", KEYS, "PuTTY private key file", r"PuTTY-User-Key-File-[23]:", "putty-user-key-file", fake=False),
    # --- tokens and basic auth ---
    _r("SEC-JWT", TOKENS, "JSON Web Token",
       START + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "eyj"),
    _r("SEC-BEARER-TOKEN", TOKENS, "bearer token in an authorization header",
       r"authorization[\"']?\s*[:=]\s*[\"']?bearer\s+(?P<v>[A-Za-z0-9._~+/=-]{20,})", "bearer", entropy_min=3.5, flags=re.I),
    _r("SEC-BASIC-AUTH-HEADER", TOKENS, "basic authorization header with encoded credentials",
       r"authorization[\"']?\s*[:=]\s*[\"']?basic\s+(?P<v>[A-Za-z0-9+/]{16,}={0,2})", "basic", entropy_min=3.0, flags=re.I),
    _r("SEC-URL-BASIC-AUTH", TOKENS, "user and password in an address (https://user:password@host)",
       r"(?:https?|ftps?|sftp|wss?)://[^:/@\s$<{]+:(?P<v>[^@/\s$<{]{6,})@", "://"),
    _r("SEC-CURL-USER-PASSWORD", TOKENS, "password in curl -u user:password",
       r"curl[^|;&\n]*\s(?:-u|--user)\s+['\"]?[^\s'\":$<]+:(?P<v>[^\s'\"$<]{6,})", "curl"),
    # --- generic: a secret-like name with a random-looking value ---
    _r("SEC-GENERIC-PASSWORD", GENERIC,
       "a password-like name with a value that looks chosen, not a placeholder",
       GENERIC_ASSIGNMENT, ("passw", "pwd"), check=lambda m: bool(PASSWORD_NAME.search(m.group("name"))) and _generic_check(m),
       flags=re.I),
    _r("SEC-GENERIC-SECRET", GENERIC,
       "a secret, token or key name with a random-looking value",
       GENERIC_ASSIGNMENT, ("secret", "token", "key", "credential"),
       check=lambda m: not PASSWORD_NAME.search(m.group("name")) and _generic_check(m), flags=re.I),
]

HIGH_ENTROPY_ID = "SEC-HIGH-ENTROPY-STRING"
HIGH_ENTROPY_NAME = "a long random-looking string in a line that mentions a secret, token or key"

RULE_NAMES = {rule.id: rule.name for rule in RULES}
RULE_NAMES[HIGH_ENTROPY_ID] = HIGH_ENTROPY_NAME
RULE_GROUPS = {rule.id: rule.group for rule in RULES}
RULE_GROUPS[HIGH_ENTROPY_ID] = GENERIC

# Files where random-looking strings are normal: only the exact key shapes are looked for there, not the generic rules.
NOISY_FILE = re.compile(
    r"(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|"
    r"Gemfile\.lock|composer\.lock|go\.sum|uv\.lock|bun\.lockb?|flake\.lock|packages\.lock\.json|Podfile\.lock|pubspec\.lock|"
    r"mix\.lock|deno\.lock)$|\.(?:min\.js|min\.css|map|lock|svg|ipynb|pem|crt|cer|der|asc|pub)$", re.I)
# Files that are skipped whole: pictures, fonts, archives and the like.
BINARY_FILE = re.compile(
    r"\.(?:png|jpe?g|gif|webp|ico|icns|bmp|tiff?|pdf|woff2?|ttf|otf|eot|zip|gz|tgz|bz2|xz|7z|rar|jar|class|so|dylib|dll|exe|"
    r"o|a|pyc|mp3|mp4|mov|avi|wav|ogg|webm|psd|sqlite3?|db|bin)$", re.I)
DATA_URI = re.compile(r"data:[A-Za-z0-9.+/-]+;base64,[A-Za-z0-9+/=]+")
