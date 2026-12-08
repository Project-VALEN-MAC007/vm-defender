"""What may leave the Defender for Jev (an outside service).

Attacker-typed text can carry real addresses, emails, passwords, tokens
(including decoy keys they found and replay) or data about other people.
Query values are reduced to their shape and attack signals; other free text
(paths, shell commands, user agents) has addresses, emails and random-looking
tokens masked. Used by the clue planner and the attacker profile.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, unquote_plus

MAX_QUERY_PARAMS = 8
# Any run of four or more dotted numbers is masked, so neither a sentence dot, a letter
# or digits right after the address, nor extra groups (10.0.0.1.5) can hide one.
IPV4 = re.compile(r"(?<!\d)(?:\d{1,3}\.){3,}\d+")
# IPv6 candidates in any written form (full, compressed ::, IPv4 tail, %zone),
# checked with ipaddress so only real addresses are masked.
IPV6 = re.compile(r"(?<![0-9A-Fa-f:])\[?(?=[0-9A-Fa-f:.]*:[0-9A-Fa-f.]*:)[0-9A-Fa-f:.]{2,45}(?:%[\w.-]+)?\]?")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
TOKEN = re.compile(r"[A-Za-z0-9_\-+]{20,}={0,2}")
# File names such as pharmacy_dispense_2026-12-06: plain words and numbers between _ or -
READABLE = re.compile(r"^(?:[A-Za-z]{1,20}|\d{1,8})(?:[_-](?:[A-Za-z]{1,20}|\d{1,8}))*$")
PARAM_NAME = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,32}$")
SIGNALS = {
    "sql": re.compile(r"union\s+(all\s+)?select|select\s.+\sfrom|\bsleep\s*\(|benchmark\s*\(|'\s*or\s|\bor\s+1\s*=\s*1|--|/\*", re.I),
    "traversal": re.compile(r"\.\./|\.\.\\|/etc/passwd|win\.ini", re.I),
    "xss": re.compile(r"<\s*script|javascript:|on(error|load)\s*=|<\s*svg", re.I),
    "command": re.compile(r"[;|`]\s*\w|\$\(|&&\s*\w", re.I),
    "template": re.compile(r"\{\{.*\}\}|\$\{.*\}"),
    "url": re.compile(r"^(https?|ftp|file|gopher)://", re.I),
}


def _is_ipv6(candidate: str) -> bool:
    address = candidate.strip("[]").split("%", 1)[0]
    try:
        ipaddress.IPv6Address(address)
    except ValueError:
        return False
    return True


def _mask_ipv6(match) -> str:
    """Mask the longest real IPv6 address at the start of a candidate, so
    trailing punctuation (``::1.``, ``2001:db8::1:``) cannot hide one."""
    candidate = match.group(0)
    for end in range(len(candidate), 1, -1):
        if _is_ipv6(candidate[:end]):
            return "<ip>" + candidate[end:]
    return candidate


def mask_addresses(text) -> str:
    """Only addresses masked (IPv4, IPv6, email); ids and hashes are kept."""
    text = EMAIL.sub("<email>", str(text))
    text = IPV6.sub(_mask_ipv6, text)
    return IPV4.sub("<ip>", text)


def mask(text) -> str:
    """Free text (path, user agent) with addresses, emails and long tokens masked."""
    text = EMAIL.sub("<email>", str(text or ""))
    text = IPV6.sub(_mask_ipv6, text)
    text = IPV4.sub("<ip>", text)
    return TOKEN.sub(lambda m: m.group(0) if READABLE.fullmatch(m.group(0)) else "<token>", text)


def _value_kind(value: str) -> str:
    if value == "":
        return "empty"
    if re.fullmatch(r"-?\d+", value):
        return "int"
    if IPV4.fullmatch(value) or _is_ipv6(value):
        return "ip"
    if EMAIL.fullmatch(value):
        return "email"
    if re.fullmatch(r"[0-9a-fA-F]{16,}", value):
        return "hex"
    if TOKEN.fullmatch(value) and not READABLE.fullmatch(value):
        return "token"
    if SIGNALS["url"].match(value):
        return "url"
    return "text"


def query_shape(query) -> list:
    """Each query parameter as name, value kind, length and attack signals.
    The value itself is never kept."""
    shape = []
    for name, value in parse_qsl(str(query or ""), keep_blank_values=True)[:MAX_QUERY_PARAMS]:
        value = unquote_plus(value)[:4096]
        entry = {"name": param_name(name), "value": _value_kind(value), "length": len(value)}
        found = sorted(k for k, rx in SIGNALS.items() if k != "url" and rx.search(value))
        if found:
            entry["signals"] = found
        shape.append(entry)
    return shape


# Query parameter names common in web apps and attack tools. Any other name is attacker
# text and becomes <param>, so nothing typed in a name reaches Jev or MCP.
COMMON_PARAMS = frozenset("""
action admin api_key apikey auth callback category cmd code command debug dir download email exec file
filename filter format from id include key lang language limit locale login mode name next offset order
page pass passwd password path per_page pid q query redirect redirect_uri ref return return_url s search
session sid sort source src step style submit tab target template theme to token type uid uri url user
user_id username v value version view
""".split())


def param_name(name) -> str:
    """A query parameter name as Jev may see it: a common name from COMMON_PARAMS
    (lower case; ``user[name]`` counts as ``user``), else <param>. Names carrying an
    address or a long token keep that label (<ip>, <email>, <token>) for Jev's sake."""
    name = unquote_plus(str(name or ""))[:256]
    parts = re.fullmatch(r"([A-Za-z_]+)(?:\[([A-Za-z_]*)\])?", name)
    if parts and parts.group(1).lower() in COMMON_PARAMS:
        base, inner = parts.group(1).lower(), parts.group(2)
        if inner is None:
            return base
        return f"{base}[{inner.lower()}]" if inner == "" or inner.lower() in COMMON_PARAMS else f"{base}[<param>]"
    masked = mask(name)
    if masked in ("<ip>", "<email>", "<token>"):
        return masked
    return "<param>"


SHELL_OPERATORS = {"|", "||", "&&", ";", "&", ">", ">>", "<", "2>", "2>&1", "<<"}
# Command words Jev may see. Anything else in command position (a password
# typed at the prompt by mistake, say) becomes <cmd>.
KNOWN_COMMANDS = frozenset("""
apt apt-get awk base64 bash busybox cat cd chattr chmod chown cp crontab curl cut
dd df dmesg du echo env exit export find free ftp gcc git grep gzip head history
hostname id ifconfig ip kill last less ln ls lscpu lsof mail make md5sum mkdir more
mount mv mysql mysqldump nano nc netstat nproc passwd perl php ping printf ps psql
pwd python python2 python3 rm rmdir scp sed service sh sha256sum sleep sort ssh
sshpass su sudo systemctl tail tar tee telnet top touch tr uname uniq unzip uptime
useradd usermod vi vim w wc wget whereis which who whoami xargs yum zip
""".split())
LONG_FLAG = re.compile(r"^(--[A-Za-z][A-Za-z0-9-]{0,31})(=.*)?$")
# Long flag names Jev may see. Any other name could carry typed text, so it becomes --<flag>.
KNOWN_LONG_FLAGS = frozenset("""
--all --append --data --database --debug --delete --depth --dry-run --force --format --help
--host --human-readable --insecure --interactive --list --long --no-check-certificate --output
--password --port --quiet --recursive --silent --user --verbose --version
""".split())
SHORT_FLAGS = re.compile(r"^-[A-Za-z]{1,2}$")
MAX_COMMAND_TOKENS = 24


def _arg_kind(token: str) -> str:
    if "://" in token:
        return "<url>"
    if mask(token) != token:
        return mask(token) if mask(token) in ("<ip>", "<email>", "<token>") else "<arg>"
    if "/" in token or token.startswith("~"):
        return "<path>"
    if token.isdigit():
        return "<int>"
    return "<arg>"


def command_shape(command) -> str:
    """A shell command reduced to its shape: command words, flag names and
    shell operators are kept; every argument the attacker typed becomes a
    placeholder such as <path>, <ip> or <arg>. Values never pass through."""
    tokens = re.findall(r"\|\||&&|2>&1|>>|<<|2>|[|;&<>]|[^\s|;&<>]+", str(command or ""))
    shape, expect_command = [], True
    for token in tokens[:MAX_COMMAND_TOKENS]:
        if token in SHELL_OPERATORS:
            shape.append(token)
            expect_command = token not in (">", ">>", "<", "2>", "<<")
            continue
        if expect_command:
            expect_command = False
            if token in KNOWN_COMMANDS:
                shape.append(token)
                continue
            if "/" in token:
                base = token.rsplit("/", 1)[-1]
                shape.append(base if base in KNOWN_COMMANDS else "<path>")
                continue
            shape.append("<cmd>")
            continue
        expect_command = False
        long_flag = LONG_FLAG.match(token)
        if long_flag:
            name = long_flag.group(1) if long_flag.group(1) in KNOWN_LONG_FLAGS else "--<flag>"
            shape.append(name + ("=<value>" if long_flag.group(2) else ""))
            continue
        if SHORT_FLAGS.match(token):
            shape.append(token)
            continue
        if token.startswith("--"):
            shape.append("--<flag>")
            continue
        if re.match(r"^-[A-Za-z]", token):
            shape.append(token[:2] + "<value>")
            continue
        shape.append(_arg_kind(token))
    if len(tokens) > MAX_COMMAND_TOKENS:
        shape.append("...")
    return " ".join(shape)


# ---------------------------------------------------------------------------
# Label-only forms (no attacker text passes through)
#
# mask() removes text that matches a known pattern (address, email, long token);
# anything else typed by an attacker would pass. The helpers below go the other
# way: every output piece is either one of TRAP's own decoy paths or a word from
# a fixed list in this file, so nothing an attacker typed can reach Jev or MCP.
# ---------------------------------------------------------------------------

# Path segments common in scans and on ordinary sites; kept so Jev can still tell
# "probing /.env" from "browsing /products". Anything else becomes <seg>.
COMMON_SEGMENTS = frozenset("""
.env .git .svn .hg .ds_store .htaccess .htpasswd .well-known .aws .ssh .docker .vscode .idea
account accounts actuator admin administrator ajax api apis app apps assets auth backup backups
bak bin blog cgi-bin config configs configuration console content cron css dashboard data database
db debug default dev docs download downloads dump dumps env etc export exports favicon.ico files
graphql health home html images img include includes index.html index.php info.php internal js
json lib login logout logs manager metrics new old panel phpinfo.php phpmyadmin pma portal private
prod products public redirect register reports rest robots.txt search security.txt server-status
setup shell.php sitemap.xml sql staging static storage swagger swagger-ui temp test tmp upload
uploads user users v1 v2 v3 var vendor web webdav wordpress wp wp-admin wp-content wp-includes
wp-json wp-login.php www xmlrpc.php
""".split())
COMMON_EXTENSIONS = frozenset("""
asp aspx bak bz2 cfg cgi conf config csv db dump env gz htm html ini jar java js json jsp key
log old orig pem php php7 pl py rar sh sql sqlite swp tar tgz toml txt war xml yaml yml zip
""".split())
SHAPE_SIGNALS = ("sql", "traversal", "xss", "command", "template")
HTTP_METHODS = frozenset("GET POST HEAD PUT DELETE OPTIONS PATCH TRACE CONNECT PROPFIND".split())


def path_shape(path, known=frozenset()) -> str:
    """A web request path as Jev and MCP may see it: one of TRAP's own decoy paths
    (``known``) as is, otherwise each segment kept only if it is a common segment,
    a segment of a decoy path, ``..`` or a number (<int>); anything else becomes
    <seg>, or <name>.ext for a common extension. The query string is dropped
    (it goes through query_shape)."""
    text = str(path or "")[:2048].split("?", 1)[0].split("#", 1)[0]
    if text in known:
        return text
    known_segments = {seg for p in known for seg in str(p).split("/") if seg}
    out = []
    for segment in text.split("/")[:16]:
        low = segment.lower()
        if segment == "" or segment in ("..", ".") or low in COMMON_SEGMENTS or segment in known_segments:
            out.append(segment if segment in known_segments or segment in ("", "..", ".") else low)
        elif segment.isdigit():
            out.append("<int>")
        else:
            stem, dot, ext = segment.rpartition(".")
            out.append(f"<name>.{ext.lower()}" if dot and stem and ext.lower() in COMMON_EXTENSIONS else "<seg>")
    shaped = "/".join(out)
    return (shaped if text.count("/") < 16 else shaped + "/...")[:200]


def path_signals(path) -> list:
    """Attack signals seen in the raw (decoded) path, as fixed labels."""
    text = unquote_plus(str(path or "")[:4096])
    return sorted(name for name in SHAPE_SIGNALS if SIGNALS[name].search(text))


def method_name(method) -> str:
    """HTTP method from a fixed list; anything else (it is attacker text) is <other>."""
    value = str(method or "").upper()
    return value if value in HTTP_METHODS else ("<none>" if not value else "<other>")


# User-Agent / SSH client families: (substring in lower case, label). First match wins.
AGENT_FAMILIES = (
    ("sqlmap", "tool:sqlmap"), ("nikto", "tool:nikto"), ("nmap", "tool:nmap"), ("masscan", "tool:masscan"),
    ("zgrab", "tool:zgrab"), ("nuclei", "tool:nuclei"), ("gobuster", "tool:gobuster"),
    ("dirbuster", "tool:dirbuster"), ("ffuf", "tool:ffuf"), ("wfuzz", "tool:wfuzz"), ("wpscan", "tool:wpscan"),
    ("hydra", "tool:hydra"), ("burp", "tool:burp"), ("zap", "tool:zap"), ("acunetix", "tool:acunetix"),
    ("nessus", "tool:nessus"), ("openvas", "tool:openvas"), ("metasploit", "tool:metasploit"),
    ("curl", "client:curl"), ("wget", "client:wget"), ("python-requests", "client:python-requests"),
    ("python-urllib", "client:python-urllib"), ("aiohttp", "client:python-aiohttp"), ("httpx", "client:httpx"),
    ("go-http-client", "client:go"), ("okhttp", "client:okhttp"), ("java", "client:java"),
    ("libwww-perl", "client:perl"), ("postman", "client:postman"), ("powershell", "client:powershell"),
    ("headlesschrome", "browser:headless"), ("phantomjs", "browser:headless"),
    ("googlebot", "bot:google"), ("bingbot", "bot:bing"), ("censys", "bot:censys"), ("shodan", "bot:shodan"),
    ("bot", "bot:other"), ("crawler", "bot:other"), ("spider", "bot:other"),
    ("edg/", "browser:edge"), ("firefox", "browser:firefox"), ("chrome", "browser:chrome"),
    ("safari", "browser:safari"), ("mozilla", "browser:other"),
    ("openssh", "ssh:openssh"), ("putty", "ssh:putty"), ("libssh", "ssh:libssh"), ("paramiko", "ssh:paramiko"),
    ("asyncssh", "ssh:asyncssh"), ("dropbear", "ssh:dropbear"), ("ssh-2.0-go", "ssh:go"), ("ssh-", "ssh:other"),
)


def agent_family(agent) -> str:
    """A User-Agent or SSH client version as one fixed label (tool:sqlmap, browser:chrome,
    ssh:openssh, ...). Versions and every other part of the string are dropped."""
    text = str(agent or "").lower()[:1024]
    if not text.strip():
        return "none"
    for needle, label in AGENT_FAMILIES:
        if needle in text:
            return label
    return "other"
