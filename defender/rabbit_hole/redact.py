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


def param_name(name) -> str:
    """A query parameter name as Jev may see it. Names that carry an address,
    a token or anything other than a short plain word become a placeholder."""
    name = unquote_plus(str(name or ""))
    masked = mask(name)
    if masked != name:
        return masked[:32] if masked.startswith("<") and masked.endswith(">") else "<odd>"
    if not PARAM_NAME.fullmatch(name) or not READABLE.fullmatch(re.sub(r"[\[\].]+", "_", name).strip("_")):
        return "<odd>"
    return name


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
