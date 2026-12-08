"""What may leave the Defender for Jev (an outside service).

Attacker-typed text can carry real addresses, emails, passwords, tokens
(including decoy keys they found and replay) or data about other people.
Query values are reduced to their shape and attack signals; other free text
(paths, shell commands, user agents) has addresses, emails and random-looking
tokens masked. Used by the clue planner and the attacker profile.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote_plus

MAX_QUERY_PARAMS = 8
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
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


def mask(text) -> str:
    """Free text (path, user agent) with addresses, emails and long tokens masked."""
    text = EMAIL.sub("<email>", str(text or ""))
    text = IPV4.sub("<ip>", text)
    text = IPV6.sub("<ip>", text)
    return TOKEN.sub(lambda m: m.group(0) if READABLE.match(m.group(0)) else "<token>", text)


def _value_kind(value: str) -> str:
    if value == "":
        return "empty"
    if re.fullmatch(r"-?\d+", value):
        return "int"
    if IPV4.fullmatch(value) or IPV6.fullmatch(value):
        return "ip"
    if EMAIL.fullmatch(value):
        return "email"
    if re.fullmatch(r"[0-9a-fA-F]{16,}", value):
        return "hex"
    if TOKEN.fullmatch(value) and not READABLE.match(value):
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
        entry = {"name": name if PARAM_NAME.match(name) else "<odd>", "value": _value_kind(value),
                 "length": len(value)}
        found = sorted(k for k, rx in SIGNALS.items() if k != "url" and rx.search(value))
        if found:
            entry["signals"] = found
        shape.append(entry)
    return shape
