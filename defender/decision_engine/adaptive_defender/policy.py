"""Operator policy for the Decision Engine, editable from the Dashboard.

    shell_allowlist   IPv4/IPv6 networks that reach the REAL SSH/Telnet server.
                      Everyone else goes to Cowrie from the first connection.
    never_redirect    Networks that are only ever monitored, never redirected:
                      shared NAT (company egress, a campus, a CGNAT range you
                      know real users come from), partners, monitoring probes.
    learning_mode     Score and log as usual but never redirect; each decision
                      records what it would have done ("would_action"). Use it
                      for the first days on new rules to find false positives.
    release           Requests from the Dashboard to take an address out of the
                      honeypot now ({"ip": ..., "at": ISO time}).

Base values live in the engine config (read-only /etc). When ``policy_path``
names a file (under /var/lib/trap, written by the Dashboard), each key there
replaces the base value. A broken file is ignored and the last good policy kept.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
from typing import Any

MAX_NETWORKS = 256
MAX_RELEASES = 100
KEYS = ("shell_allowlist", "never_redirect", "learning_mode", "release")


@dataclass(frozen=True)
class Policy:
    shell_allowlist: tuple = ()
    never_redirect: tuple = ()
    learning_mode: bool = False
    release: tuple = field(default=())

    def allow_v4(self) -> list[str]:
        return [str(n) for n in self.shell_allowlist if n.version == 4]

    def allow_v6(self) -> list[str]:
        return [str(n) for n in self.shell_allowlist if n.version == 6]

    def never(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(ip in network for network in self.never_redirect if network.version == ip.version)

    def public(self) -> dict:
        return {"shell_allowlist": [str(n) for n in self.shell_allowlist],
                "never_redirect": [str(n) for n in self.never_redirect],
                "learning_mode": self.learning_mode,
                "release": [{"ip": ip, "at": at} for ip, at in self.release]}


def networks(value: Any, name: str) -> tuple:
    if not isinstance(value, list) or len(value) > MAX_NETWORKS:
        raise ValueError(f"{name} must be a list of at most {MAX_NETWORKS} networks")
    parsed = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"{name}: {item!r} is not an address")
        try:
            parsed.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"{name}: {item!r} is not an address or network") from exc
    v4 = list(ipaddress.collapse_addresses(n for n in parsed if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in parsed if n.version == 6))
    return tuple(v4 + v6)


def parse_time(value: Any) -> str:
    when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if when.tzinfo is None:
        raise ValueError("release time needs a time zone")
    return when.astimezone(timezone.utc).isoformat()


def releases(value: Any) -> tuple:
    if not isinstance(value, list) or len(value) > MAX_RELEASES:
        raise ValueError(f"release must be a list of at most {MAX_RELEASES} entries")
    out = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("release entries must be objects")
        out.append((str(ipaddress.ip_address(str(item.get("ip", "")).strip())), parse_time(item.get("at"))))
    return tuple(out)


def parse(raw: dict, base: Policy | None = None) -> Policy:
    """Policy from a dict; keys that are absent keep the base value."""
    base = base or Policy()
    if not isinstance(raw, dict):
        raise ValueError("policy must be an object")
    learning = raw.get("learning_mode", base.learning_mode)
    if not isinstance(learning, bool):
        raise ValueError("learning_mode must be true or false")
    return Policy(
        shell_allowlist=networks(raw["shell_allowlist"], "shell_allowlist") if "shell_allowlist" in raw
        else base.shell_allowlist,
        never_redirect=networks(raw["never_redirect"], "never_redirect") if "never_redirect" in raw
        else base.never_redirect,
        learning_mode=learning,
        release=releases(raw["release"]) if "release" in raw else base.release,
    )


def load(config_raw: dict, policy_path: Path | None) -> Policy:
    """Engine config values, overlaid by the policy file when it exists."""
    policy = parse({k: config_raw[k] for k in KEYS if k in config_raw and k != "release"})
    if policy_path is not None and Path(policy_path).is_file():
        policy = parse(json.loads(Path(policy_path).read_text(encoding="utf-8")), policy)
    return policy
