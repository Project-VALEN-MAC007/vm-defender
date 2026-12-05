from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import subprocess
from typing import Callable


class NginxMapAdapter:
    def __init__(self, path: Path, dry_run: bool = True,
                 validator: Callable[[Path], bool] | None = None,
                 reloader: Callable[[], bool] | None = None):
        self.path = path
        self.dry_run = dry_run
        self.validator = validator
        self.reloader = reloader
        if not dry_run and validator is None:
            raise ValueError("apply mode requires an nginx config validator")

    def render(self, entries: dict[str, str]) -> str:
        allowed = {"real", "wordpress", "phpmyadmin", "snare", "rabbithole"}
        lines = ["# generated atomically; do not edit", "default real;"]
        for address, profile in sorted(entries.items()):
            ipaddress.ip_address(address)
            if profile not in allowed:
                raise ValueError(f"unsupported web profile: {profile}")
            lines.append(f"{address} {profile};")
        return "\n".join(lines) + "\n"

    def update(self, entries: dict[str, str]) -> str:
        content = self.render(entries)
        if self.dry_run:
            return content
        self.path.parent.mkdir(parents=True, exist_ok=True)
        existed = self.path.exists()
        previous = self.path.read_bytes() if existed else b""
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(content, encoding="utf-8")
        os.replace(temporary, self.path)
        if not self.validator(self.path):
            rollback = self.path.with_suffix(self.path.suffix + ".rollback")
            if existed:
                rollback.write_bytes(previous)
                os.replace(rollback, self.path)
            else:
                self.path.unlink()
            raise RuntimeError("nginx validation failed; map rolled back")
        if self.reloader and not self.reloader():
            rollback = self.path.with_suffix(self.path.suffix + ".rollback")
            if existed:
                rollback.write_bytes(previous)
                os.replace(rollback, self.path)
                if self.validator:
                    self.validator(self.path)
            else:
                self.path.unlink()
            raise RuntimeError("nginx reload failed; map rolled back")
        return content


class NftSetAdapter:
    def __init__(self, family: str, table: str, dry_run: bool = True):
        if family not in {"ip", "inet"}:
            raise ValueError("nft family must be ip or inet")
        self.family, self.table, self.dry_run = family, table, dry_run

    def command(self, set_name: str, address: str, timeout_seconds: int) -> list[str]:
        version = ipaddress.ip_address(address).version
        if set_name not in {"ssh_redirect", "telnet_redirect"}:
            raise ValueError("unsupported nft set")
        if version == 6:
            raise ValueError("ipv6 address cannot be redirected to the IPv4 honeypot")
        if not 1 <= timeout_seconds <= 86400:
            raise ValueError("timeout out of bounds")
        return ["nft", "add", "element", self.family, self.table, set_name,
                "{", address, "timeout", f"{timeout_seconds}s", "}"]

    def add(self, set_name: str, address: str, timeout_seconds: int) -> list[str]:
        command = self.command(set_name, address, timeout_seconds)
        if not self.dry_run:
            subprocess.run(command, check=True, capture_output=True, text=True)
        return command

    def delete(self, set_name: str, address: str) -> list[str]:
        """Take an address out of a redirect set; an address that is not there is fine."""
        if set_name not in {"ssh_redirect", "telnet_redirect"}:
            raise ValueError("unsupported nft set")
        if ipaddress.ip_address(address).version != 4:
            return []
        command = ["nft", "delete", "element", self.family, self.table, set_name, "{", address, "}"]
        if not self.dry_run:
            subprocess.run(command, check=False, capture_output=True, text=True)
        return command

    def allowlist_script(self, v4: list[str], v6: list[str]) -> str:
        """One nft transaction: admins never see a moment with an empty allowlist."""
        lines = []
        for name, items, version in (("admin_allow", v4, 4), ("admin_allow6", v6, 6)):
            for item in items:
                if ipaddress.ip_network(item).version != version:
                    raise ValueError("allowlist address family mismatch")
            lines.append(f"flush set {self.family} {self.table} {name}")
            if items:
                lines.append(f"add element {self.family} {self.table} {name} {{ {', '.join(items)} }}")
        return "\n".join(lines) + "\n"

    def sync_allowlist(self, v4: list[str], v6: list[str]) -> str:
        script = self.allowlist_script(v4, v6)
        if not self.dry_run:
            subprocess.run(["nft", "-f", "-"], input=script, check=True, capture_output=True, text=True)
        return script
