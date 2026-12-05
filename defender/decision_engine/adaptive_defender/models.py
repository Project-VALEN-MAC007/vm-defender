from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from typing import Any


# Decrypted HTTPS is inspected on a loopback hop behind the Nginx TLS edge
# (see defender/nginx/adaptive-honeypot.conf.template). Alerts there carry
# 127.0.0.2 as the source; the real client comes from the X-Trap-Client-IP
# header that only the edge sets, which Suricata reports as the "xff" field.
TLS_INSPECT_PORT = 18443
TRUSTED_CLIENT_HEADER = "X-Trap-Client-IP"


def tls_inspection_client(raw: dict[str, Any]) -> str | None:
    """Real client IP for an alert seen on the loopback HTTPS inspection hop,
    or None when the alert is not from that hop. Raises ValueError when the
    alert is from the hop but carries no valid client address."""
    try:
        dest_port = int(raw.get("dest_port") or 0)
        dest = ipaddress.ip_address(str(raw.get("dest_ip", "")))
    except ValueError:
        return None
    if dest_port != TLS_INSPECT_PORT or str(dest) != "127.0.0.1":
        return None
    if raw.get("src_ip") != "127.0.0.2" or raw.get("in_iface") != "lo":
        raise ValueError("TLS inspection alert is not from the trusted edge hop")
    # The edge overwrites the header with one address. Lists are ambiguous
    # and must never select a client supplied address.
    # Suricata 7 extra-data for alert output is stored inside alert.xff.
    client = str((raw.get("alert") or {}).get("xff") or raw.get("xff") or
                 (raw.get("http") or {}).get("xff") or "").strip()
    address = ipaddress.ip_address(client)  # ValueError when missing/invalid
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        raise ValueError("TLS inspection alert has invalid client address")
    return str(address)


def tls_inspection_reply_client(raw: dict[str, Any]) -> str | None:
    """Client IP for a server-reply alert on the loopback inspection hop
    (127.0.0.1:18443 -> 127.0.0.2), or None when the alert is not from that hop."""
    if int(raw.get("src_port") or 0) != TLS_INSPECT_PORT or raw.get("src_ip") != "127.0.0.1":
        return None
    if raw.get("dest_ip") != "127.0.0.2" or raw.get("in_iface") != "lo":
        raise ValueError("TLS inspection reply alert is not from the trusted edge hop")
    flipped = {**raw, "src_ip": "127.0.0.2", "dest_ip": "127.0.0.1", "dest_port": TLS_INSPECT_PORT}
    return tls_inspection_client(flipped)


# ET rules that alert on our server's reply (attack_response, webshell pages,
# server banners). Generated with the rule file by tools/build_et_open.py.
RESPONSE_SIDS_PATH = Path(__file__).resolve().parents[2] / "suricata" / "et-open-response-sids.json"
TELNET_RESPONSE_SIDS = frozenset({2100492, 2101251})


def _load_response_sids(path: Path = RESPONSE_SIDS_PATH) -> frozenset:
    try:
        return frozenset(int(sid) for sid in json.loads(path.read_text(encoding="utf-8"))["sids"])
    except (OSError, ValueError, KeyError, TypeError):
        return frozenset()


RESPONSE_SIDS = _load_response_sids() | TELNET_RESPONSE_SIDS


def is_reply(raw: dict[str, Any], signature_id: int) -> bool:
    """True when the alerting packet went server -> client. Suricata 7 says so in
    "direction"; older output falls back to the list of reply-only rules."""
    direction = raw.get("direction")
    if direction in {"to_client", "to_server"}:
        return direction == "to_client"
    return signature_id in RESPONSE_SIDS


SIGNATURE_SEVERITIES = {"Critical", "Major", "Minor", "Informational", "Unknown"}
CATEGORY = re.compile(r"^(?:ET|GPL|ETPRO)\s+([A-Z][A-Z0-9_]*)")


def rule_severity(alert: dict[str, Any]) -> str:
    """ET metadata signature_severity (Critical/Major/Minor/Informational), or ""."""
    value = (alert.get("metadata") or {}).get("signature_severity")
    if isinstance(value, list):
        value = value[0] if value else ""
    value = str(value or "").strip().capitalize()
    return value if value in SIGNATURE_SEVERITIES else ""


def rule_category(signature: str) -> str:
    """ET category from the rule name: "ET WEB_SERVER ..." -> WEB_SERVER, "GPL TELNET ..." -> TELNET."""
    match = CATEGORY.match(signature or "")
    return match.group(1) if match else ""


def parse_time(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: datetime
    source_ip: str
    destination_port: int
    protocol: str
    signature_id: int
    severity: int
    signature: str
    signature_severity: str = ""
    category: str = ""
    flow_id: str = ""
    tx_id: str = ""
    # TCP connection as Suricata saw it ("<src_ip> <src_port>") and whether the
    # alert was on the server's reply; the first-request gate matches on it.
    flow: str = ""
    reply: bool = False

    @classmethod
    def from_eve(cls, raw: dict[str, Any]) -> "Event":
        alert = raw.get("alert") or {}
        flow = f'{raw.get("src_ip", "")} {raw.get("src_port") or 0}'
        source_ip = str(raw.get("src_ip", ""))
        ipaddress.ip_address(source_ip)
        destination_port = int(raw.get("dest_port") or 0)
        signature_id = int(alert.get("signature_id") or 0)
        # Only alerts from the loopback inspection hop may use the client
        # header; on the outer interface a client could forge it.
        tls_client = tls_inspection_client(raw)
        if tls_client is not None:
            source_ip = tls_client
            destination_port = 443
        # These ET Open rules inspect server responses. Attribute the event
        # to the client, rather than redirecting the Telnet server itself.
        if signature_id in TELNET_RESPONSE_SIDS:
            if int(raw.get("src_port") or 0) != 23:
                raise ValueError("ET Telnet response alert must originate on port 23")
            source_ip = str(raw.get("dest_ip", ""))
            ipaddress.ip_address(source_ip)
            destination_port = 23
        reply = signature_id in TELNET_RESPONSE_SIDS
        if not reply and tls_client is None and is_reply(raw, signature_id):
            reply = True
            # Our server answered; the attacker is the client it answered.
            reply_client = tls_inspection_reply_client(raw)
            if reply_client is not None:
                source_ip, destination_port, tls_client = reply_client, 443, reply_client
            else:
                source_ip = str(raw.get("dest_ip", ""))
                ipaddress.ip_address(source_ip)
                destination_port = int(raw.get("src_port") or 0)
        protocol = "https" if tls_client is not None else \
            str(raw.get("app_proto") or raw.get("proto") or "unknown").lower()
        metadata_protocol = (alert.get("metadata") or {}).get("protocol")
        if isinstance(metadata_protocol, list) and metadata_protocol:
            metadata_protocol = metadata_protocol[0]
        if protocol in {"tcp", "unknown"} and metadata_protocol:
            protocol = str(metadata_protocol).lower()
        if protocol in {"tcp", "unknown"}:
            if destination_port == 22 or signature_id in {2001219, 2006546}:
                protocol = "ssh"
            elif destination_port == 23 or signature_id in {2100492, 2101251}:
                protocol = "telnet"
        canonical = {
            "timestamp": raw.get("timestamp"),
            "src_ip": source_ip,
            "dest_port": destination_port,
            "proto": protocol,
            "sid": signature_id,
            "flow_id": raw.get("flow_id"),
        }
        if raw.get("tx_id") is not None:
            # Two requests on one keep-alive connection are two events.
            canonical["tx_id"] = raw.get("tx_id")
        event_id = hashlib.sha256(
            json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return cls(
            event_id=event_id,
            timestamp=parse_time(raw.get("timestamp")),
            source_ip=source_ip,
            destination_port=canonical["dest_port"],
            protocol=canonical["proto"],
            signature_id=canonical["sid"],
            severity=int(alert.get("severity") or 3),
            signature=str(alert.get("signature") or "unknown"),
            signature_severity=rule_severity(alert),
            category=rule_category(str(alert.get("signature") or "")),
            flow_id=str(raw.get("flow_id") or ""),
            tx_id=str(raw.get("tx_id") if raw.get("tx_id") is not None else ""),
            flow=flow, reply=reply,
        )


@dataclass(frozen=True)
class Decision:
    event_id: str
    source_ip: str
    protocol: str
    signature_id: int
    severity: int
    risk_score: float
    action: str
    profile: str
    reason: str
    start_time: str
    expiry: str
    # Set when the operator policy turned a redirect into monitor (learning mode
    # or a never-redirect network): what the scores alone would have done.
    would_action: str = ""

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if not data["would_action"]:
            data.pop("would_action")
        return data
