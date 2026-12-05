"""Dashboard operations and Honeypot session summaries for section 1.3.2.3."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import csv
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import secrets
import threading


def stamp(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except ValueError:
        return None


def atomic_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + secrets.token_hex(6) + ".tmp")
    try:
        temporary.write_text(content, encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def tanner_event(event):
    """One TANNER events.jsonl line (a request SNARE forwarded) -> TRAP honeypot event.

    TANNER writes the SNARE request as-is plus response_msg and a naive UTC
    timestamp. The session id is TANNER's own session uuid.
    """
    peer = event.get("peer") or {}
    headers = {str(k).lower(): v for k, v in (event.get("headers") or {}).items()}
    message = ((event.get("response_msg") or {}).get("response") or {}).get("message") or {}
    if not isinstance(message, dict):
        message = {}
    detection = message.get("detection") or {}
    timestamp = str(event.get("timestamp") or "")
    if timestamp and not timestamp.endswith("Z") and "+" not in timestamp[10:]:
        timestamp += "+00:00"
    try:
        dest_port = int(headers.get("x-forwarded-port") or 0) or None
    except (TypeError, ValueError):
        dest_port = None
    return {
        "timestamp": timestamp,
        "session_id": message.get("sess_uuid") or event.get("uuid"),
        "source_ip": peer.get("ip"),
        "src_port": peer.get("port"),
        "dest_port": dest_port,
        "protocol": "https" if dest_port == 443 else "http",
        "method": event.get("method"),
        "path": event.get("path"),
        "headers": event.get("headers"),
        "user_agent": headers.get("user-agent"),
        "payload": event.get("post_data"),
        "status": event.get("status"),
        "attack_type": detection.get("name") if isinstance(detection, dict) else None,
        "profile": "snare",
    }


def honeypot_transform(event, path):
    if "peer" in event and "response_msg" in event:
        event = tanner_event(event)
    session = event.get("session_id") or event.get("session")
    timestamp = event.get("timestamp") or event.get("first_action")
    if not session or not stamp(timestamp):
        return None
    return {**event, "session_id": str(session), "timestamp": timestamp,
            "source_ip": event.get("source_ip") or event.get("src_ip"),
            "profile": event.get("profile") or ("cowrie" if event.get("eventid", "").startswith("cowrie.") else "web"),
            "source_file": str(path)}


def sessions_from_events(events):
    groups = {}
    for event in events:
        # Dwell means first recorded action through last recorded action; connection
        # and disconnect events alone do not count as an attacker action.
        if event.get("eventid") in {"cowrie.session.connect", "cowrie.session.closed", "cowrie.client.version"}:
            continue
        key = (event.get("profile"), event.get("session_id"), event.get("source_ip"))
        first = stamp(event.get("first_action") or event.get("timestamp"))
        last = stamp(event.get("last_action") or event.get("timestamp"))
        if not first or not last or last < first:
            continue
        item = groups.setdefault(key, {"profile": key[0], "session_id": key[1], "source_ip": key[2],
                                      "first_action": first, "last_action": last,
                                      "decision_id": event.get("decision_id"), "actions": 0,
                                      "protocol": None})
        if not item["protocol"] and event.get("protocol"):
            item["protocol"] = event.get("protocol")
        item["first_action"] = min(first, item["first_action"])
        item["last_action"] = max(last, item["last_action"])
        item["actions"] += int(event.get("actions", 1))
    return [{**item, "dwell_seconds": (item["last_action"] - item["first_action"]).total_seconds(),
             "first_action": item["first_action"].isoformat(), "last_action": item["last_action"].isoformat()}
            for item in groups.values()]


def extend_analytics(result, alerts, decisions, sessions):
    result["severity_rank"] = [{"source_ip": ip, "count": count} for ip, count in
                               Counter(a.get("src_ip") for a in alerts if str(a.get("severity")) == "1").most_common(10)]
    result["decision_protocols"] = dict(Counter(str(d.get("protocol") or "unknown").upper() for d in decisions))
    result["decision_severities"] = dict(Counter(str(d.get("severity") or "unknown") for d in decisions))
    profiles = defaultdict(list)
    for item in sessions:
        profiles[item["profile"]].append(item["dwell_seconds"])
    result["honeypot_dwell"] = [{"profile": profile, "sessions": len(values),
                                 "average_seconds": round(sum(values) / len(values), 2)}
                                for profile, values in sorted(profiles.items())]
    result["honeypot_sessions"] = len(sessions)
    result["honeypot_telemetry_available"] = bool(sessions)
    return result


def event_notifications(decisions, alerts, sessions):
    by_id = {s["decision_id"]: s for s in sessions if s.get("decision_id")}
    by_source = defaultdict(list)
    for session in sessions:
        by_source[(session["source_ip"], session["profile"])].append(session)
    signatures = {a.get("signature_id"): a.get("signature") for a in alerts}
    rows = []
    for decision in decisions:
        source = decision.get("source_ip")
        start = stamp(decision.get("start_time"))
        session = by_id.get(decision.get("event_id"))
        if session is None and start:
            candidates = [s for s in by_source[(source, decision.get("profile"))]
                          if 0 <= (stamp(s["first_action"]) - start).total_seconds() <= 1800]
            session = min(candidates, key=lambda s: s["first_action"]) if candidates else None
        identifier = decision.get("event_id") or hashlib.sha256(json.dumps(decision, sort_keys=True).encode()).hexdigest()
        rows.append({"id": identifier, "timestamp": decision.get("start_time"), "source_ip": source,
                     "action": decision.get("action"), "profile": decision.get("profile"),
                     "signature_id": decision.get("signature_id"), "severity": decision.get("severity"),
                     "rule_name": signatures.get(decision.get("signature_id")),
                     "reason": decision.get("reason"),
                     "dwell_seconds": session["dwell_seconds"] if session else None})
    rows.sort(key=lambda r: r.get("timestamp") or "", reverse=True)
    return rows


class DashboardState:
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()

    def load(self):
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.is_file() else {}

    def save(self, data):
        atomic_text(self.path, json.dumps(data, ensure_ascii=False, indent=2))

    def visible(self, rows):
        with self.lock:
            cutoff = stamp(self.load().get("flushed_at"))
        return [r for r in rows if not cutoff or
                (stamp(r.get("timestamp") or r.get("start_time") or r.get("first_action")) or
                 datetime.min.replace(tzinfo=timezone.utc)) > cutoff]

    def notifications(self, username, rows, query):
        with self.lock:
            states = self.load().get("notifications", {}).get(username, {})
        items = [{**r, "read": states.get(r["id"]) == "read"} for r in rows if states.get(r["id"]) != "deleted"]
        unread = sum(not r["read"] for r in items)
        status = (query.get("status") or [""])[0]
        if status in {"read", "unread"}:
            items = [r for r in items if r["read"] == (status == "read")]
        if (query.get("order") or ["latest"])[0] == "oldest":
            items.reverse()
        try:
            limit = min(100, max(1, int((query.get("limit") or [25])[0])))
            offset = max(0, int((query.get("offset") or [0])[0]))
        except ValueError:
            raise ValueError("invalid_pagination")
        return {"items": items[offset:offset + limit], "total": len(items), "unread": unread,
                "offset": offset, "limit": limit}

    def mark(self, username, identifier, action, known):
        if identifier not in known or action not in {"read", "unread", "deleted"}:
            raise ValueError("invalid_notification")
        with self.lock:
            data = self.load()
            data.setdefault("notifications", {}).setdefault(username, {})[identifier] = action
            self.save(data)

    def clear(self, username, known):
        """Remove every current notification for this user (the log files are kept)."""
        with self.lock:
            data = self.load()
            marks = data.setdefault("notifications", {}).setdefault(username, {})
            for identifier in known:
                marks[identifier] = "deleted"
            self.save(data)
        return len(known)

    def flush(self):
        with self.lock:
            data = self.load()
            data["flushed_at"] = datetime.now(timezone.utc).isoformat()
            data["notifications"] = {}
            self.save(data)


def report_csv(report):
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(["window", "section", "item", "count", "average_dwell_seconds"])
    for name in ("total_alerts", "total_decisions", "unique_source_ips", "high_severity_alerts", "honeypot_sessions"):
        writer.writerow([report["window"], "summary", name, report.get(name, 0), ""])
    for name in ("decision_protocols", "decision_severities", "destinations", "actions"):
        for key, count in report[name].items():
            writer.writerow([report["window"], name, key, count, ""])
    for item in report.get("honeypot_dwell", []):
        writer.writerow([report["window"], "honeypot_dwell", item["profile"], item["sessions"], item["average_seconds"]])
    rabbit = report.get("rabbit_hole") or {}
    for name, block in [("all", rabbit.get("overall"))] + sorted((rabbit.get("by_protocol") or {}).items()):
        if not block:
            continue
        for key in ("sessions", "sessions_followed", "follow_rate", "average_resources", "average_depth",
                    "max_depth", "average_duration_seconds", "average_connection_seconds"):
            writer.writerow([report["window"], "rabbit_hole_" + name, key, block.get(key), ""])
    return "\ufeff" + stream.getvalue()


class RuleStore:
    """Rule file edits from the Dashboard.

    Without apply_dir (demo / local lab) the active rules file is edited in place.
    With apply_dir the Dashboard never touches Suricata's file: it writes
    pending.rules and a request stamp, and the root-owned trap-apply-rules unit
    tests the file with `suricata -T`, installs it, reloads Suricata and writes
    result.json.
    """

    def __init__(self, path, backup_dir, apply_dir=None, direct_edit=True):
        self.path, self.backup_dir, self.apply_dir = path, backup_dir, apply_dir
        self.direct_edit = direct_edit
        self.lock = threading.RLock()

    @property
    def editable(self):
        return self.apply_dir is not None or self.direct_edit

    @property
    def pending_path(self):
        return self.apply_dir / "pending.rules" if self.apply_dir else None

    def source(self):
        """The file the Dashboard should show: a pending edit wins over the active file."""
        pending = self.pending_path
        if pending is not None and pending.exists():
            return pending
        return self.path

    def apply_status(self):
        if self.apply_dir is None:
            return {"mode": "direct" if self.direct_edit else "disabled"}
        status = {"mode": "helper", "pending": self.pending_path.exists()}
        try:
            status.update(json.loads((self.apply_dir / "result.json").read_text(encoding="utf-8")))
        except (OSError, ValueError):
            pass
        if status["pending"]:
            status["state"] = "waiting"
        return status

    @staticmethod
    def check(rule):
        if not isinstance(rule, str) or "\n" in rule or "\r" in rule or len(rule) > 16384:
            raise ValueError("invalid_rule")
        matches = re.findall(r"\bsid\s*:\s*(\d+)\s*;", rule)
        if (not rule.startswith("alert ") or not rule.endswith(")") or len(matches) != 1
                or 'msg:"' not in rule or "classtype:" not in rule):
            raise ValueError("invalid_rule_syntax")
        return int(matches[0])

    def backup(self):
        token = "dashboard-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(4) + ".rules"
        current = self.source()
        atomic_text(self.backup_dir / token, current.read_text(encoding="utf-8") if current.exists() else "")
        return token

    def backups(self):
        return [{"id": path.name, "size": path.stat().st_size} for path in
                sorted(self.backup_dir.glob("dashboard-*.rules"), reverse=True)]

    def change(self, payload):
        if not self.editable:
            raise ValueError("rule_edit_disabled")
        with self.lock:
            current = self.source()
            text = current.read_text(encoding="utf-8") if current.exists() else ""
            lines = text.splitlines()
            action = payload.get("action")
            if action == "restore":
                identifier = payload.get("backup", "")
                available = {entry["id"] for entry in self.backups()}
                if identifier not in available:
                    raise ValueError("backup_not_found")
                text = (self.backup_dir / identifier).read_text(encoding="utf-8")
            else:
                rule = payload.get("rule", "")
                if not isinstance(rule, str):
                    raise ValueError("invalid_rule")
                rule = rule.strip()
                sid = self.check(rule) if action in {"add", "edit"} else int(payload.get("sid", 0))
                existing = [(i, line) for i, line in enumerate(lines)
                            if re.search(r"\bsid\s*:\s*" + str(sid) + r"\s*;", line)]
                if action == "add":
                    if existing:
                        raise ValueError("duplicate_sid")
                    lines.append(rule)
                elif action in {"edit", "toggle"}:
                    if len(existing) != 1:
                        raise ValueError("rule_not_found")
                    i, old = existing[0]
                    if action == "edit":
                        if int(payload.get("sid", sid)) != sid:
                            raise ValueError("sid_must_not_change")
                        lines[i] = ("# DISABLED " if old.strip().startswith("# DISABLED ") else "") + rule
                    else:
                        if type(payload.get("enabled")) is not bool:
                            raise ValueError("invalid_rule_status")
                        lines[i] = (old.strip()[11:] if old.strip().startswith("# DISABLED ") else old.strip()) if payload["enabled"] else "# DISABLED " + (old.strip()[11:] if old.strip().startswith("# DISABLED ") else old.strip())
                else:
                    raise ValueError("invalid_rule_action")
                text = "\n".join(lines) + "\n"
            backup = self.backup()
            if self.apply_dir is None:
                atomic_text(self.path, text)
                return {"ok": True, "backup": backup, "activation": "local"}
            atomic_text(self.pending_path, text)
            # In-place write so the systemd .path unit (PathModified) fires.
            with (self.apply_dir / "request").open("w", encoding="utf-8") as stream:
                stream.write(datetime.now(timezone.utc).isoformat() + "\n")
            return {"ok": True, "backup": backup, "activation": "pending"}


def _policy_target(path, config):
    target = config.get("policy_path")
    if not target:
        return None
    target = Path(target)
    return target if target.is_absolute() else (path.parent / target).resolve()


def policy_config(path, payload=None):
    """Read or change the operator policy (SSH/Telnet allowlist, never-redirect
    networks, learning mode). Same rules as thresholds: with ``policy_path``
    only that file under /var/lib/trap is written; otherwise the engine config."""
    from defender.decision_engine.adaptive_defender import policy as policy_mod
    if not path or not path.is_file():
        raise ValueError("engine_config_missing")
    config = json.loads(path.read_text(encoding="utf-8"))
    target = _policy_target(path, config)
    current = policy_mod.load(config, target)
    if payload is not None:
        changes = {key: payload[key] for key in ("shell_allowlist", "never_redirect", "learning_mode") if key in payload}
        updated = policy_mod.parse(changes, current)  # ValueError on bad input
        stored = {"shell_allowlist": [str(n) for n in updated.shell_allowlist],
                  "never_redirect": [str(n) for n in updated.never_redirect],
                  "learning_mode": updated.learning_mode,
                  "release": [{"ip": ip, "at": at} for ip, at in updated.release]}
        if target is not None:
            atomic_text(target, json.dumps(stored, indent=2) + "\n")
        else:
            config.update({k: stored[k] for k in ("shell_allowlist", "never_redirect", "learning_mode")})
            atomic_text(path, json.dumps(config, indent=2) + "\n")
        current = updated
    data = current.public()
    data["writable"] = target is not None or path.is_file()
    return data


def release_ip(path, address):
    """Ask the engine to take an address out of the honeypot now."""
    from defender.decision_engine.adaptive_defender import policy as policy_mod
    import ipaddress
    address = str(ipaddress.ip_address(str(address or "").strip()))  # ValueError when invalid
    if not path or not path.is_file():
        raise ValueError("engine_config_missing")
    config = json.loads(path.read_text(encoding="utf-8"))
    target = _policy_target(path, config)
    if target is None:
        raise ValueError("policy_path_required_for_release")
    current = policy_mod.load(config, target)
    now = datetime.now(timezone.utc).isoformat()
    entries = [{"ip": ip, "at": at} for ip, at in current.release][-(policy_mod.MAX_RELEASES - 1):]
    entries.append({"ip": address, "at": now})
    stored = current.public()
    stored["release"] = entries
    atomic_text(target, json.dumps(stored, indent=2) + "\n")
    return {"ok": True, "ip": address, "requested_at": now}


def threshold_config(path, payload=None):
    """Read or change the Decision Engine thresholds.

    When the engine config names a ``thresholds_path`` the Dashboard reads and
    writes only that file (under /var/lib/trap, writable by the Dashboard
    service); the engine config in /etc stays read-only. Without it the engine
    config itself is edited (local lab / demo).
    """
    if not path or not path.is_file():
        raise ValueError("engine_config_missing")
    config = json.loads(path.read_text(encoding="utf-8"))
    target = None
    if config.get("thresholds_path"):
        target = Path(config["thresholds_path"])
        if not target.is_absolute():
            target = (path.parent / target).resolve()
    current = config["thresholds"]
    if target is not None and target.is_file():
        stored = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(stored, dict) and isinstance(stored.get("thresholds"), dict):
            current = stored["thresholds"]
    if payload is not None:
        values = {}
        for name in ("monitor", "redirect"):
            value = payload.get(name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise ValueError("invalid_threshold")
            values[name] = float(value)
        if not 0 <= values["monitor"] < values["redirect"] <= 100:
            raise ValueError("thresholds_must_increase")
        if target is not None:
            atomic_text(target, json.dumps({"thresholds": values}, indent=2) + "\n")
        else:
            config["thresholds"] = values
            atomic_text(path, json.dumps(config, indent=2) + "\n")
        current = values
    return {key: current[key] for key in ("monitor", "redirect")}


# ---------------------------------------------------------------------------
# Releasing a redirected source IP
#
# The Dashboard never touches nginx or nftables itself. A release is written to
# the operator policy file (``release`` in policy_path, see release_ip above);
# the Decision Engine applies it on its next cycle: removes the address from the
# nginx map, the SSH/Telnet nft sets and the first-request gate, forgets its
# risk score and logs a "released" line.


def release_requests(engine_config_path):
    """Releases recorded in the operator policy: [{"ip", "at"}]."""
    try:
        return policy_config(engine_config_path)["release"]
    except (ValueError, OSError, KeyError, TypeError):
        return []


def request_release(engine_config_path, address, username):
    import ipaddress
    try:
        address = str(ipaddress.ip_address(str(address or "").strip()))
    except ValueError:
        raise ValueError("invalid_ip") from None
    result = release_ip(engine_config_path, address)
    return {"ok": True, "request": {"ip": result["ip"], "at": result["requested_at"], "by": username}}


def active_redirects(decisions, releases, now=None):
    """Source IPs whose latest redirect has not expired and was not released."""
    now = now or datetime.now(timezone.utc)
    released = {}
    for item in releases:
        at = stamp(item.get("at"))
        if at and (item["ip"] not in released or at > released[item["ip"]]):
            released[item["ip"]] = at
    kinds = {"redirect_web": "web", "redirect_ssh": "ssh", "redirect_telnet": "telnet"}
    found = {}
    for row in decisions:
        kind = kinds.get(str(row.get("action") or ""))
        address = row.get("source_ip")
        start, expiry = stamp(row.get("start_time")), stamp(row.get("expiry"))
        if not kind or not address or not start or not expiry or expiry <= now:
            continue
        if address in released and released[address] >= start:
            continue
        entry = found.setdefault(address, {"source_ip": address, "kinds": set(), "risk_score": 0,
                                           "since": start, "expiry": expiry, "last_rule": None})
        entry["kinds"].add(kind)
        entry["since"] = min(entry["since"], start)
        if expiry >= entry["expiry"]:
            entry["expiry"] = expiry
            entry["last_rule"] = row.get("signature_id")
        try:
            entry["risk_score"] = max(entry["risk_score"], float(row.get("risk_score") or 0))
        except (TypeError, ValueError):
            pass
    order = {"web": 0, "ssh": 1, "telnet": 2}
    items = []
    for entry in found.values():
        items.append({**entry, "kinds": sorted(entry["kinds"], key=order.get),
                      "since": entry["since"].isoformat(), "expiry": entry["expiry"].isoformat(),
                      "seconds_left": max(0, int((entry["expiry"] - now).total_seconds()))})
    items.sort(key=lambda item: item["since"], reverse=True)
    return items
