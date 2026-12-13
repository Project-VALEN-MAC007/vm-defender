"""Attacker behaviour across TRAP's logs: one stage model for every source.

Used by the Dashboard page "พฤติกรรมผู้โจมตี" (``/api/behavior.json``) and by
``tools/unify_logs.py``. Design: docs/unified-log-design.md.

Stages (fixed rules, close to MITRE ATT&CK tactics):
recon -> discovery -> exploit -> credential -> collection (-> persistence)
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from statistics import median

STAGES = ("recon", "discovery", "exploit", "credential", "collection", "persistence", "other")
STAGE_TH = {"recon": "สำรวจ", "discovery": "ค้นหา", "exploit": "โจมตีช่องโหว่", "credential": "หารหัสผ่าน",
            "collection": "เก็บข้อมูล", "persistence": "ฝังตัว", "other": "อื่น ๆ"}
DATA_CATEGORIES = {"data"}
CRED_CATEGORIES = {"config", "credential"}
DISCOVERY_CATEGORIES = {"recon", "notes", "backup", "api", "admin"}
TOOL_HINTS = (("sqlmap", "sqlmap"), ("nikto", "nikto"), ("wpscan", "wpscan"), ("nmap", "nmap"),
              ("gobuster", "gobuster"), ("dirbuster", "dirbuster"), ("feroxbuster", "feroxbuster"),
              ("ffuf", "ffuf"), ("hydra", "hydra"), ("nuclei", "nuclei"), ("burp", "burp"), ("curl/", "curl"),
              ("python-requests", "python"), ("go-http-client", "go"), ("masscan", "masscan"),
              ("zgrab", "zgrab"), ("mozilla/", "browser"))


def stage_for_alert(signature: str, category: str = "") -> str:
    text = f"{signature} {category}".upper()
    if "SCAN" in text or "RECON" in text or "USER_AGENTS" in text:
        return "recon"
    if "ATTACK_RESPONSE" in text or "WEBSHELL" in text or "BACKDOOR" in text or "MALWARE" in text:
        return "persistence"
    if "BRUTE" in text or "LOGIN" in text or "PASSWORD" in text:
        return "credential"
    if any(k in text for k in ("EXPLOIT", "SQL", "XSS", "CROSS SITE", "INJECTION", "TRAVERSAL", "RCE",
                               "WEB_SPECIFIC_APPS", "WEB_SERVER", "WEB APPLICATION ATTACK")):
        return "exploit"
    if "INFO" in text or "POLICY" in text or "HUNTING" in text:
        return "discovery"
    return "other"


def stage_for_decoy(category, action) -> str:
    if action == "submit_form":
        return "credential"
    if category in DATA_CATEGORIES:
        return "collection"
    if category in CRED_CATEGORIES:
        return "credential"
    if category in DISCOVERY_CATEGORIES:
        return "discovery"
    return "recon" if action in (None, "request", "open_page", "redirect") else "other"


def stage_for_command(command: str) -> str:
    first = (command.strip().split() or [""])[0].lower()
    low = command.lower()
    if first in {"whoami", "id", "uname", "ls", "pwd", "ps", "hostname", "ifconfig", "ip", "w", "last", "df",
                 "netstat", "ss", "cat/etc/issue"}:
        return "recon"
    if first in {"cat", "less", "more", "find", "grep", "head", "tail", "strings"}:
        if any(k in low for k in ("passwd", "shadow", ".env", "config", ".cnf", "id_", "credentials", "history", "key")):
            return "credential"
        if any(k in low for k in (".sql", ".csv", "backup", "dump")):
            return "collection"
        return "discovery"
    if first in {"wget", "curl", "tftp", "scp", "chmod", "crontab", "useradd", "adduser", "nohup"} or "authorized_keys" in low:
        return "persistence"
    if first in {"mysql", "mysqldump", "tar", "zip", "gzip", "psql"}:
        return "collection"
    return "other"


def tool_of(user_agent) -> str | None:
    low = str(user_agent or "").lower()
    for needle, name in TOOL_HINTS:
        if needle in low:
            return name
    return None


def _stamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def events(alerts=(), decisions=(), decoy=(), cowrie=()) -> list:
    """Dashboard rows (already parsed by the stores) -> one list of small, uniform events."""
    out = []
    for a in alerts:
        out.append({"ts": a.get("timestamp"), "ip": a.get("src_ip"), "source": "suricata",
                    "stage": stage_for_alert(a.get("signature") or "", a.get("category") or ""),
                    "what": a.get("signature"), "target": a.get("http_url"), "sid": a.get("signature_id"),
                    "tool": tool_of(a.get("http_user_agent"))})
    for d in decisions:
        action = str(d.get("action") or "")
        out.append({"ts": d.get("start_time") or d.get("timestamp"), "ip": d.get("source_ip"),
                    "source": "decision_engine", "stage": "exploit" if action.startswith("redirect") else "discovery",
                    "what": action, "target": None, "score": d.get("risk_score"), "redirect": action.startswith("redirect")})
    for e in decoy:
        by = sorted({c.get("by") for c in e.get("clue_choices") or [] if c.get("by")} |
                    ({e["clue_by"]} if e.get("clue_by") else set()))
        reached = bool(e.get("node_id")) and int(e.get("status") or 200) in (200, 302)
        out.append({"ts": e.get("timestamp"), "ip": e.get("source_ip"),
                    "source": "shell_decoy" if e.get("event") == "rabbit_hole.shell" else "web_decoy",
                    "stage": stage_for_decoy(e.get("category"), e.get("action")) if reached else "recon",
                    "what": e.get("action"), "target": e.get("path") or e.get("command"),
                    "node": e.get("node_id") if reached else None, "depth": e.get("depth") if reached else None,
                    "followed": bool(e.get("followed_clue")), "clue_by": by, "session": e.get("session_id"),
                    "tool": tool_of(e.get("user_agent")), "knobs": e.get("knobs")})
    for c in cowrie:
        eid = str(c.get("eventid") or "")
        if eid == "cowrie.command.input":
            stage, target = stage_for_command(c.get("input") or ""), (c.get("input") or "")[:200]
        elif eid.startswith("cowrie.login"):
            stage, target = "credential", c.get("username")
        elif eid == "cowrie.session.file_download":
            stage, target = "persistence", c.get("url")
        else:
            continue
        out.append({"ts": c.get("timestamp"), "ip": c.get("source_ip") or c.get("src_ip"), "source": "cowrie",
                    "stage": stage, "what": eid, "target": target, "session": c.get("session_id") or c.get("session")})
    out = [e for e in out if e["ip"] and _stamp(e["ts"])]
    out.sort(key=lambda e: _stamp(e["ts"]))
    return out


def _dwell(items: list, idle_seconds: int) -> float:
    """Time inside the decoys, idle gaps longer than idle_seconds not counted (TRAP §1.3.3)."""
    times = [_stamp(e["ts"]) for e in items if e["source"] in {"web_decoy", "shell_decoy", "cowrie"}]
    total = 0.0
    for before, after in zip(times, times[1:]):
        gap = (after - before).total_seconds()
        if gap <= idle_seconds:
            total += gap
    return total


def build(alerts=(), decisions=(), decoy=(), cowrie=(), window: str = "24h", now: datetime | None = None,
          idle_seconds: int = 300, ip: str | None = None, limit: int = 200) -> dict:
    now = now or datetime.now(timezone.utc)
    spans = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7),
             "30d": timedelta(days=30), "all": None}
    if window not in spans:
        raise ValueError("invalid window")
    items = events(alerts, decisions, decoy, cowrie)
    if spans[window] is not None:
        cutoff = now - spans[window]
        items = [e for e in items if _stamp(e["ts"]) >= cutoff]
    by_ip = defaultdict(list)
    for e in items:
        by_ip[e["ip"]].append(e)

    attackers = []
    for address, rows in by_ip.items():
        stages, seen = Counter(e["stage"] for e in rows), []
        for e in rows:
            if e["stage"] not in seen and e["stage"] != "other":
                seen.append(e["stage"])
        decoy_rows = [e for e in rows if e["source"] in {"web_decoy", "shell_decoy"} and e.get("node")]
        clue_by = Counter(b for e in rows for b in e.get("clue_by") or [])
        attackers.append({
            "ip": address, "first": rows[0]["ts"], "last": rows[-1]["ts"], "events": len(rows),
            "path": seen, "stages": dict(stages),
            "tools": sorted({e["tool"] for e in rows if e.get("tool")}),
            "redirected": any(e.get("redirect") for e in rows),
            "in_decoy": bool(decoy_rows) or any(e["source"] == "cowrie" for e in rows),
            "decoy_hits": len(decoy_rows), "followed": sum(1 for e in decoy_rows if e["followed"]),
            "max_depth": max((e["depth"] or 0 for e in decoy_rows), default=0),
            "reached_credential": any(e["stage"] == "credential" and e["source"] != "suricata" for e in rows),
            "reached_data": any(e["stage"] == "collection" for e in rows),
            "clue_by": dict(clue_by), "jev": clue_by.get("jev", 0) > 0,
            "max_score": max((float(e["score"]) for e in rows if e.get("score") is not None), default=None),
            "dwell_seconds": round(_dwell(rows, idle_seconds), 1),
        })
    attackers.sort(key=lambda a: _stamp(a["last"]), reverse=True)

    n = len(attackers)
    funnel = [
        ("seen", "พบความเคลื่อนไหวน่าสงสัย", n),
        ("redirected", "ถูกส่งเข้า Honeypot", sum(a["redirected"] or a["in_decoy"] for a in attackers)),
        ("in_decoy", "เปิดไฟล์ลวง / เข้า shell ลวง", sum(a["in_decoy"] for a in attackers)),
        ("followed3", "ตามเบาะแสลึก ≥ 3 ชั้น", sum(a["max_depth"] >= 3 for a in attackers)),
        ("loot", "ถึงรหัสผ่านหรือข้อมูล (ของลวง)", sum(a["reached_credential"] or a["reached_data"] for a in attackers)),
    ]
    trapped = [a for a in attackers if a["in_decoy"]]

    def group(rows):
        return {"attackers": len(rows),
                "median_depth": median([a["max_depth"] for a in rows]) if rows else None,
                "median_followed": median([a["followed"] for a in rows]) if rows else None,
                "median_dwell": median([a["dwell_seconds"] for a in rows]) if rows else None,
                "loot_rate": (sum(a["reached_credential"] or a["reached_data"] for a in rows) / len(rows)) if rows else None}

    decoy_attackers = [a for a in trapped if a["decoy_hits"]]
    result = {
        "window": window, "generated": now.isoformat(), "stage_labels": STAGE_TH,
        "summary": {"attackers": n, "trapped": len(trapped),
                    "median_dwell_seconds": median([a["dwell_seconds"] for a in trapped]) if trapped else None,
                    "loot_rate": (funnel[4][2] / len(trapped)) if trapped else None,
                    "jev_rate": (sum(a["jev"] for a in decoy_attackers) / len(decoy_attackers)) if decoy_attackers else None},
        "funnel": [{"id": i, "label": label, "count": count} for i, label, count in funnel],
        "stages": dict(Counter(e["stage"] for e in items)),
        "tools": dict(Counter(t for a in attackers for t in a["tools"]).most_common(12)),
        "jev_vs_fallback": {"jev": group([a for a in decoy_attackers if a["jev"]]),
                            "fallback": group([a for a in decoy_attackers if not a["jev"]])},
        "attackers": attackers[:limit], "total_attackers": n,
    }
    if ip:
        result["timeline"] = [{k: v for k, v in e.items() if k != "ip"} for e in by_ip.get(ip, [])][-500:]
    return result
