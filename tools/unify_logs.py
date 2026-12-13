#!/usr/bin/env python3
"""Merge TRAP's separate JSONL logs into one unified event stream (trap.event.v1).

Design: docs/unified-log-design.md. Prototype for Pro 1: reads the logs that
already exist, writes one JSONL (and optionally a SQLite file) with the same
fields for every source, plus an attack "stage" so the UI can show how an
attacker moves: recon -> discovery -> exploit -> credential -> collection.

    python3 tools/unify_logs.py --eve eve.json --decisions decisions.jsonl \
        --web web.jsonl --cowrie cowrie.json --shell trap-rabbit-shell.jsonl \
        --plan rabbit-hole-plan.jsonl --out unified.jsonl --sqlite trap.db

Every input is optional. Attacker addresses become pseudonyms A-xxxxxx (keyed
hash) unless --keep-ip is given. Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import sys

SCHEMA = "trap.event.v1"
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# One stage model for the Dashboard and this tool.
from defender.behavior import STAGES, stage_for_alert, stage_for_command, stage_for_decoy  # noqa: E402,F401


class Pseudonym:
    def __init__(self, secret: bytes, keep: bool):
        self.secret, self.keep = secret, keep

    def __call__(self, ip):
        if not ip:
            return None
        if self.keep:
            return str(ip)
        return "A-" + hmac.new(self.secret, str(ip).encode(), hashlib.sha256).hexdigest()[:6]


def _rows(path: Path | None):
    if not path:
        return
    with Path(path).open(encoding="utf-8", errors="replace") as handle:
        for n, line in enumerate(handle, 1):
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                yield n, row


def _event(ts, source, attacker, **fields) -> dict:
    base = {"schema": SCHEMA, "ts": ts, "source": source, "attacker": attacker, "session": None,
            "protocol": None, "stage": "other", "action": None, "target": None, "category": None,
            "status": None, "detection": None, "risk": None, "decoy": None, "jev": None, "raw": None}
    base.update(fields)
    return base


def from_eve(path, pid):
    for n, row in _rows(path):
        if row.get("event_type") != "alert":
            continue
        alert = row.get("alert") or {}
        http = row.get("http") or {}
        meta = alert.get("metadata") or {}
        yield _event(row.get("timestamp"), "suricata", pid(row.get("src_ip")),
                     protocol=row.get("app_proto") or row.get("proto"),
                     stage=stage_for_alert(alert.get("signature") or "", alert.get("category") or ""),
                     action="alert", target=http.get("url"),
                     detection={"sid": alert.get("signature_id"), "signature": alert.get("signature"),
                                "priority": alert.get("severity"),
                                "et_severity": (meta.get("signature_severity") or [None])[0]},
                     raw={"file": Path(path).name, "line": n})


def from_decisions(path, pid):
    for n, row in _rows(path):
        action = row.get("action")
        yield _event(row.get("start_time"), "decision_engine", pid(row.get("source_ip")),
                     protocol=row.get("protocol"),
                     stage="exploit" if str(action).startswith("redirect") else "discovery",
                     action=action, risk={"score": row.get("risk_score"), "reason": row.get("reason"),
                                          "sid": row.get("signature_id"), "would": row.get("would_action")},
                     raw={"file": Path(path).name, "line": n})


def from_web(path, pid):
    for n, row in _rows(path):
        if row.get("event") != "rabbit_hole.web":
            continue
        decoy = None
        if row.get("node_id"):
            decoy = {"node": row.get("node_id"), "depth": row.get("depth"),
                     "followed_clue": bool(row.get("followed_clue")), "clue_from": row.get("clue_from")}
        jev = None
        if row.get("clue_choices") or row.get("knobs"):
            jev = {"clue_by": sorted({c.get("by") for c in row.get("clue_choices") or [] if c.get("by")}),
                   "knobs": row.get("knobs"), "knobs_by": row.get("knobs_by")}
        yield _event(row.get("timestamp"), "web_decoy", pid(row.get("source_ip")), session=row.get("session_id"),
                     protocol=row.get("protocol"), stage=stage_for_decoy(row.get("category"), row.get("action")),
                     action=row.get("action"), target=row.get("path"), category=row.get("category"),
                     status=row.get("status"), decoy=decoy, jev=jev, raw={"file": Path(path).name, "line": n})


def from_cowrie(path, pid):
    for n, row in _rows(path):
        eid = str(row.get("eventid") or "")
        if not eid.startswith("cowrie."):
            continue
        command = row.get("input") or ""
        if eid == "cowrie.command.input":
            stage, target = stage_for_command(command), command[:200]
        elif eid.startswith("cowrie.login"):
            stage, target = "credential", row.get("username")
        elif eid == "cowrie.session.file_download":
            stage, target = "persistence", row.get("url")
        else:
            stage, target = "recon", None
        yield _event(row.get("timestamp"), "cowrie", pid(row.get("src_ip")), session=row.get("session"),
                     protocol=row.get("protocol") or "ssh", stage=stage, action=eid, target=target,
                     raw={"file": Path(path).name, "line": n})


def from_shell(path, pid):
    for n, row in _rows(path):
        if row.get("event") != "rabbit_hole.shell":
            continue
        yield _event(row.get("timestamp"), "shell_decoy", pid(row.get("source_ip")), session=row.get("session_id"),
                     protocol=row.get("protocol") or "ssh", stage=stage_for_decoy(row.get("category"), row.get("action")),
                     action=row.get("action"), target=row.get("path"), category=row.get("category"),
                     decoy={"node": row.get("node_id"), "depth": row.get("depth"),
                            "followed_clue": bool(row.get("followed_clue"))},
                     raw={"file": Path(path).name, "line": n})


def from_plan(path, pid):
    for n, row in _rows(path):
        if row.get("event") != "rabbit_hole.plan":
            continue
        yield _event(row.get("timestamp"), "jev_planner", pid(row.get("source_ip")), action="plan",
                     jev={"goal": row.get("goal"), "goal_confidence": row.get("goal_confidence"),
                          "decided": row.get("decided"), "knobs": row.get("knobs"), "low": len(row.get("low") or []),
                          "error": row.get("error"), "latency_ms": row.get("latency_ms")},
                     raw={"file": Path(path).name, "line": n})


DDL = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, ts TEXT, source TEXT, attacker TEXT, session TEXT, protocol TEXT,
  stage TEXT, action TEXT, target TEXT, category TEXT, status INTEGER,
  sid INTEGER, risk_score REAL, decoy_node TEXT, decoy_depth INTEGER, followed_clue INTEGER,
  jev TEXT, raw_file TEXT, raw_line INTEGER);
CREATE INDEX IF NOT EXISTS events_attacker_ts ON events(attacker, ts);
CREATE INDEX IF NOT EXISTS events_stage ON events(stage);
CREATE VIEW IF NOT EXISTS attacker_summary AS
  SELECT attacker, MIN(ts) AS first_seen, MAX(ts) AS last_seen, COUNT(*) AS events,
         SUM(source IN ('web_decoy','shell_decoy')) AS decoy_events,
         SUM(followed_clue) AS followed_clues, MAX(decoy_depth) AS max_depth,
         MAX(risk_score) AS max_risk,
         GROUP_CONCAT(DISTINCT stage) AS stages
  FROM events WHERE attacker IS NOT NULL GROUP BY attacker;
"""


def write_sqlite(events: list, path: Path) -> None:
    db = sqlite3.connect(path)
    db.executescript(DDL)
    db.executemany(
        "INSERT INTO events (ts, source, attacker, session, protocol, stage, action, target, category, status, sid,"
        " risk_score, decoy_node, decoy_depth, followed_clue, jev, raw_file, raw_line)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(e["ts"], e["source"], e["attacker"], e["session"], e["protocol"], e["stage"], e["action"],
          (str(e["target"])[:500] if e["target"] is not None else None), e["category"],
          e["status"] if isinstance(e["status"], int) else None,
          (e["detection"] or {}).get("sid") or (e["risk"] or {}).get("sid"), (e["risk"] or {}).get("score"),
          (e["decoy"] or {}).get("node"), (e["decoy"] or {}).get("depth"),
          int(bool((e["decoy"] or {}).get("followed_clue"))),
          json.dumps(e["jev"], ensure_ascii=False) if e["jev"] else None,
          (e["raw"] or {}).get("file"), (e["raw"] or {}).get("line")) for e in events])
    db.commit()
    db.close()


def unify(args) -> list:
    secret = args.secret.encode() if args.secret else hashlib.sha256(b"trap-unify-default").digest()
    pid = Pseudonym(secret, args.keep_ip)
    events = []
    for reader, path in ((from_eve, args.eve), (from_decisions, args.decisions), (from_web, args.web),
                         (from_cowrie, args.cowrie), (from_shell, args.shell), (from_plan, args.plan)):
        if path:
            events.extend(reader(path, pid))
    events.sort(key=lambda e: str(e["ts"] or ""))
    return events


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("eve", "decisions", "web", "cowrie", "shell", "plan"):
        parser.add_argument(f"--{name}", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sqlite", type=Path)
    parser.add_argument("--keep-ip", action="store_true", help="keep real addresses (lab only)")
    parser.add_argument("--secret", help="key for pseudonyms (use the same one to compare runs)")
    args = parser.parse_args(argv)
    events = unify(args)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as out:
        for event in events:
            out.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
    if args.sqlite:
        write_sqlite(events, args.sqlite)
    print(f"{len(events)} events -> {args.out}" + (f" and {args.sqlite}" if args.sqlite else ""), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
