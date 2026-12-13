#!/usr/bin/env python3
"""What each demo tool caused, from the Defender's own logs.

    sudo python3 tools/demo_report.py --timeline demo-timeline.jsonl --ip <kali-ip> \
        [--eve /var/log/suricata/eve.json] [--decisions /var/log/adaptive-defender/decisions.jsonl] \
        [--web /var/log/trap/honeypot/rabbit-hole-web.jsonl] > demo-report.md

The timeline comes from tools/demo_rehearsal.sh on Kali (start/end per tool).
Each alert and decision is credited to the tool whose window holds it (plus a
grace period for log delay). Output: one markdown table that replaces the
"expected" columns in docs/demo-tools-pro1.md. Standard library only.
"""
from __future__ import annotations

import argparse
from collections import Counter, OrderedDict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path


def stamp(value):
    if not value:
        return None
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def rows(path):
    if not path or not Path(path).exists():
        return
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                yield json.loads(line)
            except ValueError:
                continue


def windows(timeline, grace):
    tools = OrderedDict()
    for r in rows(timeline):
        t = tools.setdefault(r["tool"], {"cmd": r.get("cmd"), "start": None, "end": None, "skipped": False})
        if r["event"] == "start":
            t["start"] = stamp(r["time"])
        elif r["event"] == "end":
            t["end"] = stamp(r["time"]) + grace
        elif r["event"] == "skipped":
            t["skipped"] = True
    return tools


def owner(tools, when):
    for name, t in tools.items():
        if t["start"] and t["end"] and t["start"] <= when <= t["end"]:
            return name
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--timeline", required=True)
    ap.add_argument("--ip", required=True, help="Kali's address as the Defender sees it")
    ap.add_argument("--eve", default="/var/log/suricata/eve.json")
    ap.add_argument("--decisions", default="/var/log/adaptive-defender/decisions.jsonl")
    ap.add_argument("--web", default="/var/log/trap/honeypot/rabbit-hole-web.jsonl")
    ap.add_argument("--grace", type=int, default=10, help="seconds after a tool ends still credited to it")
    args = ap.parse_args(argv)
    tools = windows(args.timeline, timedelta(seconds=args.grace))
    info = {name: {"sids": Counter(), "names": {}, "actions": Counter(), "score": None, "decoys": Counter(),
                   "requests_hp": 0} for name in tools}
    for r in rows(args.eve):
        if r.get("event_type") != "alert" or args.ip not in (r.get("src_ip"), r.get("dest_ip")):
            continue
        name = owner(tools, stamp(r.get("timestamp")))
        if name:
            a = r.get("alert") or {}
            info[name]["sids"][a.get("signature_id")] += 1
            info[name]["names"][a.get("signature_id")] = a.get("signature")
    for r in rows(args.decisions):
        if r.get("source_ip") != args.ip:
            continue
        name = owner(tools, stamp(r.get("start_time")))
        if name:
            info[name]["actions"][r.get("action")] += 1
            info[name]["score"] = max(info[name]["score"] or 0, float(r.get("risk_score") or 0))
    for r in rows(args.web):
        if r.get("source_ip") != args.ip or r.get("event") != "rabbit_hole.web":
            continue
        name = owner(tools, stamp(r.get("timestamp")))
        if name:
            info[name]["requests_hp"] += 1
            if r.get("node_id") and int(r.get("status") or 0) in (200, 302):
                info[name]["decoys"][r["node_id"]] += 1
    print(f"# Demo rehearsal — {args.ip}\n")
    print("| ทูล | SID ที่เกิดจริง | คะแนนสูงสุด | การตัดสินใจ | คำขอที่ถึง Honeypot | ไฟล์ลวงที่เปิด |")
    print("|---|---|---|---|---|---|")
    for name, t in tools.items():
        i = info[name]
        if t["skipped"]:
            print(f"| {name} | (ไม่ได้รัน: ไม่มีทูลบนเครื่อง) | | | | |")
            continue
        sids = ", ".join(f"{s} ×{c}" for s, c in i["sids"].most_common(4)) or "ไม่มี"
        acts = ", ".join(f"{a} ×{c}" for a, c in i["actions"].most_common()) or "-"
        decoys = ", ".join(n for n, _ in i["decoys"].most_common(4)) or "-"
        score = "-" if i["score"] is None else f"{i['score']:g}"
        print(f"| {name} | {sids} | {score} | {acts} | {i['requests_hp']} | {decoys} |")
    print("\nชื่อกฎ:")
    seen = {}
    for i in info.values():
        seen.update(i["names"])
    for sid, name in sorted(seen.items(), key=lambda x: str(x[0])):
        print(f"- {sid}: {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
