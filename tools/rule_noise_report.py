#!/usr/bin/env python3
"""Find ET rules that look like false positives in your own traffic.

    python3 tools/rule_noise_report.py --eve /var/log/suricata/eve.json \
        --decisions /var/log/adaptive-defender/decisions.jsonl --out evidence/rule-noise

Run it after some days in learning mode (Dashboard -> policy -> learning mode):
decisions then carry ``would_action`` for every redirect that was held back.

A rule is listed as a likely false positive when it fires for many different
sources and most of those sources never triggered any other rule (real attacks
usually trip several rules; a noisy rule trips alone on ordinary clients).
The report suggests SIDs for ``scan_only_signatures`` (alert and score, never
redirect on their own) and lists the addresses that would have been redirected.
It changes nothing by itself.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from defender.decision_engine.adaptive_defender.models import Event  # noqa: E402

LOW_SIGNAL = ("ET INFO", "ET POLICY", "ET HUNTING", "ET USER_AGENTS", "GPL INFO")


def read_jsonl(paths):
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue
        except OSError as exc:
            print(f"skip {path}: {exc}", file=sys.stderr)


def analyse(alerts, decisions, min_sources: int = 5, lone_share: float = 0.7) -> dict:
    by_sid = defaultdict(lambda: {"alerts": 0, "sources": set(), "msg": "", "severity": None})
    sids_of_source = defaultdict(set)
    for raw in alerts:
        if raw.get("event_type") != "alert":
            continue
        try:
            event = Event.from_eve(raw)
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
        entry = by_sid[event.signature_id]
        entry["alerts"] += 1
        entry["sources"].add(event.source_ip)
        entry["msg"] = event.signature
        entry["severity"] = event.signature_severity or event.severity
        sids_of_source[event.source_ip].add(event.signature_id)
    held = Counter()
    held_sources = defaultdict(set)
    for row in decisions:
        if row.get("would_action"):
            held[row.get("signature_id")] += 1
            held_sources[row.get("signature_id")].add(row.get("source_ip"))
    rows = []
    for sid, entry in by_sid.items():
        sources = entry["sources"]
        lone = sum(1 for s in sources if sids_of_source[s] == {sid})
        share = lone / len(sources) if sources else 0.0
        suspect = len(sources) >= min_sources and share >= lone_share
        rows.append({"sid": sid, "msg": entry["msg"], "signature_severity": entry["severity"],
                     "alerts": entry["alerts"], "sources": len(sources), "lone_sources": lone,
                     "lone_share": round(share, 3), "held_redirects": held.get(sid, 0),
                     "low_signal_category": entry["msg"].startswith(LOW_SIGNAL), "likely_false_positive": suspect})
    rows.sort(key=lambda r: (not r["likely_false_positive"], -r["sources"], -r["alerts"]))
    return {"rules": rows,
            "suggested_scan_only_signatures": sorted(r["sid"] for r in rows if r["likely_false_positive"]),
            "held_redirect_sources": {str(k): sorted(v) for k, v in held_sources.items() if k is not None}}


def markdown(report: dict, top: int = 40) -> str:
    lines = ["# Rule noise report", "",
             "Likely false positives fire for many sources that trip no other rule.", "",
             "| SID | rule | severity | alerts | sources | alone | held redirects | likely FP |",
             "|---:|---|---|---:|---:|---:|---:|---|"]
    for row in report["rules"][:top]:
        lines.append(f"| {row['sid']} | {row['msg'][:70]} | {row['signature_severity']} | {row['alerts']} | "
                     f"{row['sources']} | {row['lone_share']:.0%} | {row['held_redirects']} | "
                     f"{'yes' if row['likely_false_positive'] else ''} |")
    lines += ["", "Suggested `scan_only_signatures` (alert only, never redirect on their own):", "",
              "```json", json.dumps(report["suggested_scan_only_signatures"]), "```", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--eve", action="append", required=True)
    parser.add_argument("--decisions", action="append", default=[])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--min-sources", type=int, default=5)
    parser.add_argument("--lone-share", type=float, default=0.7)
    args = parser.parse_args()
    report = analyse(read_jsonl(args.eve), read_jsonl(args.decisions), args.min_sources, args.lone_share)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "rule-noise.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    (args.out / "rule-noise.md").write_text(markdown(report), encoding="utf-8")
    print(f"{len(report['rules'])} rules, {len(report['suggested_scan_only_signatures'])} likely false positives "
          f"-> {args.out}/rule-noise.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
