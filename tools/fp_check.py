#!/usr/bin/env python3
"""False-positive check for the 8,496 ET Open rules (Pro 1).

Two steps, run from a client machine that is NOT an attacker (its own IP):

  browse   send ordinary user traffic to the real website through the Defender:
           pages, search words that look like SQL/HTML (O'Reilly, "select size",
           "union", <b>), WordPress login with a wrong password, comments, REST
           reads, images. Writes the list of requests it sent.
           python3 tools/fp_check.py browse --url http://<defender> --rounds 3 --out fp/benign.jsonl

  report   read Suricata eve.json and the Decision Engine log (copied from the
           Defender) and count what the benign IP triggered: alerts per SID,
           highest risk score, any monitor/redirect. Markdown out.
           python3 tools/fp_check.py report --ip 10.31.7.72 --eve eve.json \
               --decisions decisions.jsonl --sent fp/benign.jsonl

A benign IP that reaches redirect = a false positive the committee will ask about.
Standard library only.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import random
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

BROWSER_UA = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
]

# (method, path, form body or None, why it is a useful benign case)
BENIGN = [
    ("GET", "/", None, "home page"),
    ("GET", "/?p=1", None, "post by id"),
    ("GET", "/?page_id=2", None, "page by id"),
    ("GET", "/?s=shipping+schedule", None, "plain search"),
    ("GET", "/?s=O%27Reilly+books", None, "apostrophe in search (SQLi-looking)"),
    ("GET", "/?s=select+size+for+shoes", None, "word 'select' in search"),
    ("GET", "/?s=union+of+two+sets", None, "word 'union' in search"),
    ("GET", "/?s=1%3D1+math", None, "1=1 in search"),
    ("GET", "/?s=%3Cb%3Ebold%3C%2Fb%3E", None, "html tag in search (XSS-looking)"),
    ("GET", "/?s=drop+shipping", None, "word 'drop' in search"),
    ("GET", "/?s=%E0%B8%AA%E0%B8%B4%E0%B8%99%E0%B8%84%E0%B9%89%E0%B8%B2", None, "Thai search"),
    ("GET", "/?post_type=product&orderby=price-desc", None, "shop sort"),
    ("GET", "/?add-to-cart=12", None, "WooCommerce add to cart"),
    ("GET", "/wp-json/", None, "REST index (themes call it)"),
    ("GET", "/wp-json/wp/v2/posts?per_page=5", None, "REST posts"),
    ("GET", "/feed/", None, "RSS"),
    ("GET", "/robots.txt", None, "robots (browsers/SEO bots fetch it)"),
    ("GET", "/favicon.ico", None, "favicon"),
    ("GET", "/sitemap.xml", None, "sitemap"),
    ("GET", "/wp-login.php", None, "login page"),
    ("POST", "/wp-login.php", "log=editor&pwd=wrong-password-1&wp-submit=Log+In", "one wrong password"),
    ("POST", "/wp-comments-post.php", "comment=Great+post%2C+thanks%21+I%27ll+share+it.&author=Somchai&email=somchai%40example.com&comment_post_ID=1",
     "comment with apostrophe"),
    ("POST", "/?wc-ajax=update_order_review", "security=abc123&payment_method=cod&country=TH", "checkout ajax"),
    ("GET", "/wp-content/uploads/2026/12/banner.jpg", None, "image"),
    ("GET", "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1", None, "script"),
    ("GET", "/does-not-exist-page", None, "normal 404"),
]


def browse(args) -> int:
    context = ssl.create_default_context()
    if args.insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
    base = args.url.rstrip("/")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    with args.out.open("a", encoding="utf-8") as out:
        for round_no in range(args.rounds):
            agent = BROWSER_UA[round_no % len(BROWSER_UA)]
            for method, path, form, why in BENIGN:
                data = form.encode() if form else None
                request = urllib.request.Request(base + path, data=data, method=method, headers={
                    "User-Agent": agent, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                    "Accept-Language": "th-TH,th;q=0.9,en;q=0.8",
                    **({"Content-Type": "application/x-www-form-urlencoded"} if data else {})})
                started = time.time()
                try:
                    with opener.open(request, timeout=10) as response:
                        status = response.status
                        response.read(200_000)
                except urllib.error.HTTPError as error:
                    status = error.code
                except (urllib.error.URLError, OSError) as error:
                    status = f"error: {error}"
                out.write(json.dumps({"time": started, "round": round_no, "method": method, "path": path,
                                      "why": why, "status": status}, ensure_ascii=False) + "\n")
                time.sleep(args.delay + rng.random() * args.delay)  # human pace
    print(f"sent {args.rounds * len(BENIGN)} benign requests -> {args.out}")
    return 0


def _rows(path: Path):
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                yield json.loads(line)
            except ValueError:
                continue


def report(args) -> int:
    sent = list(_rows(args.sent)) if args.sent else []
    start = min((r["time"] for r in sent), default=None)
    sids, names, samples = Counter(), {}, defaultdict(set)
    for row in _rows(args.eve):
        if row.get("event_type") != "alert":
            continue
        if args.ip not in (row.get("src_ip"), row.get("dest_ip"), (row.get("http") or {}).get("xff")):
            continue
        alert = row.get("alert") or {}
        sid = alert.get("signature_id")
        sids[sid] += 1
        names[sid] = (alert.get("signature"), alert.get("category"), alert.get("severity"),
                      ((alert.get("metadata") or {}).get("signature_severity") or ["-"])[0])
        url = (row.get("http") or {}).get("url")
        if url and len(samples[sid]) < 3:
            samples[sid].add(url[:80])
    actions, top = Counter(), 0.0
    for row in _rows(args.decisions) if args.decisions else ():
        if row.get("source_ip") == args.ip:
            actions[row.get("action")] += 1
            top = max(top, float(row.get("risk_score") or 0))
    total = len(sent)
    print(f"# False positive check: {args.ip}\n")
    print(f"- benign requests sent: {total}" + (f" (from {time.strftime('%Y-%m-%d %H:%M', time.localtime(start))})" if start else ""))
    print(f"- alerts: {sum(sids.values())} from {len(sids)} SIDs")
    print(f"- Decision Engine: {dict(actions) or 'no decisions'}; highest risk score {top:g}")
    verdict = "FAIL: benign traffic was redirected" if actions.get("redirect_web") else \
        ("WARN: reached monitor" if actions.get("monitor") else "PASS: never above allow")
    print(f"- verdict: **{verdict}**\n")
    if sids:
        print("| SID | alerts | rule | category | priority | ET severity | sample URL |")
        print("|---|---|---|---|---|---|---|")
        for sid, count in sids.most_common():
            name, cat, prio, sev = names[sid]
            print(f"| {sid} | {count} | {name} | {cat} | {prio} | {sev} | {', '.join(sorted(samples[sid]))} |")
        print("\nEach SID above fired on ordinary traffic: check it, then tune (threshold/suppress) or disable it "
              "in the Dashboard rule page, and re-run this check.")
    return 1 if actions.get("redirect_web") else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("browse")
    b.add_argument("--url", required=True)
    b.add_argument("--rounds", type=int, default=3)
    b.add_argument("--delay", type=float, default=1.0)
    b.add_argument("--seed", type=int, default=7)
    b.add_argument("--insecure", action="store_true")
    b.add_argument("--out", type=Path, required=True)
    r = sub.add_parser("report")
    r.add_argument("--ip", required=True, help="the benign client's address as the Defender sees it")
    r.add_argument("--eve", type=Path, required=True)
    r.add_argument("--decisions", type=Path)
    r.add_argument("--sent", type=Path)
    args = parser.parse_args(argv)
    return browse(args) if args.cmd == "browse" else report(args)


if __name__ == "__main__":
    raise SystemExit(main())
