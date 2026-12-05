#!/usr/bin/env python3
"""Copy the real server's visible fingerprint so the honeypot can match it.

Run on the Defender, which can reach the real server:

    sudo python3 tools/capture_real_fingerprint.py --real http://10.10.10.3:8080 \
        --out /etc/trap/nginx-errors

It fetches the real server over HTTP and writes the error pages the Defender
serves for every backend (so a 404/403/500 from the honeypot is byte-identical
to the real site), then prints the Server header value to pin in Nginx.

What it writes to --out:
    404.html   the real server's 404 body (requested with a random path)
    403.html   the real 403 body if one can be triggered, else the 404 body
               re-titled 403 (best effort; drop a real capture in if you have one)
    500.html   likewise for 500
    fingerprint.json   Server header, status codes and sizes, for the record

It only GETs pages the real server already serves; it changes nothing there.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import urllib.request

STATUS_TEXT = {403: ("403", "Forbidden", "ต้องห้าม"), 404: ("404", "Not found", "ไม่พบหน้า"),
               500: ("500", "Server error", "เกิดข้อผิดพลาด")}


def fetch(url: str, timeout: float = 10.0) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def synthesize(body: bytes, want: int, have: int) -> bytes:
    """Turn a captured page for one status into one for another, best effort."""
    text = body.decode("utf-8", "replace")
    for a, b in zip(STATUS_TEXT[have], STATUS_TEXT[want]):
        text = re.sub(re.escape(a), b, text, flags=re.IGNORECASE)
    return text.encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--real", default="http://10.10.10.3:8080", help="real server base URL")
    parser.add_argument("--out", type=Path, default=Path("/etc/trap/nginx-errors"))
    parser.add_argument("--forbidden-path", default="/.git/", help="a path the real server answers 403 on, if any")
    args = parser.parse_args()
    base = args.real.rstrip("/")

    home_status, home_headers, _ = fetch(base + "/")
    server = home_headers.get("Server", "")
    captured = {}
    status_404, _, body_404 = fetch(f"{base}/trap-missing-{__import__('time').time_ns()}")
    if status_404 == 404 and body_404:
        captured[404] = body_404
    status_403, _, body_403 = fetch(base + args.forbidden_path)
    if status_403 == 403 and body_403:
        captured[403] = body_403

    if 404 not in captured:
        print("warning: the real server did not return a 404 body; writing a minimal page", file=sys.stderr)
        captured[404] = (b"<!doctype html><html><head><title>Not found</title></head>"
                         b"<body><h1>Not found</h1></body></html>")
    args.out.mkdir(parents=True, exist_ok=True)
    written = {}
    for status in (403, 404, 500):
        body = captured.get(status)
        if body is None:
            source = 403 if 403 in captured else 404
            body = synthesize(captured[source], status, source)
        (args.out / f"{status}.html").write_bytes(body)
        written[status] = len(body)

    fingerprint = {"real": base, "server_header": server, "home_status": home_status,
                   "captured_statuses": sorted(captured), "written_bytes": written}
    (args.out / "fingerprint.json").write_text(json.dumps(fingerprint, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(fingerprint, indent=1))
    print(f"\nWrote {args.out}/{{403,404,500}}.html")
    if server:
        print(f'\nTo match the Server header exactly, install the headers-more module and add to\n'
              f'defender/nginx/adaptive-honeypot.conf.template (section 5):\n'
              f'    more_set_headers "Server: {server}";')
    return 0


if __name__ == "__main__":
    sys.exit(main())
