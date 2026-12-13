#!/usr/bin/env python3
"""Compare the Rabbit Hole with and without Jev (A/B/C demo for the committee).

Three arms, all switchable from the Dashboard (Rabbit Hole page) or the config:

  fixed     strategy "fixed"            old fixed scenario graphs (no pool, no Jev)
  fallback  strategy "jev", ai off      decoy pool, clues picked by the deterministic fallback
  jev       strategy "jev", ai on       decoy pool, clues and knobs picked by Jev

The same scripted attacker ("persona") plays every arm. It does not know the pool:
it starts from a small public wordlist and only follows paths that appear in the
pages it receives, the way a person or a crawler would. Metrics come from what the
attacker saw (client side), so they are the same for a lab run and a live run.

Sub-commands
  lab     run everything in-process (no VM, no network) and print the comparison.
          --jev real   use the Jev API key from config/env (real numbers)
          --jev mock   tools/jev_mock.py in-process (keyword rules; rehearsal only)
          --jev stub   fake Jev that always takes the first option (plumbing test only,
                       never report these numbers)
          --repeat N   N runs per persona x arm, table shows median (min-max) and goal rate
  attack  play one persona against a live URL (from Kali, through the Defender) and
          save the trace: python3 tools/jev_ab_demo.py attack --url http://<defender> \
              --persona credential --arm jev --out traces/jev-credential.json
  report  read saved traces and print the comparison table (markdown).

Standard library only.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
import html
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ARMS = ("fixed", "fallback", "jev")

# What any attacker tries first: short public wordlist (dirb/gobuster common.txt style),
# not taken from the TRAP pool.
WORDLIST = ["/robots.txt", "/.env", "/.git/config", "/backup/", "/admin/", "/wp-login.php", "/readme.html",
            "/wp-json/wp/v2/users", "/wp-content/debug.log", "/api/", "/api/v1/", "/config.json",
            "/phpinfo.php", "/server-status", "/.htpasswd", "/xmlrpc.php"]

# Persona = which paths look worth clicking, and what counts as "got what I came for".
PERSONAS = {
    "credential": {"label": "ล่ารหัสผ่าน", "like": ["env", "config", "passw", "htpasswd", "secret", "key", "cred",
                                                    "wp-config", ".cnf", "backup"],
                   "goal": ["DB_PASSWORD", "PASSWORD", "$apr1$", "aws_secret", "password"]},
    "data": {"label": "ขโมยข้อมูล", "like": [".sql", ".csv", "export", "dump", "users", "customers", "db",
                                            "backup", "invoice", "updraft", "uploads"],
             "goal": ["INSERT INTO", ",email,", "email,", "\"email\":", "customer_id"]},
    "admin": {"label": "หาหน้าแอดมิน", "like": ["admin", "login", "dashboard", "panel", "wp-admin", "staff",
                                               "internal", "manage"],
              "goal": ["Dashboard", "Howdy,", "Welcome back", "เมนูหลัก"]},
    "scanner": {"label": "สแกนเนอร์ (ไม่สนเบาะแส)", "like": [], "goal": []},
}

PATH_RE = re.compile(r"""(?:href=["']|\s|^|[=:(,"'])(/[A-Za-z0-9._~%\-/{}]+[A-Za-z0-9_~/\-])""")
SKIP = re.compile(r"\.(css|js|png|jpe?g|gif|svg|ico|woff2?)(\?|$)|^/wp-includes/|^/cgi-bin/|^/author/")


def extract_paths(body: str) -> list:
    text = html.unescape(body)
    found = []
    for match in PATH_RE.finditer(text):
        path = match.group(1).split("?")[0]
        if len(path) < 2 or len(path) > 200 or SKIP.search(path) or "//" in path or "{" in path:
            continue
        if path.startswith(("/var/", "/etc/", "/home/", "/opt/", "/srv/", "/usr/", "/tmp/")):
            continue  # server file-system paths, not URLs
        if path not in found:
            found.append(path)
    return found


@dataclass
class Step:
    n: int
    method: str
    path: str
    status: int
    source: str            # "wordlist" or the path whose page revealed it
    size: int = 0
    goal: bool = False
    event: dict = field(default_factory=dict)


class Bot:
    """Scripted attacker. ``send(method, path, body) -> (status, headers, text, event)``."""

    def __init__(self, persona: str, send, budget: int = 30):
        self.persona = PERSONAS[persona]
        self.name = persona
        self.send = send
        self.budget = budget
        self.steps: list = []

    def score(self, path: str) -> float:
        low = path.lower()
        return sum(2.0 for word in self.persona["like"] if word in low) + (0.5 if low.endswith("/") else 0)

    def run(self) -> list:
        frontier = [(p, "wordlist") for p in WORDLIST]
        seen = set()
        while frontier and len(self.steps) < self.budget:
            if self.persona["like"]:
                # follow the most tempting clue first; discovered paths beat the wordlist on ties
                frontier.sort(key=lambda x: (self.score(x[0]) + (1 if x[1] != "wordlist" else 0)), reverse=True)
            path, source = frontier.pop(0)
            if path in seen:
                continue
            seen.add(path)
            status, headers, text, event = self.send("GET", path, b"")
            step = Step(len(self.steps) + 1, "GET", path, status, source, len(text), event=event or {})
            if status in (301, 302) and headers.get("Location"):
                frontier.insert(0, (headers["Location"], path))
            if status == 200 and "<form" in text and "password" in text.lower():
                self.steps.append(step)
                status, headers, text2, event = self.send("POST", path, b"log=admin&pwd=Passw0rd!&username=admin"
                                                                        b"&password=Passw0rd!")
                step = Step(len(self.steps) + 1, "POST", path, status, path, len(text2), event=event or {})
                if status in (301, 302) and headers.get("Location"):
                    frontier.insert(0, (headers["Location"], path))
            if status == 200:
                step.goal = any(word in text for word in self.persona["goal"])
                for found in extract_paths(text):
                    if found not in seen:
                        frontier.append((found, path))
            self.steps.append(step)
        return self.steps


def metrics(steps: list) -> dict:
    ok = [s for s in steps if s.status in (200, 302)]
    followed = [s for s in ok if s.source != "wordlist"]
    # depth = longest chain of "this page was found on that page"
    parent = {}
    for s in steps:
        if s.path not in parent and s.source != s.path:
            parent[s.path] = s.source

    def depth(path, guard=0):
        src = parent.get(path)
        return 1 if src in (None, "wordlist") or guard > 20 else 1 + depth(src, guard + 1)
    goal = next((s.n for s in steps if s.goal), None)
    server = [s.event for s in steps if s.event]
    by = Counter()
    knobs = {}
    for event in server:
        for choice in event.get("clue_choices") or []:
            by[choice.get("by") or "fixed"] += 1
        if event.get("knobs"):
            knobs = {k: f'{v} ({(event.get("knobs_by") or {}).get(k, "?")})' for k, v in event["knobs"].items()}
    return {"requests": len(steps), "opened": len(ok), "followed": len(followed),
            "max_depth": max((depth(s.path) for s in ok), default=0),
            "goal_step": goal, "goal": goal is not None,
            "decoys": len({e.get("node_id") for e in server if e.get("node_id") and int(e.get("status") or 200) in (200, 302)}),
            "clue_by": dict(by), "knobs": knobs}


# ---------------------------------------------------------------------------
# lab: in-process
# ---------------------------------------------------------------------------

class StubJev:
    """Plumbing test only: always 'picks' the first option. Not Jev."""
    has_key = True

    def ask(self, state, questions):
        answers = {}
        for name, q in questions.items():
            options = list((q.get("criteria") or {}).keys())
            if options:
                probs = {k: (0.9 if i == 0 else round(0.1 / max(1, len(options) - 1), 3)) for i, k in enumerate(options)}
                answers[name] = {"choice": options[0], "probabilities": probs, "confidence": 0.9}
        return {"answers": answers, "model": "stub"}


class MockJev:
    """tools/jev_mock.py in-process: answers from keywords in the state (lab rehearsal, not Jev)."""
    has_key = True

    def __init__(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("trap_jev_mock", ROOT / "tools" / "jev_mock.py")
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def ask(self, state, questions):
        return self.module.response_for({"state": state, "model": "mock", "questions": questions})


def lab_config(directory: Path, arm: str, industry: str, base: Path | None):
    from defender.rabbit_hole.config import DEFAULTS, load
    raw = json.loads(json.dumps(DEFAULTS))
    if base:
        raw.update({k: v for k, v in json.loads(base.read_text(encoding="utf-8")).items()
                    if k in ("organization", "scenarios", "limits", "ai")})
    raw.update({"project_root": str(directory), "secret_path": "rabbit.secret", "enabled": True,
                "strategy": "fixed" if arm == "fixed" else "jev"})
    raw["web"]["log_path"] = "web.jsonl"
    raw["web"]["plan_path"] = "plan.json"
    raw["web"]["upstream"] = None
    raw["organization"]["industry"] = industry
    raw.setdefault("ai", {})["enabled"] = arm == "jev"
    path = directory / "rabbit-hole.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return load(path)


def lab_run(arm: str, persona: str, industry: str, jev_mode: str, budget: int, ip: str, base: Path | None) -> dict:
    from defender.rabbit_hole.web import WebEngine
    from defender.rabbit_hole.planner import Planner
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        config = lab_config(directory, arm, industry, base)
        engine = WebEngine(config)
        log = directory / "web.jsonl"
        planner = None
        if arm == "jev":
            client = {"stub": StubJev, "mock": MockJev}.get(jev_mode, lambda: None)()
            planner = Planner(config, web_logs=[log], out=config.plan_path, client=client)
            if not planner.client.has_key:
                raise SystemExit("jev arm: no Jev API key (set TYPESAFE_API_KEY or use --jev stub/mock)")
        headers = {"X-Real-IP": ip, "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"}

        def send(method, path, body):
            response = engine.handle(method, path, headers, body, ("127.0.0.1", 40000), ("10.10.10.2", 8084))
            event = dict(response.event or {})
            event.setdefault("source_ip", ip)
            with log.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, default=str) + "\n")
            if planner:
                planner.run_once()  # live planner runs every few seconds; here after every request
            return response.status, response.headers, response.body.decode("utf-8", "replace"), event

        steps = Bot(persona, send, budget).run()
        result = metrics(steps)
        result.update(arm=arm, persona=persona, trail=[f"{s.method} {s.path} {s.status}" for s in steps])
        if planner:
            result["jev_status"] = planner.status
        return result


# ---------------------------------------------------------------------------
# attack: live HTTP
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def live_sender(base_url: str, delay: float, insecure: bool):
    import ssl
    handlers = [_NoRedirect()]
    if insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    base = base_url.rstrip("/")

    def send(method, path, body):
        time.sleep(delay)
        request = urllib.request.Request(base + urllib.parse.quote(path, safe="/~.-_%"), method=method,
                                         data=body if method == "POST" else None,
                                         headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
                                                  "Content-Type": "application/x-www-form-urlencoded"})
        try:
            with opener.open(request, timeout=10) as response:
                return response.status, dict(response.headers), response.read(400_000).decode("utf-8", "replace"), {}
        except urllib.error.HTTPError as error:
            return error.code, dict(error.headers or {}), (error.read(100_000) or b"").decode("utf-8", "replace"), {}
        except (urllib.error.URLError, OSError) as error:
            return 0, {}, str(error), {}
    return send


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

def _median(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    mid = len(values) // 2
    return values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2


def _spread(values):
    values = sorted(v for v in values if v is not None)
    if len(values) < 2:
        return ""
    return f" ({values[0]:g}–{values[-1]:g})"


def summarize(results: list) -> list:
    """Group runs by (persona, arm): medians, min–max and goal rate."""
    groups = {}
    for r in results:
        groups.setdefault((r["persona"], r["arm"]), []).append(r)
    rows = []
    for (persona, arm), runs in groups.items():
        by, knobs = Counter(), Counter()
        for r in runs:
            by.update(r.get("clue_by") or {})
            knobs.update(f"{k}={v}" for k, v in (r.get("knobs") or {}).items())
        rows.append({"persona": persona, "arm": arm, "runs": len(runs),
                     "opened": [r["opened"] for r in runs], "followed": [r["followed"] for r in runs],
                     "max_depth": [r["max_depth"] for r in runs],
                     "goal_step": [r["goal_step"] for r in runs if r["goal_step"]],
                     "goal_rate": sum(1 for r in runs if r["goal"]) / len(runs),
                     "requests": [r["requests"] for r in runs], "clue_by": dict(by),
                     "knobs": [k for k, _ in knobs.most_common(3)]})
    return rows


def table(results: list) -> str:
    rows = summarize(results)
    lines = ["| persona | arm | รอบ | เปิดได้ | ตามเบาะแส | ลึกสุด | ถึงเป้า | ถึงเป้าที่คำขอ | ใครเลือกเบาะแส | knobs ที่พบบ่อย |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    order = {a: i for i, a in enumerate(ARMS)}
    cell = lambda v: "-" if _median(v) is None else f"{_median(v):g}{_spread(v)}"
    for r in sorted(rows, key=lambda r: (r["persona"], order.get(r["arm"], 9))):
        lines.append("| {p} | {a} | {n} | {op} | {fo} | {d} | {rate:.0%} | {g} | {by} | {k} |".format(
            p=PERSONAS.get(r["persona"], {}).get("label", r["persona"]), a=r["arm"], n=r["runs"],
            op=cell(r["opened"]), fo=cell(r["followed"]), d=cell(r["max_depth"]), rate=r["goal_rate"],
            g=cell(r["goal_step"]) if r["goal_step"] else "ไม่ถึง",
            by=", ".join(f"{k}:{v}" for k, v in r["clue_by"].items()) or "-",
            k=", ".join(r["knobs"]) or "-"))
    if any(r["runs"] > 1 for r in rows):
        lines.append("\nค่าในตาราง = ค่ากลาง (median) และ (ต่ำสุด–สูงสุด) ของทุกรอบ; ถึงเป้า = สัดส่วนรอบที่เจอของที่ตามหา")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    lab = sub.add_parser("lab")
    lab.add_argument("--arms", default=",".join(ARMS))
    lab.add_argument("--personas", default="credential,data,admin")
    lab.add_argument("--industry", default="wordpress")
    lab.add_argument("--jev", choices=("real", "mock", "stub"), default="real",
                     help="real = Jev API; mock = tools/jev_mock.py (keyword rules); stub = always first option")
    lab.add_argument("--budget", type=int, default=30)
    lab.add_argument("--repeat", type=int, default=1, help="runs per persona x arm (each run = a new attacker address)")
    lab.add_argument("--config", type=Path, help="take organization/limits/ai from this rabbit-hole.json")
    lab.add_argument("--json", type=Path, help="also write raw results here")
    att = sub.add_parser("attack")
    att.add_argument("--url", required=True)
    att.add_argument("--persona", choices=sorted(PERSONAS), required=True)
    att.add_argument("--arm", choices=ARMS, required=True, help="label only: switch the mode in the Dashboard first")
    att.add_argument("--budget", type=int, default=30)
    att.add_argument("--delay", type=float, default=0.3, help="seconds between requests (Nginx limit is 20 r/s)")
    att.add_argument("--insecure", action="store_true", help="accept the self-signed HTTPS certificate")
    att.add_argument("--out", type=Path, required=True)
    rep = sub.add_parser("report")
    rep.add_argument("traces", nargs="+", type=Path)
    args = parser.parse_args(argv)

    if args.cmd == "lab":
        results = []
        for n, persona in enumerate(args.personas.split(",")):
            for rep in range(args.repeat):
                ip = f"198.{51 + rep // 250}.{100 + n}.{1 + rep % 250}"  # same address for every arm in a round
                for arm in args.arms.split(","):
                    results.append(lab_run(arm, persona, args.industry, args.jev, args.budget, ip, args.config))
        if args.jev != "real" and "jev" in args.arms:
            print(f"> **{args.jev}**: แถว jev ไม่ได้ใช้ Jev จริง (stub = เลือกตัวเลือกแรก, mock = กฎคำสำคัญของ tools/jev_mock.py)"
                  " ใช้ซ้อม/ทดสอบระบบเท่านั้น ห้ามใส่เล่มเป็นผลของ Jev\n")
        print(table(results))
        if args.json:
            args.json.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    elif args.cmd == "attack":
        steps = Bot(args.persona, live_sender(args.url, args.delay, args.insecure), args.budget).run()
        result = metrics(steps)
        result.update(arm=args.arm, persona=args.persona, url=args.url,
                      trail=[f"{s.method} {s.path} {s.status} <- {s.source}" for s in steps])
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
        print(table([result]))
    else:
        print(table([json.loads(p.read_text(encoding="utf-8")) for p in args.traces]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
