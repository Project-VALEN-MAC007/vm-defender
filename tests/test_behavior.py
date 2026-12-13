"""defender/behavior.py and the Dashboard page /api/behavior.json."""
from dataclasses import replace
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
import json
import threading
import unittest

from defender import behavior

NOW = datetime(2026, 12, 13, 10, 0, tzinfo=timezone.utc)
A, B = "203.0.113.9", "198.51.100.4"


def t(minute, second=0):
    return f"2026-12-13T09:{minute:02d}:{second:02d}+00:00"


ALERTS = [
    {"timestamp": t(1), "src_ip": A, "signature": "ET SCAN WPScan User Agent", "category": "Web Application Attack",
     "signature_id": 2020338, "http_user_agent": "WPScan v3.8.25", "http_url": "/"},
    {"timestamp": t(1, 30), "src_ip": B, "signature": "ET INFO Request to Hidden Environment File - Inbound",
     "category": "Potentially Bad Traffic", "signature_id": 2031502, "http_user_agent": "gobuster/3.6"},
]
DECISIONS = [{"start_time": t(1, 1), "source_ip": A, "action": "redirect_web", "risk_score": 40},
             {"start_time": t(1, 31), "source_ip": B, "action": "allow", "risk_score": 10}]
DECOY = [
    {"event": "rabbit_hole.web", "timestamp": t(2), "source_ip": A, "session_id": "s1", "path": "/wp-content/debug.log",
     "node_id": "wp-debug-log", "category": "notes", "action": "read_file", "status": 200, "depth": 1,
     "clue_choices": [{"slot": "config", "by": "jev"}], "user_agent": "WPScan v3.8.25"},
    {"event": "rabbit_hole.web", "timestamp": t(3), "source_ip": A, "session_id": "s1", "path": "/wp-config.php~",
     "node_id": "wp-config-tilde", "category": "config", "action": "read_file", "status": 200, "depth": 2,
     "followed_clue": True, "clue_by": "jev"},
    {"event": "rabbit_hole.web", "timestamp": t(4), "source_ip": A, "session_id": "s1", "path": "/wp-content/updraft/",
     "node_id": "wp-updraft", "category": "backup", "action": "list_directory", "status": 200, "depth": 3, "followed_clue": True},
    {"event": "rabbit_hole.web", "timestamp": t(20), "source_ip": A, "session_id": "s1",   # after an idle gap
     "path": "/wp-content/updraft/backup-db.sql", "node_id": "wp-updraft-db", "category": "data",
     "action": "read_file", "status": 200, "depth": 4, "followed_clue": True},
    {"event": "rabbit_hole.web", "timestamp": t(5), "source_ip": B, "session_id": "s2", "path": "/nothing", "status": 404},
]
COWRIE = [{"eventid": "cowrie.command.input", "timestamp": t(6), "src_ip": B, "session": "c1", "input": "whoami"},
          {"eventid": "cowrie.session.connect", "timestamp": t(6), "src_ip": B, "session": "c1"}]


class BehaviorTests(unittest.TestCase):
    def build(self, **kw):
        return behavior.build(ALERTS, DECISIONS, DECOY, COWRIE, now=NOW, **kw)

    def test_stages_follow_the_attack(self):
        result = self.build(window="24h")
        a = next(x for x in result["attackers"] if x["ip"] == A)
        self.assertEqual(a["path"], ["recon", "exploit", "discovery", "credential", "collection"])
        self.assertEqual(a["tools"], ["wpscan"])
        self.assertTrue(a["redirected"] and a["in_decoy"] and a["reached_data"] and a["jev"])
        self.assertEqual((a["max_depth"], a["followed"]), (4, 3))
        self.assertEqual(a["dwell_seconds"], 120.0)        # 09:02 -> 09:04; the 16-minute gap is idle

    def test_funnel_and_summary(self):
        result = self.build(window="24h")
        self.assertEqual([f["count"] for f in result["funnel"]], [2, 2, 2, 1, 1])
        self.assertEqual(result["summary"]["trapped"], 2)
        self.assertEqual(result["summary"]["jev_rate"], 1.0)   # only A opened a decoy item
        self.assertEqual(result["jev_vs_fallback"]["jev"]["attackers"], 1)
        b = next(x for x in result["attackers"] if x["ip"] == B)
        self.assertEqual(b["path"], ["discovery", "recon"])
        self.assertFalse(b["redirected"])

    def test_window_and_timeline(self):
        self.assertEqual(self.build(window="1h")["total_attackers"], 2)
        self.assertEqual(behavior.build(ALERTS, now=datetime(2026, 12, 15, tzinfo=timezone.utc),
                                        window="24h")["total_attackers"], 0)
        timeline = self.build(window="all", ip=A)["timeline"]
        self.assertEqual(timeline[0]["source"], "suricata")
        self.assertNotIn("ip", timeline[0])
        with self.assertRaises(ValueError):
            self.build(window="forever")

    def test_command_stages(self):
        self.assertEqual(behavior.stage_for_command("cat /etc/shadow"), "credential")
        self.assertEqual(behavior.stage_for_command("mysqldump -u root shop"), "collection")
        self.assertEqual(behavior.stage_for_command("echo key >> ~/.ssh/authorized_keys"), "persistence")


class BehaviorApiTests(unittest.TestCase):
    def setUp(self):
        import test_dashboard_security as fixtures
        from defender.dashboard.app import handler_factory
        self.fixture = fixtures.DashboardApiSecurityTests()
        self.fixture.setUp()
        self.fixture.server.shutdown()
        self.fixture.server.server_close()
        self.fixture.thread.join()
        root = self.fixture.paths["users"].parent
        eve = root / "eve-behavior.json"
        eve.write_text(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "alert",
                                   "src_ip": A, "alert": {"signature_id": 2009714, "severity": 1,
                                                          "signature": "ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt"},
                                   "http": {"url": "/?s=<script>", "http_user_agent": "sqlmap/1.8"}}) + "\n")
        settings = replace(self.fixture.settings, require_totp=False, eve_paths=(eve,))
        self.fixture.server = ThreadingHTTPServer(("127.0.0.1", 0), handler_factory(settings=settings))
        self.fixture.thread = threading.Thread(target=self.fixture.server.serve_forever, daemon=True)
        self.fixture.thread.start()
        status, headers, data = self.fixture.request("POST", "/api/login",
                                                     {"username": "viewer", "password": "Viewer-password-123"})
        self.assertEqual(status, 200)
        self.viewer = {"Cookie": headers["Set-Cookie"].split(";")[0], "X-CSRF-Token": data["csrf_token"]}

    def tearDown(self):
        self.fixture.tearDown()

    def test_page_data_needs_login_and_reports_the_attacker(self):
        self.assertEqual(self.fixture.request("GET", "/api/behavior.json")[0], 401)
        status, _, data = self.fixture.request("GET", f"/api/behavior.json?window=24h&ip={A}", headers=self.viewer)
        self.assertEqual(status, 200)
        self.assertEqual(data["attackers"][0]["ip"], A)
        self.assertEqual(data["attackers"][0]["path"], ["exploit"])
        self.assertEqual(data["attackers"][0]["tools"], ["sqlmap"])
        self.assertEqual(data["timeline"][0]["sid"], 2009714)
        self.assertEqual(self.fixture.request("GET", "/api/behavior.json?window=x", headers=self.viewer)[0], 400)

    def test_page_assets_are_served(self):
        import urllib.request
        host, port = self.fixture.server.server_address[:2]
        with urllib.request.urlopen(f"http://{host}:{port}/static/behavior.js", timeout=5) as response:
            self.assertEqual(response.status, 200)
            self.assertIn(b"/api/behavior.json", response.read())
        with urllib.request.urlopen(f"http://{host}:{port}/", timeout=5) as response:
            page = response.read()
        self.assertIn(b'data-view="behavior"', page)
        self.assertIn(b'/static/behavior.js', page)
