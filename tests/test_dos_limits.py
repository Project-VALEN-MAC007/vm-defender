"""Flood protection: Nginx rate limits, a bounded gate queue and Suricata packet-drop reports."""
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from defender.dashboard.app import notifications
from defender.decision_engine.adaptive_defender.config import load_settings
from defender.decision_engine.adaptive_defender.engine import DecisionEngine
from defender.decision_engine.adaptive_defender.gate import Gate, flow_key

ROOT = Path(__file__).resolve().parents[1]


class GateQueueTests(unittest.TestCase):
    def hold(self, gate, client, count, port0=1000):
        threads = [threading.Thread(target=gate.check, args=(flow_key(client, port0 + i), client))
                   for i in range(count)]
        for thread in threads:
            thread.start()
        time.sleep(0.1)
        return threads

    def test_one_client_holding_too_many_requests_goes_to_the_honeypot(self):
        gate = Gate(0.5, max_per_client=3, max_waiting=100)
        threads = self.hold(gate, "198.51.100.1", 3)
        verdict, waited = gate.check(flow_key("198.51.100.1", 2000), "198.51.100.1")
        self.assertEqual((verdict, waited), ("honeypot", 0.0))
        # Another client is not affected.
        self.assertEqual(gate.check(flow_key("198.51.100.2", 2000), "198.51.100.2")[0], "real")
        for thread in threads:
            thread.join()
        self.assertEqual(gate.waiting, {})

    def test_full_queue_fails_open_without_waiting(self):
        gate = Gate(0.5, max_per_client=10, max_waiting=4)
        threads = self.hold(gate, "198.51.100.3", 2) + self.hold(gate, "198.51.100.4", 2, 3000)
        start = time.monotonic()
        verdict, _ = gate.check(flow_key("198.51.100.5", 4000), "198.51.100.5")
        self.assertEqual(verdict, "real")
        self.assertLess(time.monotonic() - start, 0.2)
        for thread in threads:
            thread.join()


class SuricataDropTests(unittest.TestCase):
    def test_drops_are_reported_once_per_window(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            eve = root / "eve.json"
            stats = lambda packets, drops: {"event_type": "stats", "timestamp": "2026-12-04T03:00:00+00:00",
                                           "stats": {"capture": {"kernel_packets": packets, "kernel_drops": drops}}}
            eve.write_text("".join(json.dumps(r) + "\n" for r in (
                stats(1000, 0), stats(2000, 0), stats(3000, 100), stats(4000, 300))), encoding="utf-8")
            config = root / "engine.json"
            config.write_text(json.dumps({"eve_path": str(eve), "checkpoint_path": str(root / "cp.json"),
                                          "audit_path": str(root / "decisions.jsonl"),
                                          "nginx_map_path": str(root / "map.conf"), "dry_run": True,
                                          "thresholds": {"monitor": 15, "redirect": 40}}), encoding="utf-8")
            DecisionEngine(load_settings(config)).run_once()
            rows = [json.loads(l) for l in (root / "decisions.jsonl").read_text().splitlines()]
            drops = [r for r in rows if r.get("status") == "suricata_drops"]
            self.assertEqual(len(drops), 1)
            self.assertAlmostEqual(drops[0]["recent_drop_ratio"], 100 / 1100, places=4)
            health = json.loads((root / "suricata-health.json").read_text())
            self.assertEqual(health["kernel_drops"], 300)
            note = notifications([drops[0]], [], {})[0]
            self.assertIn("ทิ้ง packet", note["title"])


class NginxLimitTests(unittest.TestCase):
    def test_public_listeners_are_rate_limited(self):
        template = (ROOT / "defender/nginx/adaptive-honeypot.conf.template").read_text(encoding="utf-8")
        self.assertIn("limit_req_zone $binary_remote_addr zone=trap_req:20m rate=20r/s;", template)
        self.assertEqual(template.count("limit_req zone=trap_req burst=60 nodelay;"), 2)
        self.assertEqual(template.count("limit_conn trap_conn 40;"), 2)
        hop = template.split("listen 127.0.0.1:18443;")[1]
        self.assertNotIn("limit_req zone", hop)


if __name__ == "__main__":
    unittest.main()
