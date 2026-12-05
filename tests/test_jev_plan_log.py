"""Jev decisions reach the Dashboard straight from the planner log (no Honeypot sync in the way)."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from defender.dashboard.rabbit import RabbitHoleService
from defender.rabbit_hole.config import load
from defender.rabbit_hole.planner import Planner
from tests.test_rabbit_pool import ATTACKER, FakeJev, write_config


class JevPlanLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.config_path = write_config(self.root, ai={"enabled": True})
        self.config = load(self.config_path)
        self.now = datetime(2026, 11, 19, 3, 0, tzinfo=timezone.utc)
        (self.root / "decisions.jsonl").write_text(json.dumps({
            "start_time": (self.now - timedelta(seconds=30)).isoformat(), "source_ip": ATTACKER,
            "protocol": "http", "signature_id": 2008538, "risk_score": 40.0, "action": "redirect_web"}) + "\n",
            encoding="utf-8")
        (self.root / "web.jsonl").write_text("", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_planner(self, client):
        planner = Planner(self.config, self.root / "decisions.jsonl", [], [self.root / "web.jsonl"],
                          self.root / "plan.json", client=client, clock=lambda: self.now,
                          log_path=self.config.plan_log_path)
        return planner.run_once()

    def test_default_log_path_follows_the_plan_file(self):
        self.assertEqual(self.config.plan_log_path, self.root / "plan-log.jsonl")
        prod = load(write_config(self.root, web={"plan_path": "/var/lib/trap/rabbit-hole-plan.json"}))
        self.assertEqual(prod.plan_log_path.as_posix(), "/var/log/trap/rabbit-hole-plan.jsonl")
        custom = load(write_config(self.root, web={"plan_log_path": "logs/jev.jsonl"}))
        self.assertEqual(custom.plan_log_path, self.root / "logs/jev.jsonl")

    def test_planner_logs_picks_latency_and_goal(self):
        self.run_planner(FakeJev())
        row = json.loads(self.config.plan_log_path.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(row["event"], "rabbit_hole.plan")
        self.assertEqual(row["goal"], "credential_hunting")
        self.assertIsInstance(row["latency_ms"], int)
        self.assertTrue(row["picks"])
        self.assertEqual({p["slot"] for p in row["picks"]}, set(row["decided"]))
        self.assertEqual(row["low"], [])

    def test_low_confidence_is_logged_as_fallback(self):
        self.run_planner(FakeJev(confidence=0.2))
        service = RabbitHoleService(self.config_path, self.root)
        entry = service.plan_log()[0]
        self.assertEqual(entry["kind"], "fallback")
        self.assertTrue(entry["low"])
        self.assertEqual(entry["picks"], [])

    def test_dashboard_shows_decisions_with_paths_newest_first(self):
        self.run_planner(FakeJev())
        with self.config.plan_log_path.open("a", encoding="utf-8") as stream:
            stream.write("not json\n")
            stream.write(json.dumps({"timestamp": (self.now + timedelta(seconds=5)).isoformat(),
                                     "event": "rabbit_hole.plan", "source_ip": "192.0.2.9",
                                     "error": "jev_timeout"}) + "\n")
        service = RabbitHoleService(self.config_path, self.root)
        rows = service.plan_log()
        self.assertEqual([r["kind"] for r in rows], ["error", "jev"])
        pick = rows[1]["picks"][0]
        self.assertTrue(pick["from"].startswith("/"), pick)
        self.assertTrue(all(i.startswith("/") for i in pick["items"]), pick)
        self.assertEqual(service.plan_log(ip=ATTACKER)[0]["source_ip"], ATTACKER)
        report = service.report([], "24h", [], now=self.now)
        self.assertEqual(len(report["jev_log"]), 2)

    def test_attacker_story_has_jev_placement_before_any_honeypot_log(self):
        self.run_planner(FakeJev())
        detail = RabbitHoleService(self.config_path, self.root).jev_attacker([], ATTACKER)
        self.assertEqual(detail["timeline"][0]["type"], "plan")
        self.assertEqual(detail["timeline"][0]["kind"], "jev")

    def test_old_planner_rows_still_render(self):
        self.config.plan_log_path.write_text(json.dumps({
            "timestamp": self.now.isoformat(), "event": "rabbit_hole.plan", "source_ip": ATTACKER,
            "asked": 2, "decided": ["robots.first"], "goal": "recon"}) + "\n", encoding="utf-8")
        entry = RabbitHoleService(self.config_path, self.root).plan_log()[0]
        self.assertEqual(entry["kind"], "jev")
        self.assertEqual(entry["picks"][0]["items"], [])


if __name__ == "__main__":
    unittest.main()
