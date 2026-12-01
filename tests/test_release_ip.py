"""Releasing a redirected source IP from the Dashboard (engine + Dashboard side)."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from defender.dashboard.data_store import decision_transform
from defender.dashboard.scope import (DashboardState, active_redirects, release_path,
                                      release_requests, request_release)
from defender.decision_engine.adaptive_defender.config import Settings, load_settings
from defender.decision_engine.adaptive_defender.engine import DecisionEngine


def raw_event(flow_id=1, source="192.0.2.20", protocol="http", sid=2006446, severity=1):
    return {"timestamp": "2026-08-04T19:40:00+00:00", "flow_id": flow_id, "event_type": "alert",
            "src_ip": source, "dest_port": 80, "app_proto": protocol,
            "alert": {"signature_id": sid, "signature": "test", "severity": severity}}


class EngineReleaseTests(unittest.TestCase):
    def _engine(self, root, eve_records):
        eve = root / "eve.json"
        eve.write_text("".join(json.dumps(r) + "\n" for r in eve_records))
        settings = Settings(eve, root / "state" / "checkpoint", root / "audit.jsonl", root / "redirect.map",
                            False, 1, 1800, {"monitor": 15, "redirect": 40},
                            release_path=root / "release.json")
        engine = DecisionEngine(settings)
        engine.rendered = []
        engine.nginx.update = lambda entries: engine.rendered.append(dict(entries)) or "ok"
        engine.removed = []
        engine.nft.remove = lambda name, address: engine.removed.append((name, address)) or []
        return engine

    def test_release_removes_web_redirect_and_resets_score(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            engine = self._engine(root, [raw_event()])
            self.assertEqual(engine.run_once()[0]["action"], "redirect_web")
            self.assertIn("192.0.2.20", engine._active_web_profiles())
            (root / "release.json").write_text(json.dumps(
                {"requests": [{"id": "r1", "ip": "192.0.2.20", "by": "admin", "at": "2026-12-01T00:00:00+00:00"}]}))
            engine.run_once()
            self.assertNotIn("192.0.2.20", engine._active_web_profiles())
            self.assertNotIn("192.0.2.20", engine.risk.states)
            self.assertEqual(engine.rendered[-1], {})
            self.assertIn(("ssh_redirect", "192.0.2.20"), engine.removed)
            self.assertIn(("telnet_redirect", "192.0.2.20"), engine.removed)
            audit = [json.loads(line) for line in (root / "audit.jsonl").read_text().splitlines()]
            self.assertEqual(audit[-1]["status"], "released")
            self.assertEqual(audit[-1]["requested_by"], "admin")

    def test_request_is_carried_out_once_even_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            engine = self._engine(root, [])
            (root / "release.json").write_text(json.dumps({"requests": [{"id": "r1", "ip": "192.0.2.9"}]}))
            self.assertEqual(len(engine.process_releases()), 1)
            self.assertEqual(engine.process_releases(), [])
            self.assertEqual(self._engine(root, []).process_releases(), [])

    def test_bad_address_is_logged_not_raised(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            engine = self._engine(root, [])
            (root / "release.json").write_text(json.dumps({"requests": [{"id": "r1", "ip": "not-an-ip"}]}))
            self.assertEqual(engine.process_releases()[0]["status"], "release_failed")

    def test_release_path_defaults_next_to_thresholds(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "engine.json"
            config.write_text(json.dumps({"eve_path": "eve", "checkpoint_path": "cp", "audit_path": "a",
                                          "nginx_map_path": "m", "thresholds": {"monitor": 15, "redirect": 40},
                                          "thresholds_path": str(root / "state" / "thresholds.json")}))
            self.assertEqual(load_settings(config).release_path, root / "state" / "release.json")
            self.assertEqual(release_path(config), root / "state" / "release.json")


class DashboardReleaseTests(unittest.TestCase):
    def test_request_release_validates_and_appends(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "engine.json"
            config.write_text(json.dumps({"thresholds": {"monitor": 15, "redirect": 40}}))
            with self.assertRaises(ValueError):
                request_release(config, "999.1.1.1", "admin")
            request_release(config, " 192.0.2.5 ", "admin")
            items = release_requests(config)
            self.assertEqual([(i["ip"], i["by"]) for i in items], [("192.0.2.5", "admin")])

    def test_active_redirects_skips_expired_and_released(self):
        now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        def row(ip, action, start_min, minutes=30):
            start = now - timedelta(minutes=start_min)
            return {"source_ip": ip, "action": action, "risk_score": 45, "signature_id": 1,
                    "start_time": start.isoformat(), "expiry": (start + timedelta(minutes=minutes)).isoformat()}
        decisions = [row("192.0.2.1", "redirect_web", 5), row("192.0.2.1", "redirect_ssh", 4),
                     row("192.0.2.2", "redirect_web", 40),            # expired
                     row("192.0.2.3", "redirect_telnet", 10),         # released after
                     row("192.0.2.4", "monitor", 1)]
        releases = [{"ip": "192.0.2.3", "at": (now - timedelta(minutes=2)).isoformat()}]
        items = active_redirects(decisions, releases, now)
        self.assertEqual([i["source_ip"] for i in items], ["192.0.2.1"])
        self.assertEqual(items[0]["kinds"], ["web", "ssh"])
        # A new redirect after the release shows the address again.
        decisions.append(row("192.0.2.3", "redirect_web", 1))
        self.assertIn("192.0.2.3", [i["source_ip"] for i in active_redirects(decisions, releases, now)])

    def test_release_lines_are_not_counted_as_decisions(self):
        self.assertIsNone(decision_transform({"status": "released", "source_ip": "192.0.2.1"}, Path("x")))
        self.assertIsNotNone(decision_transform({"action": "redirect_web"}, Path("x")))

    def test_clear_notifications_marks_all_deleted_for_user_only(self):
        with tempfile.TemporaryDirectory() as directory:
            state = DashboardState(Path(directory) / "state.json")
            rows = [{"id": "a"}, {"id": "b"}]
            self.assertEqual(state.clear("alice", ["a", "b"]), 2)
            self.assertEqual(state.notifications("alice", rows, {})["total"], 0)
            self.assertEqual(state.notifications("bob", rows, {})["total"], 2)


if __name__ == "__main__":
    unittest.main()
