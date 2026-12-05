"""Releasing a redirected source IP from the Dashboard Overview.

The Overview list and its release button write to the operator policy file
(``release`` in policy_path); the engine side is covered in
tests/test_operator_policy.py (test_release_takes_an_address_out_now).
"""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from defender.dashboard.data_store import decision_transform
from defender.dashboard.scope import DashboardState, active_redirects, release_requests, request_release


class DashboardReleaseTests(unittest.TestCase):
    def _config(self, root: Path) -> Path:
        config = root / "engine.json"
        config.write_text(json.dumps({"thresholds": {"monitor": 15, "redirect": 40},
                                      "policy_path": "policy.json", "shell_allowlist": ["203.0.113.10"]}))
        return config

    def test_request_release_validates_and_writes_the_policy_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = self._config(root)
            with self.assertRaises(ValueError):
                request_release(config, "999.1.1.1", "admin")
            result = request_release(config, " 192.0.2.5 ", "admin")
            self.assertEqual(result["request"]["ip"], "192.0.2.5")
            self.assertEqual(result["request"]["by"], "admin")
            self.assertEqual([i["ip"] for i in release_requests(config)], ["192.0.2.5"])
            stored = json.loads((root / "policy.json").read_text())
            self.assertEqual(stored["release"][-1]["ip"], "192.0.2.5")
            # The rest of the policy is kept.
            self.assertEqual(stored["shell_allowlist"], ["203.0.113.10/32"])

    def test_release_needs_a_policy_file(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "engine.json"
            config.write_text(json.dumps({"thresholds": {"monitor": 15, "redirect": 40}}))
            with self.assertRaises(ValueError):
                request_release(config, "192.0.2.5", "admin")
            self.assertEqual(release_requests(config), [])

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
