"""Operator policy: SSH/Telnet allowlist, never-redirect networks (shared NAT),
learning mode and releasing an address from the honeypot."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from defender.dashboard.scope import policy_config, release_ip
from defender.decision_engine.adaptive_defender import policy as policy_mod
from defender.decision_engine.adaptive_defender.adapters import NftSetAdapter
from defender.decision_engine.adaptive_defender.config import load_settings
from defender.decision_engine.adaptive_defender.engine import DecisionEngine
from defender.decision_engine.adaptive_defender.gate import Gate, flow_key

ROOT = Path(__file__).resolve().parents[1]


def alert(src, sport=50000, sid=2006446, severity=1, app="http", dport=80, flow_id=1):
    return {"timestamp": "2026-12-04T03:00:00+00:00", "event_type": "alert", "src_ip": src, "src_port": sport,
            "dest_ip": "10.0.0.5", "dest_port": dport, "flow_id": flow_id, "tx_id": 0, "app_proto": app,
            "alert": {"signature_id": sid, "signature": "ET WEB_SERVER test", "severity": severity}}


class PolicyParseTests(unittest.TestCase):
    def test_networks_are_normalised_and_merged(self):
        policy = policy_mod.parse({"shell_allowlist": ["203.0.113.10", "198.51.100.0/25", "198.51.100.128/25",
                                                       "2001:db8::1"]})
        self.assertEqual(policy.allow_v4(), ["198.51.100.0/24", "203.0.113.10/32"])
        self.assertEqual(policy.allow_v6(), ["2001:db8::1/128"])

    def test_bad_values_are_rejected(self):
        for bad in ({"shell_allowlist": ["nope"]}, {"shell_allowlist": "203.0.113.1"},
                    {"never_redirect": ["10.0.0.0/8"] * 300}, {"learning_mode": "yes"},
                    {"release": [{"ip": "203.0.113.1", "at": "2026-12-04T03:00:00"}]}):
            with self.assertRaises(ValueError):
                policy_mod.parse(bad)

    def test_never_redirect_matches_networks(self):
        policy = policy_mod.parse({"never_redirect": ["100.64.0.0/10"]})
        self.assertTrue(policy.never("100.70.1.2"))
        self.assertFalse(policy.never("198.51.100.1"))

    def test_override_file_wins_per_key(self):
        with tempfile.TemporaryDirectory() as directory:
            override = Path(directory) / "policy.json"
            override.write_text(json.dumps({"learning_mode": True}), encoding="utf-8")
            policy = policy_mod.load({"shell_allowlist": ["203.0.113.5"]}, override)
            self.assertTrue(policy.learning_mode)
            self.assertEqual(policy.allow_v4(), ["203.0.113.5/32"])


class AllowlistScriptTests(unittest.TestCase):
    def test_one_transaction_flushes_then_fills(self):
        script = NftSetAdapter("inet", "adaptive_defender", True).allowlist_script(
            ["203.0.113.10/32"], ["2001:db8::/64"])
        self.assertEqual(script.splitlines(), [
            "flush set inet adaptive_defender admin_allow",
            "add element inet adaptive_defender admin_allow { 203.0.113.10/32 }",
            "flush set inet adaptive_defender admin_allow6",
            "add element inet adaptive_defender admin_allow6 { 2001:db8::/64 }"])

    def test_empty_allowlist_only_flushes(self):
        script = NftSetAdapter("inet", "adaptive_defender", True).allowlist_script([], [])
        self.assertNotIn("add element", script)

    @unittest.skipUnless(shutil.which("nft") and shutil.which("unshare"), "needs nft and unshare")
    def test_allowlist_on_real_nftables(self):
        if subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode != 0:
            self.skipTest("unprivileged user namespaces are not available")
        result = subprocess.run(
            ["unshare", "-rn", "--kill-child", "bash", str(ROOT / "defender/nftables/netns-test-allowlist.sh"),
             str(ROOT / "defender/nftables")], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        lines = [line for line in result.stdout.splitlines() if line[:4] in ("ok  ", "FAIL")]
        if not lines:
            self.skipTest("namespace setup not supported here: " + result.stderr[-300:])
        self.assertTrue(all(line.startswith("ok") for line in lines), result.stdout)
        self.assertGreaterEqual(len(lines), 12)


class EnginePolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.eve = self.root / "eve.json"
        self.eve.write_text("", encoding="utf-8")
        self.policy_file = self.root / "policy.json"
        self.config = self.root / "engine.json"
        self.config.write_text(json.dumps({
            "eve_path": str(self.eve), "checkpoint_path": str(self.root / "cp.json"),
            "audit_path": str(self.root / "decisions.jsonl"), "nginx_map_path": str(self.root / "map.conf"),
            "dry_run": True, "thresholds": {"monitor": 15, "redirect": 40}, "policy_path": str(self.policy_file),
            "shell_allowlist": ["203.0.113.10"], "never_redirect": ["100.64.0.0/10"]}), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def engine(self, gate=None):
        return DecisionEngine(load_settings(self.config), gate)

    def decisions(self):
        lines = (self.root / "decisions.jsonl").read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]

    def feed(self, engine, *records):
        with self.eve.open("a", encoding="utf-8") as stream:
            for record in records:
                stream.write(json.dumps(record) + "\n")
        return engine.run_once()

    def test_allowlist_is_synced_at_start_and_on_change(self):
        engine = self.engine()
        synced = [d for d in self.decisions() if d.get("status") == "shell_allowlist_synced"]
        self.assertEqual(synced[-1]["allowlist"], ["203.0.113.10/32"])
        self.policy_file.write_text(json.dumps({"shell_allowlist": ["203.0.113.10", "198.51.100.0/24"]}))
        engine.run_once()
        synced = [d for d in self.decisions() if d.get("status") == "shell_allowlist_synced"]
        self.assertEqual(synced[-1]["allowlist"], ["198.51.100.0/24", "203.0.113.10/32"])
        engine.run_once()  # unchanged: no second sync
        self.assertEqual(len([d for d in self.decisions() if d.get("status") == "shell_allowlist_synced"]), 2)

    def test_broken_policy_file_keeps_the_last_good_policy(self):
        engine = self.engine()
        self.policy_file.write_text("{not json")
        engine.run_once()
        self.assertEqual(engine.policy.allow_v4(), ["203.0.113.10/32"])

    def test_shared_nat_is_only_monitored(self):
        engine = self.engine()
        decision = self.feed(engine, alert("100.70.1.2"))[0]
        self.assertEqual((decision["action"], decision["would_action"]), ("monitor", "redirect_web"))
        self.assertIn("never_redirect:monitor", decision["reason"])

    def test_learning_mode_never_redirects(self):
        self.policy_file.write_text(json.dumps({"learning_mode": True}))
        gate = Gate(0.01)
        engine = self.engine(gate)
        decision = self.feed(engine, alert("198.51.100.40"))[0]
        self.assertEqual((decision["action"], decision["would_action"]), ("monitor", "redirect_web"))
        self.assertEqual(gate.check(flow_key("198.51.100.40", 50000), "198.51.100.40")[0], "real")

    def test_release_takes_an_address_out_now(self):
        gate = Gate(0.01)
        engine = self.engine(gate)
        self.feed(engine, alert("198.51.100.50"))
        self.assertIn("198.51.100.50", engine.risk.states)
        now = datetime.now(timezone.utc).isoformat()
        self.policy_file.write_text(json.dumps({"release": [{"ip": "198.51.100.50", "at": now}]}))
        engine.run_once()
        self.assertNotIn("198.51.100.50", engine.risk.states)
        self.assertEqual(gate.check(flow_key("198.51.100.50", 50001), "198.51.100.50")[0], "real")
        released = [d for d in self.decisions() if d.get("status") == "released"]
        self.assertEqual(released[0]["source_ip"], "198.51.100.50")
        # The same request is not applied twice, even after a restart.
        self.feed(engine, alert("198.51.100.50", flow_id=2))
        restarted = self.engine(gate)
        restarted.run_once()
        self.assertEqual(len([d for d in self.decisions() if d.get("status") == "released"]), 1)

    def test_old_release_requests_are_ignored(self):
        old = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
        self.policy_file.write_text(json.dumps({"release": [{"ip": "198.51.100.60", "at": old}]}))
        self.engine()
        self.assertFalse([d for d in self.decisions() if d.get("status") == "released"])


class DashboardPolicyTests(unittest.TestCase):
    def test_read_change_and_release(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "engine.json"
            config.write_text(json.dumps({"thresholds": {"monitor": 15, "redirect": 40},
                                          "policy_path": "policy.json", "shell_allowlist": []}))
            self.assertEqual(policy_config(config)["shell_allowlist"], [])
            result = policy_config(config, {"shell_allowlist": ["203.0.113.10"], "learning_mode": True})
            self.assertEqual(result["shell_allowlist"], ["203.0.113.10/32"])
            stored = json.loads((root / "policy.json").read_text())
            self.assertTrue(stored["learning_mode"])
            self.assertEqual(json.loads(config.read_text())["shell_allowlist"], [])  # /etc stays untouched
            with self.assertRaises(ValueError):
                policy_config(config, {"never_redirect": ["not-an-ip"]})
            release_ip(config, "198.51.100.70")
            self.assertEqual(policy_config(config)["release"][-1]["ip"], "198.51.100.70")
            self.assertEqual(policy_config(config)["shell_allowlist"], ["203.0.113.10/32"])
            with self.assertRaises(ValueError):
                release_ip(config, "nope")

    def test_engine_configs_point_to_a_policy_file(self):
        for name in ("lab.json", "live.json"):
            raw = json.loads((ROOT / "defender/decision_engine/config" / name).read_text(encoding="utf-8"))
            self.assertIn("policy_path", raw)
            self.assertIn("shell_allowlist", raw)


if __name__ == "__main__":
    unittest.main()
