"""First-request gate: Nginx holds a risky request and asks the Decision Engine
whether Suricata already flagged it, so the first attack can go to the honeypot."""
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.request

from defender.decision_engine.adaptive_defender.config import load_settings
from defender.decision_engine.adaptive_defender.engine import DecisionEngine
from defender.decision_engine.adaptive_defender.gate import Gate, flow_key, serve

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "defender/nginx/adaptive-honeypot.conf.template"


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class GateTests(unittest.TestCase):
    def test_redirect_on_the_same_connection_means_honeypot(self):
        gate = Gate(0.05)
        gate.record(flow_key("198.51.100.7", 51000), "198.51.100.7", "redirect_web")
        self.assertEqual(gate.check(flow_key("198.51.100.7", 51000), "198.51.100.7")[0], "honeypot")

    def test_no_alert_within_the_wait_means_real(self):
        gate = Gate(0.05)
        verdict, waited = gate.check(flow_key("198.51.100.8", 51001), "198.51.100.8")
        self.assertEqual(verdict, "real")
        self.assertGreaterEqual(waited, 0.04)

    def test_monitor_or_allow_does_not_send_to_honeypot(self):
        gate = Gate(0.02)
        gate.record(flow_key("198.51.100.9", 51002), "198.51.100.9", "monitor")
        self.assertEqual(gate.check(flow_key("198.51.100.9", 51002), "198.51.100.9")[0], "real")

    def test_alert_arriving_while_waiting_answers_at_once(self):
        gate = Gate(2.0)
        flow = flow_key("198.51.100.10", 51003)
        threading.Timer(0.05, gate.record, (flow, "198.51.100.10", "redirect_web")).start()
        start = time.monotonic()
        self.assertEqual(gate.check(flow, "198.51.100.10")[0], "honeypot")
        self.assertLess(time.monotonic() - start, 1.0)

    def test_a_weaker_later_alert_does_not_undo_a_redirect(self):
        gate = Gate(0.01)
        flow = flow_key("198.51.100.11", 51004)
        gate.record(flow, "198.51.100.11", "redirect_web")
        gate.record(flow, "198.51.100.11", "monitor")
        self.assertEqual(gate.check(flow, "198.51.100.11")[0], "honeypot")

    def test_recent_redirect_of_the_client_covers_other_connections(self):
        clock = FakeClock()
        gate = Gate(0.0, redirect_seconds=60, clock=clock)
        gate.record(flow_key("198.51.100.12", 1), "198.51.100.12", "redirect_web")
        self.assertEqual(gate.check(flow_key("198.51.100.12", 2), "198.51.100.12")[0], "honeypot")
        clock.now += 61
        self.assertEqual(gate.check(flow_key("198.51.100.12", 3), "198.51.100.12")[0], "real")

    def test_ipv6_forms_match(self):
        self.assertEqual(flow_key("2001:0db8:0000:0000:0000:0000:0000:0001", "80"), flow_key("2001:db8::1", 80))
        self.assertIsNone(flow_key("not-an-ip", 80))

    def test_http_endpoint(self):
        gate = Gate(0.05)
        server = serve(gate, "127.0.0.1", 0)
        try:
            port = server.server_address[1]
            gate.record(flow_key("198.51.100.13", 40000), "198.51.100.13", "redirect_web")

            def ask(flow, client):
                request = urllib.request.Request(f"http://127.0.0.1:{port}/check",
                                                 headers={"X-Trap-Flow": flow, "X-Trap-Client": client})
                with urllib.request.urlopen(request, timeout=3) as response:
                    return response.status, response.headers["X-Trap-Verdict"]
            self.assertEqual(ask("198.51.100.13 40000", "198.51.100.13"), (204, "honeypot"))
            self.assertEqual(ask("198.51.100.14 40001", "198.51.100.14"), (204, "real"))
            self.assertEqual(ask("garbage", "also garbage"), (204, "real"))
        finally:
            server.shutdown()
            server.server_close()

    def test_gate_refuses_a_public_address(self):
        with self.assertRaises(ValueError):
            serve(Gate(), "0.0.0.0", 0)


class EngineGateTests(unittest.TestCase):
    def run_engine(self, records):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            eve = root / "eve.json"
            eve.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
            config = root / "engine.json"
            config.write_text(json.dumps({
                "eve_path": str(eve), "checkpoint_path": str(root / "cp.json"),
                "audit_path": str(root / "decisions.jsonl"), "nginx_map_path": str(root / "map.conf"),
                "dry_run": True, "web_profile": "rabbithole", "thresholds": {"monitor": 15, "redirect": 40},
                "gate_port": 9191, "gate_wait_ms": 50}), encoding="utf-8")
            settings = load_settings(config)
            gate = Gate(settings.gate_wait_ms / 1000)
            DecisionEngine(settings, gate).run_once()
            return gate

    @staticmethod
    def alert(src, sport, dst="10.0.0.5", dport=80, sid=2006446, severity=1, flow_id=1, **extra):
        raw = {"timestamp": "2026-12-04T03:00:00+00:00", "event_type": "alert", "src_ip": src, "src_port": sport,
               "dest_ip": dst, "dest_port": dport, "flow_id": flow_id, "tx_id": 0, "app_proto": "http",
               "alert": {"signature_id": sid, "signature": "ET WEB_SERVER test", "severity": severity}}
        raw.update(extra)
        return raw

    def test_engine_tells_the_gate_about_the_first_request(self):
        gate = self.run_engine([self.alert("198.51.100.20", 52000)])
        self.assertEqual(gate.check(flow_key("198.51.100.20", 52000), "198.51.100.20")[0], "honeypot")

    def test_https_hop_is_matched_by_the_edge_connection(self):
        raw = self.alert("127.0.0.2", 41000, dst="127.0.0.1", dport=18443, in_iface="lo")
        raw["alert"]["xff"] = "203.0.113.30"
        gate = self.run_engine([raw])
        self.assertEqual(gate.check(flow_key("127.0.0.2", 41000), "203.0.113.30")[0], "honeypot")
        self.assertEqual(gate.check(flow_key("127.0.0.2", 41001), "203.0.113.30")[0], "honeypot")
        self.assertEqual(gate.check(flow_key("127.0.0.2", 41002), "203.0.113.99")[0], "real")

    def test_low_risk_alert_lets_the_request_through(self):
        gate = self.run_engine([self.alert("198.51.100.21", 52001, severity=3)])
        self.assertEqual(gate.check(flow_key("198.51.100.21", 52001), "198.51.100.21")[0], "real")

    def test_config_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "engine.json"
            base = {"eve_path": "e", "checkpoint_path": "c", "audit_path": "a", "nginx_map_path": "m",
                    "thresholds": {"monitor": 15, "redirect": 40}}
            for bad in ({"gate_port": 70000}, {"gate_port": True}, {"gate_wait_ms": 5}, {"gate_wait_ms": 5000}):
                config.write_text(json.dumps({**base, **bad}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_settings(config)
            config.write_text(json.dumps(base), encoding="utf-8")
            self.assertEqual(load_settings(config).gate_port, 0)


class NginxGateConfigTests(unittest.TestCase):
    def setUp(self):
        self.template = TEMPLATE.read_text(encoding="utf-8")

    def test_both_inspected_servers_ask_the_gate(self):
        self.assertEqual(self.template.count("auth_request /__trap_gate;"), 2)
        self.assertEqual(self.template.count("location = /__trap_gate {"), 2)
        self.assertEqual(self.template.count('proxy_set_header X-Trap-Flow "$realip_remote_addr $realip_remote_port";'), 2)
        self.assertEqual(self.template.count("auth_request_set $trap_gate_verdict $upstream_http_x_trap_verdict;"), 2)
        # The TLS edge only forwards to the inspected hop; it must not ask the gate itself.
        edge = self.template.split("listen __OUTER_IP__:443 ssl;")[1].split("listen 127.0.0.1:18443;")[0]
        self.assertNotIn("auth_request", edge)

    def test_gate_fails_open_and_skips_static_files(self):
        self.assertEqual(self.template.count("error_page 500 502 503 504 = @trap_gate_open;"), 2)
        self.assertIn("proxy_pass_request_body off;", self.template)
        self.assertIn('if ($trap_gate_needed = 0) { return 204; }', self.template)
        self.assertIn('if ($adaptive_ip_profile != "real") { return 204; }', self.template)
        self.assertIn('"01"    0;', self.template)

    def test_gate_verdict_uses_the_prefilter_route(self):
        self.assertIn('map "$trap_uri_risk$trap_ua_risk$trap_gate_hit" $trap_prefilter {', self.template)
        self.assertIn('"000"   0;', self.template)
        self.assertEqual(self.template.count('"gate":"$trap_gate_verdict","gate_ms":"$trap_gate_ms",'), 2)

    def test_engine_configs_enable_the_gate(self):
        for name in ("lab.json", "live.json"):
            raw = json.loads((ROOT / "defender/decision_engine/config" / name).read_text(encoding="utf-8"))
            self.assertEqual(raw["gate_port"], 9191)
            self.assertIn("9191", self.template)


if __name__ == "__main__":
    unittest.main()
