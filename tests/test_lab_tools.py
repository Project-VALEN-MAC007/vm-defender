"""Lab attack test (scoring of results) and the rule noise report."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lab = load("lab_attack_test")
noise = load("rule_noise_report")
capture = load("capture_real_fingerprint")


def alert(src, sid, msg="ET WEB_SERVER x", severity="Major", flow=1):
    return {"event_type": "alert", "timestamp": "2026-12-04T03:00:00+00:00", "src_ip": src, "src_port": 40000 + flow,
            "dest_ip": "10.0.0.5", "dest_port": 80, "flow_id": flow, "app_proto": "http",
            "alert": {"signature_id": sid, "signature": msg, "severity": 2,
                      "metadata": {"signature_severity": [severity]}}}


class LabEvaluationTests(unittest.TestCase):
    def test_scores_detection_first_request_and_false_positives(self):
        cases = [
            {"id": "http-sqli-uri", "attack": True, "kind": "http", "source": "192.0.2.1", "marker": "trapcase=sqli-uri"},
            {"id": "http-dotenv", "attack": True, "kind": "http", "source": "192.0.2.2", "marker": "trapcase=dotenv"},
            {"id": "http-normal-home", "attack": False, "kind": "http", "source": "192.0.2.3",
             "marker": "trapcase=normal-home"},
            {"id": "ssh-first-connection", "attack": True, "kind": "ssh", "source": "192.0.2.4"},
        ]
        nginx = [
            {"request": "GET /?id=1%20UNION%20SELECT%201,2,3--&trapcase=sqli-uri HTTP/1.1", "profile": "rabbithole",
             "gate": "honeypot", "gate_ms": "35"},
            {"request": "GET /.env?trapcase=dotenv HTTP/1.1", "profile": "real", "gate": "real", "gate_ms": "200"},
            {"request": "GET /?trapcase=normal-home HTTP/1.1", "profile": "real", "gate": "real", "gate_ms": "200"},
        ]
        alerts = [alert("192.0.2.1", 2006446), alert("192.0.2.2", 2031502, "ET INFO env", "Informational", 2)]
        decisions = [{"source_ip": "192.0.2.1", "action": "redirect_web"},
                     {"source_ip": "192.0.2.2", "action": "allow"}]
        cowrie = [{"eventid": "cowrie.session.connect", "src_ip": "192.0.2.4"}]
        report = lab.evaluate(cases, nginx, alerts, decisions, cowrie)
        by_id = {r["id"]: r for r in report["cases"]}
        self.assertTrue(by_id["http-sqli-uri"]["first_honeypot"])
        self.assertFalse(by_id["http-dotenv"]["first_honeypot"])
        self.assertTrue(by_id["ssh-first-connection"]["first_honeypot"])
        summary = report["summary"]
        self.assertEqual(summary["detection_rate"], round(2 / 3, 3))
        self.assertEqual(summary["first_request_to_honeypot_rate"], round(2 / 3, 3))
        self.assertEqual(summary["false_positive_alert_rate"], 0.0)
        self.assertEqual(summary["gate_ms_max"], 200)
        text = lab.markdown({**report, "started": "test", "fingerprint": {
            "ssh_banner": {"real": "SSH-2.0-OpenSSH_9.6p1", "honeypot": "SSH-2.0-OpenSSH_9.6p1", "same": True}}})
        self.assertIn("first_request_to_honeypot_rate", text)
        self.assertIn("| ssh_banner |", text)

    def test_cases_cover_the_four_services(self):
        self.assertGreaterEqual(sum(1 for c in lab.HTTP_CASES if c[1]), 10)
        self.assertGreaterEqual(sum(1 for c in lab.HTTP_CASES if not c[1]), 5)
        self.assertEqual({c[2] for c in lab.SHELL_CASES}, {"ssh", "telnet"})
        self.assertEqual(len({c[0] for c in lab.HTTP_CASES}), len(lab.HTTP_CASES))


class NoiseReportTests(unittest.TestCase):
    def test_lonely_rule_on_many_sources_is_flagged(self):
        alerts = [alert(f"198.51.100.{i}", 2099999, "ET INFO noisy", "Informational", i) for i in range(1, 9)]
        alerts += [alert("203.0.113.5", 2006446, flow=50), alert("203.0.113.5", 2053468, flow=51),
                   alert("203.0.113.6", 2006446, flow=52), alert("203.0.113.6", 2049400, flow=53)]
        decisions = [{"source_ip": "198.51.100.1", "signature_id": 2099999, "would_action": "redirect_web"}]
        report = noise.analyse(alerts, decisions, min_sources=5)
        self.assertEqual(report["suggested_scan_only_signatures"], [2099999])
        top = report["rules"][0]
        self.assertEqual((top["sid"], top["sources"], top["lone_share"], top["held_redirects"]), (2099999, 8, 1.0, 1))
        self.assertIn("2099999", noise.markdown(report))


class CaptureFingerprintTests(unittest.TestCase):
    def test_synthesize_rewrites_status_text(self):
        body = b"<title>Not found - CS</title><h1>404 Not found</h1>"
        out = capture.synthesize(body, 403, 404).decode()
        self.assertIn("403 Forbidden", out)
        self.assertNotIn("404", out)
        self.assertEqual(set(capture.STATUS_TEXT), {403, 404, 500})


if __name__ == "__main__":
    unittest.main()
