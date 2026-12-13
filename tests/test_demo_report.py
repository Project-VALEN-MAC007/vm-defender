"""tools/demo_report.py credits alerts and decisions to the tool whose time window holds them."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("demo_report", Path(__file__).resolve().parent.parent / "tools" / "demo_report.py")
report = importlib.util.module_from_spec(SPEC)
sys.modules["demo_report"] = report
SPEC.loader.exec_module(report)
IP = "10.31.7.99"


def jsonl(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return str(path)


class DemoReportTests(unittest.TestCase):
    def test_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            timeline = jsonl(d / "t.jsonl", [
                {"tool": "wpscan", "event": "start", "time": "2026-12-14T10:00:00.000Z", "cmd": "wpscan"},
                {"tool": "wpscan", "event": "end", "time": "2026-12-14T10:01:00.000Z", "cmd": "wpscan"},
                {"tool": "nikto", "event": "skipped", "time": "2026-12-14T10:01:10.000Z", "cmd": "nikto"},
                {"tool": "sqlmap", "event": "start", "time": "2026-12-14T10:02:00.000Z", "cmd": "sqlmap"},
                {"tool": "sqlmap", "event": "end", "time": "2026-12-14T10:03:00.000Z", "cmd": "sqlmap"}])
            eve = jsonl(d / "eve.json", [
                {"timestamp": "2026-12-14T10:00:05+00:00", "event_type": "alert", "src_ip": IP,
                 "alert": {"signature_id": 2020338, "signature": "ET WEB_SERVER WPScan User Agent"}},
                {"timestamp": "2026-12-14T10:01:05+00:00", "event_type": "alert", "src_ip": IP,      # within grace
                 "alert": {"signature_id": 2020338, "signature": "ET WEB_SERVER WPScan User Agent"}},
                {"timestamp": "2026-12-14T10:02:30+00:00", "event_type": "alert", "src_ip": IP,
                 "alert": {"signature_id": 2006446, "signature": "UNION SELECT"}},
                {"timestamp": "2026-12-14T10:02:31+00:00", "event_type": "alert", "src_ip": "10.0.0.1",
                 "alert": {"signature_id": 1, "signature": "other host"}}])
            decisions = jsonl(d / "d.jsonl", [
                {"start_time": "2026-12-14T10:00:06+00:00", "source_ip": IP, "action": "redirect_web", "risk_score": 40}])
            web = jsonl(d / "w.jsonl", [
                {"timestamp": "2026-12-14T10:00:20+00:00", "event": "rabbit_hole.web", "source_ip": IP,
                 "node_id": "wp-users-api", "status": 200}])
            with contextlib.redirect_stdout(io.StringIO()) as out:
                report.main(["--timeline", timeline, "--ip", IP, "--eve", eve, "--decisions", decisions, "--web", web])
            text = out.getvalue()
            self.assertIn("| wpscan | 2020338 ×2 | 40 | redirect_web ×1 | 1 | wp-users-api |", text)
            self.assertIn("| nikto | (ไม่ได้รัน", text)
            self.assertIn("| sqlmap | 2006446 ×1 | - | - | 0 | - |", text)
            self.assertNotIn("other host", text)


if __name__ == "__main__":
    unittest.main()
