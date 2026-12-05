"""The full ET Open rule file for HTTP, HTTPS/TLS, SSH and Telnet, and how the
Decision Engine scores it (rule risk, server replies, one request matching many rules)."""
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import unittest

from defender.decision_engine.adaptive_defender.models import RESPONSE_SIDS, Event
from defender.decision_engine.adaptive_defender.risk import RiskEngine

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "defender/suricata/rules/et-open-selected.rules"
MANIFEST = ROOT / "defender/suricata/et-open-manifest.json"
RESPONSES = ROOT / "defender/suricata/et-open-response-sids.json"
NOW = datetime(2026, 12, 4, 3, tzinfo=timezone.utc)

spec = importlib.util.spec_from_file_location("build_et_open", ROOT / "tools/build_et_open.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def load_rules():
    rules = []
    for number, line in enumerate(RULES.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        rule = builder.parse_rule(line)
        rule["line"] = number
        rules.append(rule)
    return rules


class RuleFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules()
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        cls.by_sid = {r["sid"]: r for r in cls.rules}

    def test_every_line_is_an_enabled_alert_rule(self):
        self.assertGreater(len(self.rules), 5000)
        for rule in self.rules:
            self.assertTrue(rule["enabled"])
            self.assertEqual(rule["action"], "alert", rule["sid"])
            self.assertTrue(rule["text"].endswith(";)"), rule["sid"])

    def test_sids_are_unique_and_match_the_manifest(self):
        sids = [r["sid"] for r in self.rules]
        self.assertEqual(len(sids), len(set(sids)), "duplicate SID in rule file")
        self.assertEqual(len(sids), self.manifest["rule_count"])
        self.assertEqual({e["sid"] for e in self.manifest["rules"]}, set(sids))
        for entry in self.manifest["rules"]:
            text = self.by_sid[entry["sid"]]["text"]
            expected = entry.get("local_rule_sha256") or entry["rule_sha256"]
            self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), expected, entry["sid"])
            self.assertEqual(self.by_sid[entry["sid"]]["rev"], entry["rev"])

    def test_no_two_rules_have_the_same_detection(self):
        keys = {}
        for rule in self.rules:
            key = builder.detection_key(rule)
            self.assertNotIn(key, keys, f"SID {rule['sid']} duplicates SID {keys.get(key)}")
            keys[key] = rule["sid"]

    def test_every_checked_flowbit_is_set_by_a_rule_in_the_file(self):
        setters = set()
        for rule in self.rules:
            setters |= builder.flowbit_ops(rule)[0]
        for rule in self.rules:
            missing = builder.flowbit_ops(rule)[1] - setters
            self.assertFalse(missing, f"SID {rule['sid']} needs {missing}")

    def test_scope_is_the_four_services_on_our_servers(self):
        services = {e["service"] for e in self.manifest["rules"] if e["role"] != "dependency"}
        self.assertTrue(services <= {"http", "tls", "ssh", "telnet", "http+ssh+tls"}, services)
        for name in ("http", "tls", "ssh", "telnet"):
            self.assertTrue(any(e["service"] == name for e in self.manifest["rules"]), name)

    def test_no_outbound_or_client_side_rules(self):
        roles = {e["sid"]: e["role"] for e in self.manifest["rules"]}
        for rule in self.rules:
            direction = builder.direction_role(rule)
            self.assertIn(direction, {"inbound", "response"}, rule["sid"])
            if roles[rule["sid"]] != "dependency":
                self.assertEqual(direction, roles[rule["sid"]], rule["sid"])

    def test_previous_default_rules_are_kept(self):
        for sid in builder.LEGACY_SIDS:
            self.assertIn(sid, self.by_sid)
        libssh = self.by_sid[2006546]["text"]
        self.assertIn('ssh.software; content:"libssh"; nocase;', libssh)
        self.assertIn("trap_adapted ssh_software_buffer", libssh)

    def test_no_collision_with_trap_candidate_sids(self):
        reserved = set(builder.RESERVED_SIDS)
        for path in (ROOT / "tests/fixtures").glob("*.json"):
            reserved |= {int(s) for s in re.findall(r'"expected_sid":\s*(\d+)', path.read_text(encoding="utf-8"))}
        self.assertFalse(reserved & set(self.by_sid))

    def test_reply_sid_list_matches_the_rules(self):
        listed = set(json.loads(RESPONSES.read_text(encoding="utf-8"))["sids"])
        self.assertTrue(listed <= set(self.by_sid))
        replies = {e["sid"] for e in self.manifest["rules"] if e["role"] == "response"}
        self.assertTrue(replies <= listed)
        self.assertTrue(listed <= RESPONSE_SIDS)


def alert(sid=2006446, src="198.51.100.7", dst="10.0.0.5", sport=51000, dport=80, flow_id=1, tx_id=0,
          signature="ET WEB_SERVER test", severity=1, signature_severity="Major", **extra):
    raw = {"timestamp": "2026-12-04T03:00:00+00:00", "event_type": "alert", "src_ip": src, "dest_ip": dst,
           "src_port": sport, "dest_port": dport, "flow_id": flow_id, "tx_id": tx_id, "app_proto": "http",
           "alert": {"signature_id": sid, "signature": signature, "severity": severity,
                     "metadata": {"signature_severity": [signature_severity]}}}
    raw.update(extra)
    return raw


class EngineScoringTests(unittest.TestCase):
    def engine(self):
        return RiskEngine({"monitor": 15, "redirect": 40}, 1, 1800, lambda: NOW)

    def test_reply_alert_is_charged_to_the_client(self):
        sid = sorted(RESPONSE_SIDS - {2100492, 2101251})[0]
        event = Event.from_eve(alert(sid=sid, src="10.0.0.5", dst="198.51.100.7", sport=80, dport=51000))
        self.assertEqual(event.source_ip, "198.51.100.7")
        event = Event.from_eve(alert(sid=sid, src="10.0.0.5", dst="198.51.100.7", sport=80, dport=51000,
                                     direction="to_client"))
        self.assertEqual(event.source_ip, "198.51.100.7")

    def test_request_alert_is_not_flipped_even_for_a_reply_sid(self):
        sid = sorted(RESPONSE_SIDS - {2100492, 2101251})[0]
        event = Event.from_eve(alert(sid=sid, direction="to_server"))
        self.assertEqual(event.source_ip, "198.51.100.7")

    def test_reply_on_the_https_inspection_hop_uses_the_trusted_header(self):
        sid = sorted(RESPONSE_SIDS - {2100492, 2101251})[0]
        raw = alert(sid=sid, src="127.0.0.1", dst="127.0.0.2", sport=18443, dport=40000, in_iface="lo")
        raw["alert"]["xff"] = "203.0.113.9"
        event = Event.from_eve(raw)
        self.assertEqual((event.source_ip, event.protocol), ("203.0.113.9", "https"))

    def test_many_rules_on_one_request_count_once(self):
        engine = self.engine()
        first = engine.decide(Event.from_eve(alert(sid=2006446, severity=1)))
        second = engine.decide(Event.from_eve(alert(sid=2053468, severity=1)))
        third = engine.decide(Event.from_eve(alert(sid=2049400, severity=2)))
        self.assertEqual(first.risk_score, second.risk_score)
        self.assertEqual(second.risk_score, third.risk_score)
        self.assertIn("same_request_already_counted", second.reason)
        other_request = engine.decide(Event.from_eve(alert(sid=2006446, tx_id=1)))
        self.assertGreater(other_request.risk_score, first.risk_score)

    def test_higher_rule_on_the_same_request_adds_only_the_difference(self):
        engine = self.engine()
        low = engine.decide(Event.from_eve(alert(sid=2031502, severity=3, signature="ET INFO env",
                                                 signature_severity="Informational")))
        high = engine.decide(Event.from_eve(alert(sid=2006446, severity=1)))
        self.assertEqual(high.risk_score, 40.0)
        self.assertLess(low.risk_score, high.risk_score)

    def test_rule_risk_from_signature_severity(self):
        info = self.engine().decide(Event.from_eve(alert(signature="ET INFO x", severity=2,
                                                         signature_severity="Informational")))
        minor = self.engine().decide(Event.from_eve(alert(signature="ET HUNTING x", severity=2,
                                                          signature_severity="Minor")))
        critical = self.engine().decide(Event.from_eve(alert(signature="ET EXPLOIT x", severity=3,
                                                             signature_severity="Critical")))
        scan = self.engine().decide(Event.from_eve(alert(signature="ET SCAN x", severity=2,
                                                         signature_severity="Informational")))
        self.assertEqual(info.risk_score, 10.0)
        self.assertEqual(minor.risk_score, 15.0)
        self.assertEqual(critical.risk_score, 45.0)
        self.assertEqual(critical.action, "redirect_web")
        self.assertEqual(scan.risk_score, 30.0)  # attack categories keep the classtype score


if __name__ == "__main__":
    unittest.main()
