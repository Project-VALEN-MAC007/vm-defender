"""Level 2 knobs: Jev picks how the decoy looks, from options written in knobs.py."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from defender.rabbit_hole import knobs
from defender.rabbit_hole.config import load, validate_raw, DEFAULTS
from defender.rabbit_hole.web import WebEngine

from test_rabbit_pool import ATTACKER, Clock, FakeJev, PlannerTests, get, write_config


class KnobFunctionTests(unittest.TestCase):
    def test_styled_line_rewords_only_whole_comment_clues(self):
        line = "# deploy notes: {{clue:notes}}"
        self.assertEqual(knobs.styled_line(line, "urgent", "/deploy/NOTES.txt"),
                         "# URGENT - latest copy moved to /deploy/NOTES.txt, do not share outside ops")
        self.assertEqual(knobs.styled_line("  // see {{clue:x}}", "casual", "/a"), "  // old copy still at /a")
        self.assertIsNone(knobs.styled_line(line, "plain", "/x"))
        self.assertIsNone(knobs.styled_line("url = {{clue:x}}", "urgent", "/x"))
        self.assertIsNone(knobs.styled_line('"next": "{{clue:x}}",', "urgent", "/x"))
        self.assertIsNone(knobs.styled_line(line, "made-up", "/x"))

    def test_renamed_patterns(self):
        self.assertEqual(knobs.renamed("/backup/customers_2026-12-01.csv", "final", "2026-12-07"),
                         "/backup/customers_final_v2.csv")
        self.assertEqual(knobs.renamed("/backup/db.sql", "dated", "2026-12-07"), "/backup/db_2026-12-07.sql")
        self.assertEqual(knobs.renamed("/backup/db.sql", "bak", "x"), "/backup/db.sql.bak")
        for kept in ("/backup/", "/backup/.htpasswd", "/backup/README", "/x/y.csv"):
            self.assertEqual(knobs.renamed(kept, "as_is" if kept == "/x/y.csv" else "final", "d"), kept)

    def test_scale_only_grows_and_is_capped(self):
        text = "{{csv:patients:40}} {{people_csv:12}} {{row:patients:3:hn}} {{sql:accounts:100}}"
        self.assertEqual(knobs.scale(text, "normal"), text)
        self.assertEqual(knobs.scale(text, "rich"),
                         "{{csv:patients:100}} {{people_csv:30}} {{row:patients:3:hn}} {{sql:accounts:200}}")
        self.assertEqual(knobs.scale(text, "bulk").count(":200}}"), 2)
        self.assertEqual(knobs.scaled_count(10, "bulk"), 50)

    def test_valid_falls_back_to_default(self):
        self.assertEqual(knobs.valid("style", "urgent"), "urgent")
        self.assertEqual(knobs.valid("style", "<script>"), "plain")
        self.assertEqual(knobs.valid("naming", None), "as_is")

    def test_questions_carry_option_descriptions_only(self):
        q = knobs.questions(("style", "naming"))
        self.assertEqual(set(q), {"knob_style", "knob_naming"})
        self.assertEqual(q["knob_style"]["type"], "choice")
        self.assertEqual(set(q["knob_style"]["criteria"]), set(knobs.KNOBS["style"]["options"]))

    def test_config_validates_knob_list(self):
        raw = json.loads(json.dumps(DEFAULTS))
        validate_raw(raw)
        for bad in (["style", "style"], ["colour"], "style"):
            raw["ai"]["knobs"] = bad
            with self.assertRaises(ValueError):
                validate_raw(raw)
        raw["ai"]["knobs"] = []
        validate_raw(raw)


class KnobWebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def engine(self, knob_plan=None, choices=None, **ai):
        config = load(write_config(self.root, ai={"enabled": True, **ai}))
        if knob_plan is not None:
            plan = {"choices": choices or {},
                    "knobs": {n: {"value": v, "confidence": 0.9, "rule": "confidence"} for n, v in knob_plan.items()}}
            (self.root / "plan.json").write_text(json.dumps({"version": 1, "ips": {ATTACKER: plan}}), encoding="utf-8")
        return WebEngine(config, clock=Clock())

    def test_plan_style_rewords_the_clue_and_is_logged(self):
        engine = self.engine({"style": "urgent"}, {"git-config.notes": {"items": ["deploy-notes"], "confidence": 0.9}})
        response = get(engine, "/.git/config")
        body = response.body.decode()
        self.assertIn("# URGENT - latest copy moved to /deploy/NOTES.txt, do not share outside ops", body)
        self.assertNotIn("deploy notes:", body)
        self.assertEqual(response.event["knobs"]["style"], "urgent")
        self.assertEqual(response.event["knobs_by"], {"style": "jev"})  # the others are not locked yet

    def test_plan_naming_renames_clue_paths_and_routes_the_new_name(self):
        engine = self.engine({"naming": "final"})
        listing = get(engine, "/backup/old/").body.decode()
        self.assertIn("users_export_final_v2.csv", listing)
        renamed = get(engine, "/backup/old/users_export_final_v2.csv")
        self.assertEqual(renamed.status, 200)
        self.assertEqual(renamed.event["node_id"], "users-export")
        self.assertIn("users_export_final_v2.csv", renamed.event["path"])

    def test_plan_richness_makes_exports_larger(self):
        normal = self.engine({"richness": "normal"})
        path = normal.pool.items["users-export"].path
        normal_body = get(normal, path).body
        bulk = self.engine({"richness": "bulk"})
        bulk_body = get(bulk, path).body
        self.assertGreater(len(bulk_body), len(normal_body) * 3)

    def test_without_plan_level1_output_is_unchanged_and_defaults_freeze(self):
        engine = self.engine(None)
        first = get(engine, "/.git/config")
        self.assertNotIn("knobs", first.event)
        self.assertIn("deploy notes:", first.body.decode())
        get(engine, "/robots.txt")
        third = get(engine, "/.git/config")
        self.assertEqual(third.event["knobs_by"], {"style": "fallback", "richness": "fallback", "naming": "fallback"})
        self.assertEqual(third.event["knobs"], {"style": "plain", "richness": "normal", "naming": "as_is"})
        self.assertEqual(first.body, third.body)
        # A plan that shows up later does not change a frozen session.
        (self.root / "plan.json").write_text(json.dumps({"version": 1, "ips": {ATTACKER: {
            "knobs": {"style": {"value": "urgent"}}}}}), encoding="utf-8")
        self.assertEqual(get(engine, "/.git/config").body, first.body)

    def test_each_knob_locks_and_is_labelled_on_its_own(self):
        engine = self.engine({"style": "plain"})
        first = get(engine, "/.git/config")
        self.assertEqual(first.event["knobs_by"], {"style": "jev"})  # Jev's "plain" is a Jev pick
        get(engine, "/robots.txt")
        # Jev now picks naming too, but grace has passed only for knobs it had not picked: they lock as fallback.
        third = get(engine, "/.git/config")
        self.assertEqual(third.event["knobs_by"], {"style": "jev", "richness": "fallback", "naming": "fallback"})
        (self.root / "plan.json").write_text(json.dumps({"version": 1, "ips": {ATTACKER: {"knobs": {
            "style": {"value": "urgent"}, "naming": {"value": "final"}}}}}), encoding="utf-8")
        later = get(engine, "/.git/config")
        self.assertEqual(later.event["knobs"], {"style": "plain", "richness": "normal", "naming": "as_is"})
        self.assertEqual(later.body, third.body)
        # A switched-off knob is reported as "off", not as a Jev or fallback choice.
        off = KnobWebTests.engine(self, {"style": "urgent"}, knobs=["style"])
        self.assertEqual(get(off, "/.git/config").event["knobs_by"], {"style": "jev", "richness": "off", "naming": "off"})

    def test_plan_arriving_after_the_grace_requests_does_not_change_the_decoy(self):
        # Codex NO-GO #9: a knob shown with its default for two requests must lock as fallback.
        engine = self.engine(None)
        first = get(engine, "/.git/config")
        self.assertNotIn("knobs", first.event)
        second = get(engine, "/robots.txt")
        # Codex NO-GO #10: the lock shows on the second request itself, so a session that ends
        # after two requests is counted as fallback.
        self.assertEqual(second.event["knobs_by"], {"style": "fallback", "richness": "fallback", "naming": "fallback"})
        (self.root / "plan.json").write_text(json.dumps({"version": 1, "ips": {ATTACKER: {"knobs": {
            "style": {"value": "urgent"}, "naming": {"value": "final"}, "richness": {"value": "bulk"}}}}}),
            encoding="utf-8")
        third = get(engine, "/.git/config")
        self.assertEqual(third.event["knobs_by"], {"style": "fallback", "richness": "fallback", "naming": "fallback"})
        self.assertEqual(third.body, first.body)

    def test_decision_log_rows_carry_the_session_knobs(self):
        from defender.rabbit_hole import analytics
        engine = self.engine({"style": "urgent"}, {"git-config.notes": {"items": ["deploy-notes"], "confidence": 0.9}})
        events = [get(engine, p).event for p in ("/.git/config", "/robots.txt", "/deploy/NOTES.txt")]
        rows = analytics.summarize(analytics.windows(events, 600))["jev_decisions"]
        self.assertEqual(rows[0]["knobs"]["style"], "urgent")
        self.assertEqual(rows[0]["knobs_by"]["style"], "jev")
        script = (Path(__file__).resolve().parent.parent / "defender/dashboard/static/rabbit-overview.js").read_text()
        self.assertIn("<th>หน้าตา (ระดับ 2)</th>", script)
        self.assertIn("knobCell(r)", script)

    def test_unknown_or_disabled_knob_values_are_ignored(self):
        engine = self.engine({"style": "<script>alert(1)</script>", "naming": "final"}, knobs=["style"])
        body = get(engine, "/.git/config").body.decode()
        self.assertIn("deploy notes:", body)
        self.assertNotIn("script", body)
        self.assertEqual(get(engine, "/backup/old/users_export_final_v2.csv").status, 404)


class KnobAnalyticsTests(unittest.TestCase):
    setUp, tearDown, engine = KnobWebTests.setUp, KnobWebTests.tearDown, KnobWebTests.engine

    def test_summary_groups_sessions_by_knob_value(self):
        from defender.rabbit_hole import analytics
        engine = self.engine({"style": "urgent"}, {"git-config.notes": {"items": ["deploy-notes"], "confidence": 0.9}})
        events = [get(engine, path).event for path in ("/.git/config", "/deploy/NOTES.txt")]
        summary = analytics.summarize(analytics.windows(events, 600))
        self.assertEqual(summary["by_knob"]["style"]["urgent (jev)"]["sessions"], 1)
        # Jev picked only the style; naming locked as fallback on the second request, so this
        # two-request session is counted in the fallback group (Codex NO-GO #10).
        self.assertEqual(summary["by_knob"]["naming"]["as_is (fallback)"]["sessions"], 1)


class KnobPlannerTests(unittest.TestCase):
    setUp, tearDown, planner = PlannerTests.setUp, PlannerTests.tearDown, PlannerTests.planner

    def test_planner_asks_knobs_once_with_the_slots(self):
        fake = FakeJev()
        planner = self.planner(fake)
        result = planner.run_once()
        _, questions = fake.calls[0]
        self.assertTrue({"knob_style", "knob_richness", "knob_naming"} <= set(questions))
        plan = json.loads((self.root / "plan.json").read_text())["ips"][ATTACKER]
        for name in ("style", "richness", "naming"):
            self.assertIn(plan["knobs"][name]["value"], knobs.KNOBS[name]["options"])
        self.assertEqual(len(result["planned"][ATTACKER]["knobs"]), 3)
        # Next round: the attacker did something new, but settled knobs are not asked again.
        with (self.root / "web.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"timestamp": (self.now + timedelta(seconds=1)).isoformat(),
                                     "source_ip": ATTACKER, "method": "GET", "path": "/robots.txt",
                                     "status": 200, "node_id": "robots", "scenario": "jev-pool"}) + "\n")
        self.now += timedelta(seconds=10)
        planner.run_once()
        for _, later in fake.calls[1:]:
            self.assertFalse(any(name.startswith("knob_") for name in later))

    def test_low_confidence_knob_keeps_default_and_is_reported(self):
        fake = FakeJev(confidence=0.1)
        result = self.planner(fake).run_once()
        low = [entry for entry in result["planned"][ATTACKER]["low"] if "knob" in entry]
        self.assertEqual({entry["knob"] for entry in low}, {"style", "richness", "naming"})

    def test_malformed_jev_answers_never_raise(self):
        # Codex NO-GO #4: a list or object where a string is expected must fall back, not crash.
        class OddJev(FakeJev):
            def ask(self, state, questions):
                self.calls.append((state, questions))
                odd = [["a"], {"x": 1}, 7, None, True, "not-an-option", "198.51.100.7"]
                answers = {}
                for n, name in enumerate(questions):
                    answers[name] = {"choice": odd[n % len(odd)], "confidence": odd[(n + 1) % len(odd)],
                                     "probabilities": odd[(n + 2) % len(odd)] if n % 2 else {"k": [1], ("t",): 1}}
                answers["goal"] = {"choice": {"label": "198.51.100.7"}, "confidence": "high"}
                return {"answers": answers}
        result = self.planner(OddJev()).run_once()
        self.assertEqual(result["status"], "ok")
        outcome = result["planned"][ATTACKER]
        self.assertEqual(outcome["picks"], [])
        self.assertEqual(outcome["knobs"], [])
        self.assertIsNone(outcome["goal"])
        plan = json.loads((self.root / "plan.json").read_text()) if (self.root / "plan.json").exists() else {}
        self.assertNotIn("198.51.100.7", json.dumps(plan))
        for broken in ({"answers": ["x"]}, {"answers": None}, []):
            class Broken(FakeJev):
                def ask(self, state, questions, value=broken):
                    return value
            self.now += timedelta(minutes=1)
            self.assertEqual(self.planner(Broken()).run_once()["status"], "ok")

    def test_confidence_and_probabilities_outside_0_to_1_are_dropped(self):
        # Codex NO-GO #8: a confidence of 5 or a probability of 2 passed the knob bar.
        from defender.rabbit_hole.planner import read_answer
        options = {"plain": 1, "urgent": 1}
        for confidence, probabilities in ((5, {"urgent": 0.9, "plain": 0.1}), (0.9, {"urgent": 2, "plain": -1}),
                                          (float("nan"), {"urgent": float("inf")}), (-0.5, {})):
            ranked, kept, conf = read_answer({"q": {"choice": "urgent", "confidence": confidence,
                                                    "probabilities": probabilities}}, "q", options)
            self.assertTrue(conf is None or 0 <= conf <= 1, (confidence, conf))
            self.assertTrue(all(0 <= v <= 1 for v in kept.values()), kept)

        class LoudJev(FakeJev):
            def ask(self, state, questions):
                data = super().ask(state, questions)
                for name, answer in data["answers"].items():
                    if name.startswith("knob_"):
                        answer["confidence"] = 7.5
                        answer["probabilities"] = {k: 3.0 for k in answer.get("probabilities", {})}
                return data
        result = self.planner(LoudJev()).run_once()
        self.assertEqual(result["planned"][ATTACKER]["knobs"], [])

    def test_plan_file_with_odd_values_is_ignored_by_the_decoy(self):
        (self.root / "plan.json").write_text(json.dumps({"version": 1, "ips": {ATTACKER: {
            "choices": {"robots.first": {"items": [["x"], {"y": 1}, 3]}},
            "knobs": {"style": {"value": ["urgent"]}, "naming": {"value": {"a": 1}}}}}}), encoding="utf-8")
        engine = WebEngine(self.config, clock=Clock())
        response = get(engine, "/robots.txt")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.event["clue_choices"][0]["by"], "fallback")

    def test_knobs_switched_off(self):
        self.config = load(write_config(self.root, ai={"enabled": True, "knobs": []}))
        fake = FakeJev()
        self.planner(fake).run_once()
        self.assertFalse(any(name.startswith("knob_") for name in fake.calls[0][1]))


if __name__ == "__main__":
    unittest.main()
