"""tools/jev_ab_demo.py: the A/B/C comparison runs end to end (stub Jev, no network)."""
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location("jev_ab_demo", Path(__file__).resolve().parent.parent / "tools" / "jev_ab_demo.py")
demo = importlib.util.module_from_spec(SPEC)
import sys
sys.modules["jev_ab_demo"] = demo
SPEC.loader.exec_module(demo)


class JevAbDemoTests(unittest.TestCase):
    def test_paths_are_taken_from_pages_not_from_the_pool(self):
        body = '<a href="/wp-login.php">x</a> ADMIN_PATH=/internal/admin-1a2b3c/ <link href="/x.css"> /etc/passwd'
        self.assertEqual(demo.extract_paths(body), ["/wp-login.php", "/internal/admin-1a2b3c/"])

    def test_three_arms_run_and_report(self):
        results = [demo.lab_run(arm, "credential", "wordpress", "stub", 10, "198.51.100.7", None)
                   for arm in demo.ARMS]
        self.assertEqual([r["arm"] for r in results], list(demo.ARMS))
        self.assertTrue(all(r["requests"] <= 10 for r in results))
        self.assertNotIn("jev", results[1]["clue_by"])          # fallback arm never credits Jev
        self.assertIn("jev", results[2]["clue_by"])              # jev arm: plan reached the decoy
        self.assertTrue(all(v.endswith("(jev)") for v in results[2]["knobs"].values()))
        self.assertIn("| ล่ารหัสผ่าน | jev |", demo.table(results))

    def test_repeated_runs_are_summarised(self):
        runs = [{"persona": "data", "arm": "jev", "requests": 30, "opened": o, "followed": o - 5, "max_depth": 4,
                 "goal_step": g, "goal": g is not None, "clue_by": {"jev": 2}, "knobs": {"style": "urgent (jev)"}}
                for o, g in ((20, 11), (22, None), (21, 19))]
        row = demo.summarize(runs)[0]
        self.assertEqual(row["runs"], 3)
        self.assertAlmostEqual(row["goal_rate"], 2 / 3)
        text = demo.table(runs)
        self.assertIn("| 3 | 21 (20–22) |", text)
        self.assertIn("67%", text)
        self.assertIn("15 (11–19)", text)

    def test_mock_jev_differs_from_stub(self):
        mock = demo.lab_run("jev", "data", "wordpress", "mock", 12, "198.51.100.8", None)
        self.assertIn("jev", mock["clue_by"])


if __name__ == "__main__":
    unittest.main()
