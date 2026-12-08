"""Industry decoy packs and the richer fake-data generator for Rabbit Hole."""
import base64
import csv
from datetime import date
import io
import json
from pathlib import Path
import re
import tempfile
import unittest

from defender.rabbit_hole import pool as pool_mod
from defender.rabbit_hole import records
from defender.rabbit_hole.config import DEFAULTS, load, validate_raw
from defender.rabbit_hole.render import Faker, render
from defender.rabbit_hole.web import WebEngine

PROFILE = {"name": "Siam Union Co., Ltd.", "short_name": "siamu", "domain": "siamunion.co.th",
           "hostname": "web-prod-01", "admin_user": "sysadmin", "db_name": "siamu_erp",
           "internal_subnet": "10.20.0", "industry": "general"}
INDUSTRIES = ["hospital", "bank", "university", "ecommerce", "factory", "corporate"]


def faker(seed="s1", **profile):
    return Faker(b"test-secret", seed, {**PROFILE, **profile}, date(2026, 12, 3))


def citizen_ok(value: str) -> bool:
    digits = [int(c) for c in value.replace("-", "")]
    if len(digits) != 13:
        return False
    return (11 - sum(d * (13 - n) for n, d in enumerate(digits[:12])) % 11) % 10 == digits[12]


def write_config(directory: Path, industry: str) -> Path:
    raw = json.loads(json.dumps(DEFAULTS))
    raw.update({"project_root": str(directory), "secret_path": "rabbit.secret", "strategy": "jev"})
    raw["web"]["log_path"] = "web.jsonl"
    raw["web"]["plan_path"] = "plan.json"
    raw["organization"]["industry"] = industry
    path = directory / "rabbit-hole.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


class FakeDataTests(unittest.TestCase):
    def test_person_fields_are_consistent(self):
        f = faker()
        for index in range(40):
            p = f.person(index)
            self.assertTrue(citizen_ok(p["citizen_id"]), p["citizen_id"])
            self.assertTrue(p["email"].endswith("@siamunion.co.th"))
            self.assertRegex(p["phone"].replace(" ", "").replace("-", ""), r"^(\+66|0)\d{9}$")
            self.assertEqual(p["name_th"], f'{p["first_th"]} {p["last_th"]}')
            self.assertIn(p["title_th"], {"นาย", "นาง", "นางสาว"})
            if p["gender"] == "M":
                self.assertEqual(p["title_th"], "นาย")

    def test_one_username_rule_per_organisation(self):
        f = faker()
        shapes = {re.sub(r"[a-z]+", "a", f.person(i)["username"]) for i in range(30)}
        self.assertEqual(len(shapes), 1, shapes)

    def test_values_are_stable_per_session_and_differ_between_sessions(self):
        template = "{{person:3:name}} {{secret:human:x}} {{csv:orders:3}}"
        self.assertEqual(render(template, faker("a"), {}), render(template, faker("a"), {}))
        self.assertNotEqual(render(template, faker("a"), {}), render(template, faker("b"), {}))

    def test_variety_in_formats(self):
        f = faker()
        phones = {re.sub(r"\d", "9", f.person(i)["phone"]) for i in range(60)}
        passwords = {re.sub(r"[A-Za-z]+", "a", re.sub(r"\d+", "9", f.human_password(f"p{i}"))) for i in range(60)}
        self.assertGreaterEqual(len(phones), 3)
        self.assertGreaterEqual(len(passwords), 5)
        provinces = {f.address(f"a{i}")["province"] for i in range(60)}
        self.assertGreaterEqual(len(provinces), 6)

    def test_service_secret_shapes(self):
        f = faker()
        self.assertRegex(render("{{secret:bcrypt:a}}", f, {}), r"^\$2[yb]\$1[02]\$[./A-Za-z0-9]{53}$")
        self.assertRegex(render("{{secret:aws_key:a}}", f, {}), r"^AKIA[A-Z2-7]{16}$")
        self.assertRegex(render("{{secret:aws_secret:a}}", f, {}), r"^[A-Za-z0-9/+]{40}$")
        self.assertRegex(render("{{secret:uuid:a}}", f, {}),
                         r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertRegex(render("{{secret:amount:100:999999:a}}", f, {}), r"^\d{1,3}(,\d{3})*\.\d{2}$")
        token = render("{{secret:jwt:a}}", f, {})
        header, payload, _sig = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        self.assertIn("@", f.person(0)["email"])
        self.assertTrue(claims["iss"].endswith("siamunion.co.th"))
        self.assertGreater(claims["exp"], claims["iat"])
        self.assertTrue(citizen_ok(render("{{secret:citizen:a}}", f, {})))

    def test_citizen_id_first_digit_follows_age(self):
        f = faker()
        self.assertEqual(f.citizen_id("old", formatted=False, birth_year=1960)[0] in "358", True)
        self.assertIn(f.citizen_id("young", formatted=False, birth_year=2001)[0], "125")

    def test_departments_follow_industry(self):
        hospital = {faker(industry="hospital").person(i)["department"] for i in range(40)}
        self.assertTrue(hospital & {"Nursing", "Pharmacy", "Laboratory", "Emergency"})
        self.assertFalse(hospital & {"Treasury", "Credit"})


class RecordTests(unittest.TestCase):
    def test_every_preset_renders_as_csv_json_and_sql(self):
        f = faker(industry="hospital")
        for preset in records.PRESETS:
            rows = list(csv.DictReader(io.StringIO(render("{{csv:%s:25}}" % preset, f, {}))))
            self.assertEqual(len(rows), 25, preset)
            self.assertEqual(len(json.loads(render("{{json:%s:4}}" % preset, f, {}))), 4)
            sql = render("{{sql:%s:3}}" % preset, f, {})
            self.assertIn("CREATE TABLE", sql)
            self.assertEqual(sql.count("),\n(") + 1, 3)

    def test_rows_are_linked_across_files(self):
        f = faker()
        hns = {r["hn"] for r in records.rows(f, "patients", 61)}
        for rx in records.rows(f, "prescriptions", 40):
            self.assertIn(rx["hn"], hns)
        accounts = {r["account_no"] for r in records.rows(f, "accounts", 41)}
        for tx in records.rows(f, "transactions", 40):
            self.assertIn(tx["account_no"], accounts)
        self.assertEqual(render("{{row:patients:4:hn}}", f, {}), records.rows(f, "patients", 5)[4]["hn"])

    def test_patient_records_are_clinically_plausible(self):
        for row in records.rows(faker(), "patients", 200):
            if row["icd10"] == "O80":
                self.assertEqual(row["gender"], "หญิง")
            if row["age"] < 15:
                self.assertEqual(row["clinic"], "OPD กุมารเวช")
                self.assertIn(row["title"], {"ด.ช.", "ด.ญ."})
            if row["citizen_id"]:
                self.assertTrue(citizen_ok(row["citizen_id"]))

    def test_exports_have_some_blank_cells(self):
        rows = records.rows(faker(), "staff", 120)
        self.assertTrue(any(not r["phone"] for r in rows))
        self.assertTrue(any(r["phone"] for r in rows))

    def test_unknown_preset_and_field_are_rejected(self):
        with self.assertRaises(KeyError):
            render("{{csv:nothing:3}}", faker(), {})
        with self.assertRaises(KeyError):
            render("{{person:1:nope}}", faker(), {})


class IndustryPackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_all_packs_are_listed_and_valid(self):
        self.assertTrue(set(INDUSTRIES) <= set(pool_mod.industries()))
        for industry in INDUSTRIES:
            config = load(write_config(self.root, industry))
            self.assertEqual(config.problems(), [], industry)
            web, shell = config.pool(), config.pool(protocol="shell")
            prefix = {"hospital": "hos-", "bank": "bank-", "university": "uni-", "ecommerce": "ec-",
                      "factory": "fac-", "corporate": "corp-"}[industry]
            self.assertGreaterEqual(len([i for i in web.items if i.startswith(prefix)]), 7)
            self.assertGreaterEqual(len([i for i in shell.items if i.startswith(prefix)]), 4)

    def test_every_pack_item_renders_without_placeholders(self):
        for industry in INDUSTRIES:
            config = load(write_config(self.root, industry))
            f = Faker(config.secret(), "session", config.organization)
            for protocol in ("web", "shell"):
                pool = config.pool(protocol=protocol)
                for item in pool.items.values():
                    choices = {name: pool.candidates(item, slot)[:slot.count] for name, slot in item.slots.items()}
                    out = pool_mod.render_item(item, f, choices, config.deployment_faker())
                    self.assertNotIn("{{", out or "", item.id)
                    if item.kind == "api":
                        json.loads(out)

    def test_general_pool_does_not_include_packs(self):
        config = load(write_config(self.root, "general"))
        self.assertFalse([i for i in config.pool().items if i.startswith(("hos-", "bank-", "ec-"))])

    def test_unknown_industry_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_raw({"organization": {**PROFILE, "industry": "casino"}})
        with self.assertRaises(pool_mod.PoolError):
            pool_mod.load_pool(industry="../web")

    def test_login_leads_to_the_pack_home_page(self):
        config = load(write_config(self.root, "hospital"))
        engine = WebEngine(config)
        headers = {"X-Real-IP": "192.0.2.80", "User-Agent": "curl/8"}
        response = engine.handle("POST", "/his/", headers, b"username=a&password=b",
                                 ("127.0.0.1", 4000), ("10.10.10.2", 8084))
        self.assertEqual(response.status, 302)
        self.assertEqual(response.headers["Location"], "/his/main.php")
        page = engine.handle("GET", "/his/main.php", headers, b"", ("127.0.0.1", 4000), ("10.10.10.2", 8084))
        self.assertIn("/his/report/export/", page.body.decode())

    def test_bearer_token_from_config_opens_the_fhir_api(self):
        config = load(write_config(self.root, "hospital"))
        engine = WebEngine(config)
        headers = {"X-Real-IP": "192.0.2.81", "User-Agent": "curl/8"}
        peer, local = ("127.0.0.1", 4000), ("10.10.10.2", 8084)
        denied = engine.handle("GET", "/fhir/Patient", headers, b"", peer, local)
        self.assertEqual(denied.status, 401)
        leaked = engine.handle("GET", "/his/config/connect.inc.php.bak", headers, b"", peer, local).body.decode()
        token = re.search(r"\$fhir_token = '([^']+)'", leaked).group(1)
        bundle = engine.handle("GET", "/fhir/Patient", {**headers, "Authorization": "Bearer " + token}, b"",
                               peer, local)
        self.assertEqual(bundle.status, 200)
        self.assertEqual(json.loads(bundle.body)["resourceType"], "Bundle")


class ApiClueTests(unittest.TestCase):
    """Data APIs carry a clue to a further export, and stay valid JSON both when the
    clue is filled and when it is blank (depth limit reached)."""

    def test_api_items_render_valid_json_with_and_without_their_clue(self):
        seen = 0
        for industry in pool_mod.industries():
            f = faker(industry=industry)
            pool = pool_mod.load_pool(faker=f, industry=industry)
            self.assertEqual(pool.problems(DEFAULTS["limits"], {**PROFILE, "industry": industry}), [], industry)
            for item in pool.items.values():
                if item.kind != "api":
                    continue
                for slot in item.slots.values():
                    candidates = pool.candidates(item, slot)
                    self.assertGreaterEqual(len(candidates), slot.count, f"{industry}:{item.id}.{slot.name}")
                full = {name: pool.candidates(item, slot)[:slot.count] for name, slot in item.slots.items()}
                for choices in (full, {}):
                    body = pool_mod.render_item(item, f, choices, f)
                    json.loads(body)  # raises if the clue broke the JSON
                    seen += 1
        self.assertGreater(seen, 20)

    def test_data_apis_are_no_longer_dead_ends(self):
        expected = {"general": {"api-invoices"}, "bank": {"bank-accounts-api", "bank-txn-api"},
                    "ecommerce": {"ec-orders-api"}, "hospital": {"hos-fhir-patient"}}
        for industry, ids in expected.items():
            pool = pool_mod.load_pool(industry=industry)
            for item_id in ids:
                self.assertIn("export", pool.items[item_id].slots, item_id)

if __name__ == "__main__":
    unittest.main()
