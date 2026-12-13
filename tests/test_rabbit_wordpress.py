"""WordPress decoy pack: valid, renders cleanly, and plays as a CTF-style trail."""
import json
import re
from pathlib import Path
import tempfile
import unittest

from defender.rabbit_hole import pool as pool_mod
from defender.rabbit_hole.config import DEFAULTS, load
from defender.rabbit_hole.render import Faker
from defender.rabbit_hole.web import WebEngine

PEER, LOCAL = ("127.0.0.1", 4000), ("10.10.10.2", 8084)


def write_config(directory: Path, industry: str = "wordpress") -> Path:
    raw = json.loads(json.dumps(DEFAULTS))
    raw.update({"project_root": str(directory), "secret_path": "rabbit.secret", "strategy": "jev"})
    raw["web"]["log_path"] = "web.jsonl"
    raw["web"]["plan_path"] = "plan.json"
    raw["organization"]["industry"] = industry
    path = directory / "rabbit-hole.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


class WordPressPackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.config = load(write_config(self.root))
        self.headers = {"X-Real-IP": "192.0.2.90", "User-Agent": "WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)"}

    def tearDown(self):
        self.tmp.cleanup()

    def get(self, engine, path, method="GET", body=b"", headers=None):
        return engine.handle(method, path, headers or self.headers, body, PEER, LOCAL)

    def test_pack_is_listed_and_valid(self):
        self.assertIn("wordpress", pool_mod.industries())
        self.assertEqual(self.config.problems(), [])
        web, shell = self.config.pool(), self.config.pool(protocol="shell")
        self.assertGreaterEqual(len([i for i in web.items if i.startswith("wp-")]), 12)
        self.assertGreaterEqual(len([i for i in shell.items if i.startswith("wp-sh-")]), 4)

    def test_every_item_renders_without_placeholders(self):
        f = Faker(self.config.secret(), "session", self.config.organization)
        for protocol in ("web", "shell"):
            pool = self.config.pool(protocol=protocol)
            for item in pool.items.values():
                choices = {n: pool.candidates(item, s)[:s.count] for n, s in item.slots.items()}
                out = pool_mod.render_item(item, f, choices, self.config.deployment_faker())
                self.assertNotIn("{{", out or "", item.id)
                if item.kind == "api":
                    json.loads(out)

    def test_paths_scanners_look_for_exist(self):
        paths = set(self.config.pool().by_path)
        for wanted in ("/wp-login.php", "/readme.html", "/xmlrpc.php", "/wp-json/wp/v2/users",
                       "/wp-content/debug.log", "/wp-config.php~", "/wp-content/uploads/",
                       "/wp-content/plugins/wp-file-manager/readme.txt"):
            self.assertIn(wanted, paths)

    def test_home_page_looks_like_wordpress(self):
        page = self.get(WebEngine(self.config), "/").body.decode()
        self.assertIn('content="WordPress 6.4.2"', page)
        self.assertIn("/wp-json/", page)
        self.assertIn("/wp-content/themes/", page)

    def test_general_home_page_is_unchanged(self):
        config = load(write_config(self.root, "general"))
        self.assertNotIn("WordPress", self.get(WebEngine(config), "/").body.decode())

    def test_login_leads_to_wp_admin_and_admin_points_to_a_backup_folder(self):
        engine = WebEngine(self.config)
        response = self.get(engine, "/wp-login.php", "POST", b"log=admin&pwd=hunter2&wp-submit=Log+In")
        self.assertEqual(response.status, 302)
        self.assertEqual(response.headers["Location"], "/wp-admin/index.php")
        page = self.get(engine, "/wp-admin/index.php").body.decode()
        folder = re.search(r'href="([^"]+/)">browse backup files', page).group(1)
        listing = self.get(engine, folder)
        self.assertEqual(listing.status, 200)
        self.assertIn("Index of", listing.body.decode())

    def test_readme_clue_is_followed_to_the_login(self):
        engine = WebEngine(self.config)
        self.assertIn("/wp-login.php", self.get(engine, "/readme.html").body.decode())
        response = self.get(engine, "/wp-login.php")
        self.assertEqual(response.status, 200)
        self.assertTrue(response.event.get("followed_clue"))
        self.assertEqual(response.event.get("clue_from"), "wp-readme")

    def test_debug_log_leads_to_a_config_file_that_opens(self):
        engine = WebEngine(self.config)
        text = self.get(engine, "/wp-content/debug.log").body.decode()
        target = re.search(r"copied config to (\S+) before migration", text).group(1)
        response = self.get(engine, target)
        self.assertEqual(response.status, 200)
        self.assertTrue(response.body.strip())
        self.assertTrue(response.event.get("followed_clue"))

    def test_users_api_enumerates_logins(self):
        users = json.loads(self.get(WebEngine(self.config), "/wp-json/wp/v2/users").body)
        self.assertEqual(users[0]["slug"], self.config.organization["admin_user"])
        self.assertEqual(len(users), 3)

    def test_wordpress_redirects_scanners_rely_on(self):
        engine = WebEngine(self.config)
        author = self.get(engine, "/?author=1")
        self.assertEqual(author.status, 302)
        admin = self.config.organization["admin_user"]
        self.assertEqual(author.headers["Location"], f"/author/{admin}/")
        self.assertEqual(author.headers["X-Redirect-By"], "WordPress")
        page = self.get(engine, author.headers["Location"])
        self.assertEqual(page.status, 200)
        self.assertIn(f"Author: {admin}", page.body.decode())
        login = self.get(engine, "/wp-admin/")
        self.assertEqual(login.status, 302)
        self.assertTrue(login.headers["Location"].startswith("/wp-login.php?redirect_to=https%3A%2F%2F"))
        self.assertEqual(self.get(engine, "/?author=2").status, 200)   # other ids: home page, like WP without posts

    def test_redirects_only_in_the_wordpress_pack(self):
        config = load(write_config(self.root, "general"))
        self.assertNotEqual(self.get(WebEngine(config), "/wp-admin/").status, 302)

    def test_admin_trail_reaches_plugins_users_and_phpmyadmin_export(self):
        engine = WebEngine(self.config)
        self.get(engine, "/wp-login.php", "POST", b"log=a&pwd=b")
        home = self.get(engine, "/wp-admin/index.php").body.decode()
        self.assertIn('href="/wp-admin/plugins.php"', home)
        plugins = self.get(engine, "/wp-admin/plugins.php")
        self.assertTrue(plugins.event.get("followed_clue"))
        text = plugins.body.decode()
        self.assertIn("Version 6.0", text)
        self.assertIn('href="/wp-admin/users.php"', text)
        users = self.get(engine, "/wp-admin/users.php").body.decode()
        self.assertGreaterEqual(users.count("<tr><td"), 6)
        response = self.get(engine, "/phpmyadmin/", "POST", b"pma_username=root&pma_password=x")
        self.assertEqual(response.headers["Location"], "/phpmyadmin/index.php")
        pma = self.get(engine, "/phpmyadmin/index.php").body.decode()
        export = re.search(r'Export of database [^:]+: <a href="([^"]+)"', pma).group(1)
        self.assertEqual(self.get(engine, export).status, 200)

    def test_wp_cron_is_empty_like_wordpress(self):
        response = self.get(WebEngine(self.config), "/wp-cron.php")
        self.assertEqual((response.status, response.body), (200, b""))


if __name__ == "__main__":
    unittest.main()
