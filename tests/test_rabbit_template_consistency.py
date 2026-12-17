"""Offline checks for the built-in TRAP templates (no API calls or VM)."""
from html.parser import HTMLParser
import re
import unittest
from urllib.parse import urlsplit

from defender.rabbit_hole.pool import load_pool


class LinkCheck(HTMLParser):
    def __init__(self):
        super().__init__()
        self.external = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in {"href", "src", "action", "formaction"} and value:
                url = urlsplit(value.strip().replace("\\", "/"))
                if url.scheme or url.netloc:
                    self.external.append((tag, name, self.getpos()))


class TemplateConsistencyTests(unittest.TestCase):
    def test_local_html_links(self):
        for item in load_pool(industry="university").items.values():
            with self.subTest(item=item.id):
                parser = LinkCheck()
                parser.feed(item.body)
                parser.close()
                self.assertEqual(parser.external, [])

    def test_shared_database(self):
        def fields(item):
            return dict(line.split("=", 1) for line in item.body.splitlines()
                        if line.startswith("DB_"))

        web = fields(load_pool().items["env"])
        shell = fields(load_pool(protocol="shell").items["sh-app-env"])
        for a, b in [("DB_HOST", "DB_HOST"), ("DB_NAME", "DB_DATABASE"),
                     ("DB_USER", "DB_USERNAME"), ("DB_PASS", "DB_PASSWORD")]:
            with self.subTest(field=a):
                self.assertTrue(web[a] and web[a] == shell[b], "Database fields differ")

    def test_inline_clue_choices(self):
        # Form redirects and listing slots are not inline {{clue:...}} tokens.
        for industry in ("general", "university"):
            for protocol in ("web", "shell"):
                pool = load_pool(industry=industry, protocol=protocol)
                for item in pool.items.values():
                    for name in re.findall(r"{{clue:([^}]+)}}", item.body):
                        with self.subTest(industry=industry, protocol=protocol,
                                          item=item.id, slot=name):
                            choices = pool.candidates(item, item.slots[name])
                            self.assertGreaterEqual(len({c.id for c in choices}), 2)

    def test_shared_labels_match_destinations(self):
        pool = load_pool(industry="university")
        # Explicit contracts for labels that previously promised one specific file.
        for key, name, label, category, kind in [
            ("uni-cs-lab-notes", "creds", "ไฟล์บัญชีผู้ใช้", "credential", "file"),
            ("uni-cs-lab-notes", "panel", "หน้าเข้าสู่ระบบ", "admin", "form"),
            ("uni-grader-home", "scores", "โฟลเดอร์ข้อมูลส่งออก", "backup", "listing"),
            ("wp-admin-dash", "exports", "โฟลเดอร์ไฟล์ที่เกี่ยวข้อง", "backup", "listing"),
        ]:
            with self.subTest(item=key, slot=name):
                item = pool.items[key]
                token = "{{clue:" + name + "}}"
                self.assertTrue(any(label in line and token in line
                                    for line in item.body.splitlines()))
                choices = pool.candidates(item, item.slots[name])
                self.assertEqual({(c.category, c.kind) for c in choices}, {(category, kind)})

    def test_wordpress_versions_agree(self):
        pool = load_pool(industry="university")
        text = "\n".join(item.body for item in pool.items.values())
        core = set(re.findall(r"WordPress (\d+\.\d+(?:\.\d+)?)", text)) | set(re.findall(r"WP: (\d+\.\d+(?:\.\d+)?)", text))
        self.assertEqual(len(core), 1, core)
        if "$wp{{secret:bcrypt" in text:  # $wp$2y$ password hashes exist only from WordPress 6.8
            self.assertGreaterEqual(tuple(map(int, core.pop().split(".")[:2])), (6, 8))
        stable = re.search(r"Stable tag: (\S+)", pool.items["wp-updraft-readme"].body).group(1)
        self.assertIn(f"https://updraftplus.com): {stable} ", pool.items["wp-backup-log"].body)
        theme = re.search(r"Version: (\S+)", pool.items["wp-theme-style"].body).group(1)
        self.assertIn(f"Astra {theme}", pool.items["wp-admin-dash"].body)
