"""Template rendering and deterministic fake data for Rabbit Hole scenarios.

Placeholders use ``{{ name }}`` syntax:

``{{org.name}}``                  value from the organisation profile
``{{node:backup-config}}``        path of another node in the same scenario
``{{date}}`` / ``{{date:-3}}``    a stable recent date (offset in days)
``{{time:-3:label}}``             a stable date and time (offset in days)
``{{ip:db}}``                     private IP address in the organisation subnet

Secrets (random but stable per seed and label):

``{{secret:password:db}}``        generated service password (``Xyzw12abcd!42``)
``{{secret:human:admin}}``        password a person would pick (``Acme@2024``, ``Somchai1988``)
``{{secret:hex:24:api}}``         random hex of the given length
``{{secret:token:api}}``          long API-key style token
``{{secret:int:1000:9999:id}}``   random integer in range
``{{secret:amount:100:5000:x}}``  money with separators (``3,481.50``)
``{{secret:bcrypt:h1}}``          bcrypt hash (``$2y$10$...``)
``{{secret:md5:h1}}`` ``{{secret:uuid:req}}``
``{{secret:aws_key:s3}}`` ``{{secret:aws_secret:s3}}``  AWS-style access key pair
``{{secret:jwt:svc}}``            signed-looking JWT with a decodable payload
``{{secret:github:ci}}`` ``{{secret:slack:alerts}}``    service tokens
``{{secret:phone:x}}`` ``{{secret:citizen:x}}``         Thai phone / 13-digit ID

People and records:

``{{person:3:email}}``            field of the N-th fake person (see ``Faker.person``)
``{{people_csv:12}}`` / ``{{people_json:8}}``  staff list (short form)
``{{csv:patients:40}}`` ``{{json:orders:5}}`` ``{{sql:accounts:20}}``  record presets
``{{row:patients:3:hn}}``         one field of one record, consistent with the lists

All randomness comes from HMAC(secret, seed + label) so a session that
revisits a resource sees the same content.
"""
from __future__ import annotations

import base64
from datetime import date, timedelta
import hashlib
import hmac
import json
import re
import string

from . import fakedata as fd
from . import records as records_mod

PLACEHOLDER = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")

# Romanised name lists, kept for callers that import them.
FIRST_NAMES = [name for _, name, _ in fd.FIRST_NAMES]
LAST_NAMES = [name for _, name in fd.LAST_NAMES]
DEPARTMENTS = fd.INDUSTRY_DEPARTMENTS["general"]
ROLES = ["staff", "staff", "staff", "manager", "admin"]
PERSON_FIELDS = ("id", "name", "username", "email", "department", "role", "phone", "last_login",
                 "first", "last", "first_th", "last_th", "name_th", "title_th", "gender", "dob", "age",
                 "citizen_id", "address", "province", "postcode", "bank", "bank_account", "salary",
                 "position", "employee_id", "start_date", "email_personal", "password", "phone_plain")
USERNAME_STYLES = ("{f}{last}", "{first}.{last}", "{first}.{l}", "{first}{l}", "{first}_{last}")
B64URL = string.ascii_letters + string.digits + "-_"
BCRYPT = "./" + string.ascii_uppercase + string.ascii_lowercase + string.digits
BASE32 = string.ascii_uppercase + "234567"
ALNUM = string.ascii_letters + string.digits
PASSWORD_WORDS = ["Sunshine", "Bangkok", "Thailand", "Dragon", "Lovely", "Summer", "Master", "Monkey",
                  "Football", "Chelsea", "Hello", "Admin"]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class Faker:
    """Deterministic fake values derived from a secret and a seed."""

    def __init__(self, secret: bytes, seed: str, profile: dict, today: date | None = None):
        self.secret = secret
        self.seed = seed
        self.profile = profile
        self.today = today or date.today()
        self._people: dict = {}

    # -- primitives ---------------------------------------------------------
    def _bytes(self, label: str, size: int = 32) -> bytes:
        out = b""
        counter = 0
        while len(out) < size:
            message = f"{self.seed}|{label}|{counter}".encode("utf-8")
            out += hmac.new(self.secret, message, hashlib.sha256).digest()
            counter += 1
        return out[:size]

    def number(self, label: str, low: int, high: int) -> int:
        if high < low:
            low, high = high, low
        value = int.from_bytes(self._bytes(label, 8), "big")
        return low + value % (high - low + 1)

    def pick(self, label: str, options):
        return options[self.number("pick:" + label, 0, len(options) - 1)]

    def chance(self, label: str, percent: int) -> bool:
        return self.number("chance:" + label, 1, 100) <= percent

    def chars(self, label: str, alphabet: str, length: int) -> str:
        raw = self._bytes("chars:" + label, length)
        return "".join(alphabet[b % len(alphabet)] for b in raw)

    @property
    def industry(self) -> str:
        value = str(self.profile.get("industry") or "general")
        return value if value in fd.INDUSTRY_DEPARTMENTS else "general"

    # -- secrets ------------------------------------------------------------
    def password(self, label: str) -> str:
        alphabet = string.ascii_letters + string.digits
        raw = self._bytes("pw:" + label, 16)
        body = "".join(alphabet[b % len(alphabet)] for b in raw[:10])
        symbol = "!@#$%&*"[raw[10] % 7]
        return body[:4].capitalize() + body[4:] + symbol + str(raw[11] % 90 + 10)

    def human_password(self, label: str, first: str | None = None) -> str:
        """Passwords people actually choose, so a decoy credential looks reused."""
        short = re.sub(r"[^A-Za-z]", "", str(self.profile.get("short_name") or "admin")).capitalize() or "Admin"
        year = str(self.today.year - self.number("hp:y:" + label, 0, 4))
        first = first or self.pick("hp:f:" + label, FIRST_NAMES)
        digits = str(self.number("hp:d:" + label, 1, 999))
        styles = [
            f"{short}@{year}", f"{short}{year}!", f"{first}{self.number('hp:by:' + label, 1965, 2002)}",
            f"{first.lower()}{digits}", f"P@ssw0rd{digits[:2]}", f"Welcome{year[-2:]}!",
            f"{self.pick('hp:w:' + label, PASSWORD_WORDS)}{digits}", "1qaz@WSX", f"Qwer{digits}!",
            f"{short.lower()}{digits}", f"{first}@{digits[:3]}", f"Admin@{year}",
        ]
        return self.pick("hp:s:" + label, styles)

    def hexstr(self, label: str, length: int) -> str:
        return self._bytes("hex:" + label, (length + 1) // 2).hex()[:length]

    def token(self, label: str) -> str:
        return "sk_live_" + self.hexstr("tok:" + label, 32)

    def bcrypt(self, label: str) -> str:
        cost = self.pick("bc:cost:" + label, ["10", "10", "10", "12"])
        prefix = self.pick("bc:pre:" + label, ["$2y$", "$2y$", "$2b$"])
        return f"{prefix}{cost}$" + self.chars("bc:" + label, BCRYPT, 53)

    def uuid(self, label: str) -> str:
        h = list(self.hexstr("uuid:" + label, 32))
        h[12] = "4"
        h[16] = "89ab"[int(h[16], 16) % 4]
        h = "".join(h)
        return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"

    def aws_key(self, label: str) -> str:
        return "AKIA" + self.chars("aws:k:" + label, BASE32, 16)

    def aws_secret(self, label: str) -> str:
        return self.chars("aws:s:" + label, string.ascii_letters + string.digits + "/+", 40)

    def github_token(self, label: str) -> str:
        return "ghp_" + self.chars("gh:" + label, ALNUM, 36)

    def slack_token(self, label: str) -> str:
        return (f"xoxb-{self.number('sl:a:' + label, 10 ** 10, 10 ** 11)}-"
                f"{self.number('sl:b:' + label, 10 ** 12, 10 ** 13)}-" + self.chars("sl:c:" + label, ALNUM, 24))

    def jwt(self, label: str) -> str:
        person = self.person(self.number("jwt:p:" + label, 0, 30))
        issued = int((self.today - date(1970, 1, 1)).total_seconds()) + self.number("jwt:t:" + label, 0, 86399)
        payload = {"sub": person["username"], "name": person["name"],
                   "role": self.pick("jwt:r:" + label, ["user", "user", "admin", "service"]),
                   "iss": "https://" + str(self.profile.get("domain") or "example.local"),
                   "iat": issued, "exp": issued + self.pick("jwt:e:" + label, [3600, 28800, 86400 * 30])}
        header = {"alg": self.pick("jwt:a:" + label, ["HS256", "HS256", "RS256"]), "typ": "JWT"}
        return ".".join([_b64url(json.dumps(header, separators=(",", ":")).encode()),
                         _b64url(json.dumps(payload, separators=(",", ":")).encode()),
                         self.chars("jwt:s:" + label, B64URL, 342 if header["alg"] == "RS256" else 43)])

    def skewed(self, label: str, low: int, high: int) -> int:
        """Most values small, a few large, like balances and order totals."""
        span = high - low
        cut = self.pick("skew:" + label, [0.02, 0.02, 0.02, 0.08, 0.08, 0.2, 0.2, 0.5, 1.0])
        return low + self.number("skew:v:" + label, 0, max(1, int(span * cut)))

    def title_th(self, label: str, gender: str, age: int) -> str:
        if age < 15:
            return "ด.ช." if gender == "M" else "ด.ญ."
        if gender == "M":
            return "นาย"
        return "นาง" if age >= 28 and self.chance(label + ":mrs", 55) else "นางสาว"

    def amount(self, label: str, low: int, high: int) -> str:
        satang = self.pick("amt:s:" + label, [0, 0, 0, 0, 25, 50, 75, self.number("amt:x:" + label, 1, 99)])
        return f"{self.number('amt:' + label, low, high):,}.{satang:02d}"

    # -- identity -----------------------------------------------------------
    def ip(self, label: str) -> str:
        prefix = str(self.profile.get("internal_subnet") or "10.20.0")
        parts = prefix.split(".")[:3]
        while len(parts) < 3:
            parts.append("0")
        return ".".join(parts + [str(self.number("ip:" + label, 10, 240))])

    def day(self, offset: int = 0) -> str:
        return (self.today + timedelta(days=offset)).isoformat()

    def timestamp(self, label: str, offset: int = 0) -> str:
        # Office-hours heavy, with some late-night activity.
        hour = self.pick("ts:h:" + label, [8, 9, 9, 10, 10, 11, 13, 14, 14, 15, 16, 17, 19, 21, 23, 2])
        return (f"{self.day(offset)} {hour:02d}:{self.number('ts:m:' + label, 0, 59):02d}:"
                f"{self.number('ts:s:' + label, 0, 59):02d}")

    def dob(self, label: str, min_age: int, max_age: int) -> tuple:
        age = self.number("dob:a:" + label, min_age, max_age)
        born = self.today - timedelta(days=age * 365 + self.number("dob:d:" + label, 0, 364))
        return born.isoformat(), age

    def citizen_id(self, label: str, formatted: bool | None = None, birth_year: int | None = None) -> str:
        """13-digit Thai ID with a valid check digit (MOD 11). The first digit
        follows the holder's age: 3 for people registered before 1984, 1 after."""
        if birth_year is None:
            first = self.pick("cid:t:" + label, [1, 1, 1, 3, 3, 3, 5, 8])
        elif birth_year < 1984:
            first = self.pick("cid:t:" + label, [3, 3, 3, 3, 3, 5, 8])
        else:
            first = self.pick("cid:t:" + label, [1, 1, 1, 1, 1, 2, 5])
        digits = [first]
        digits += [self.number(f"cid:{n}:" + label, 0, 9) for n in range(1, 12)]
        check = (11 - sum(d * (13 - n) for n, d in enumerate(digits)) % 11) % 10
        text = "".join(map(str, digits + [check]))
        if formatted is None:
            formatted = self.chance("cid:fmt:" + label, 35)
        if formatted:
            return f"{text[0]}-{text[1:5]}-{text[5:10]}-{text[10:12]}-{text[12]}"
        return text

    def _foreign_id(self, label: str) -> str:
        """Pink-card style ID for a foreign resident: same checksum, first digit 6 or 8."""
        digits = [self.pick("fid:t:" + label, [6, 6, 8])] + [self.number(f"fid:{n}:" + label, 0, 9) for n in range(1, 12)]
        check = (11 - sum(d * (13 - n) for n, d in enumerate(digits)) % 11) % 10
        return "".join(map(str, digits + [check]))

    def phone(self, label: str, style: int | None = None) -> str:
        prefix = self.pick("ph:p:" + label, ["06", "08", "08", "08", "09", "09"])
        rest = f"{self.number('ph:2:' + label, 1, 9)}{self.number('ph:n:' + label, 0, 9999999):07d}"
        n = prefix + rest  # 10 digits
        if style is None:
            style = self.pick("ph:s:" + label, [0, 0, 0, 1, 1, 1, 2, 3, 4])
        return [n, f"{n[:3]}-{n[3:6]}-{n[6:]}", f"{n[:3]} {n[3:6]} {n[6:]}", "+66" + n[1:],
                f"+66 {n[1:3]} {n[3:6]} {n[6:]}"][style]

    def address(self, label: str) -> dict:
        province, province_en, district, sub, postcode = self.pick("addr:" + label, fd.ADDRESSES)
        number = f"{self.number('addr:n:' + label, 1, 999)}"
        if self.chance("addr:slash:" + label, 45):
            number += f"/{self.number('addr:s:' + label, 1, 250)}"
        parts = [number]
        if self.chance("addr:v:" + label, 30):
            parts.append(self.pick("addr:vn:" + label, fd.VILLAGES))
        if self.chance("addr:soi:" + label, 55):
            parts.append(f"ซอย {self.number('addr:soi:n:' + label, 1, 120)}")
        if province == "กรุงเทพมหานคร":
            parts += [self.pick("addr:st:" + label, fd.STREETS), f"แขวง{sub}", f"เขต{district}"]
        else:
            if self.chance("addr:moo:" + label, 50):
                parts.insert(1, f"หมู่ {self.number('addr:moo:n:' + label, 1, 14)}")
            parts += [f"ตำบล{sub}", f"อำเภอ{district}"]
        return {"line": " ".join(parts), "province": province, "province_en": province_en,
                "postcode": postcode}

    def bank_account(self, label: str) -> tuple:
        bank, code, layout = self.pick("bank:" + label, fd.BANKS)
        if layout == "12":
            number = f"{self.number('bank:n12:' + label, 10 ** 11, 10 ** 12 - 1)}"
        else:
            raw = f"{self.number('bank:n:' + label, 0, 9999999999):010d}"
            number = f"{raw[:3]}-{raw[3]}-{raw[4:9]}-{raw[9]}"
        return bank, code, number

    def hn(self, index: int) -> str:
        """Hospital number: two-digit Buddhist-era year plus a running number."""
        year = 69 - self.number(f"hn:y:{index}", 0, 18)
        return f"{year:02d}-{self.number(f'hn:n:{index}', 1, 99999):05d}"

    def account_no(self, index: int) -> str:
        raw = f"{self.number(f'accno:{index}', 0, 9999999999):010d}"
        return f"{raw[:3]}-{raw[3]}-{raw[4:9]}-{raw[9]}"

    def tracking(self, label: str, pattern: str) -> str:
        out = pattern
        for token, alphabet, size in (("{L}", string.ascii_uppercase, 1), ("{D9}", string.digits, 9),
                                      ("{D10}", string.digits, 10), ("{D11}", string.digits, 11)):
            while token in out:
                out = out.replace(token, self.chars(f"trk:{label}:{out}", alphabet, size), 1)
        return out

    def _username(self, first: str, last: str) -> str:
        """One naming rule per organisation, as directory services enforce."""
        domain = str(self.profile.get("domain") or "example.local")
        style = USERNAME_STYLES[int(hashlib.sha256(domain.encode()).hexdigest(), 16) % len(USERNAME_STYLES)]
        first, last = re.sub(r"[^a-z]", "", first.lower()), re.sub(r"[^a-z]", "", last.lower())
        return style.format(first=first, last=last, f=first[:1], l=last[:1])

    def person(self, index: int) -> dict:
        if index in self._people:
            return dict(self._people[index])
        label = f"person:{index}"
        foreign = self.chance(label + ":fx", 5)
        if foreign:
            first_th, first, last_th, last, gender = self.pick(label + ":fn", fd.FOREIGN_NAMES)
        else:
            first_th, first, gender = fd.FIRST_NAMES[self.number(label + ":f", 0, len(fd.FIRST_NAMES) - 1)]
            last_th, last = fd.LAST_NAMES[self.number(label + ":l", 0, len(fd.LAST_NAMES) - 1)]
        dob, age = self.dob(label, 22, 60)
        title = self.title_th(label, gender, age)
        domain = str(self.profile.get("domain") or "example.local")
        username = self._username(first, last)
        industry = self.industry
        department, positions = fd.ORG_UNITS[industry][self.number(label + ":d", 0, len(fd.ORG_UNITS[industry]) - 1)]
        # More juniors than seniors; seniors are older and have been here longer.
        level = min(self.number(label + ":lv1", 0, len(positions) - 1), self.number(label + ":lv2", 0, len(positions) - 1))
        level = min(level, max(0, (age - 22) // 7))
        low, high = fd.SALARY_RANGE[industry]
        # Bands grow geometrically from the lowest to the highest position, with +-12% spread.
        base = low * (high / low) ** (level / max(1, len(positions) - 1))
        salary = int(base * self.number(label + ":sal", 88, 112) / 100) // 10 * 10
        tenure = self.number(label + ":start", 20, max(60, min(age - 21, 30) * 365 + 20))
        if level and tenure < 365 * level:
            tenure += 365 * level
        start = self.today - timedelta(days=min(tenure, (age - 21) * 365))
        prefix = re.sub(r"[^A-Za-z]", "", str(self.profile.get("short_name") or "emp"))[:3].upper() or "EMP"
        addr = self.address(label)
        bank, _code, account = self.bank_account(label)
        mail_user = self.pick(label + ":pm", [first.lower(), f"{first.lower()}.{last[:1].lower()}",
                                              f"{first.lower()}{last[:2].lower()}", f"{first[:1].lower()}{last.lower()}"])
        mail_user += self.pick(label + ":pmn", ["", "", str(self.number(label + ":pmd", 1, 99)), str(dob[:4])])
        phone_plain = self.phone(label, 0)
        person = {
            "id": 1000 + index, "name": f"{first} {last}", "username": username,
            "email": f"{username}@{domain}",
            "department": department,
            "role": ROLES[self.number(label + ":r", 0, len(ROLES) - 1)],
            "phone": self.phone(label),
            "last_login": self.day(-self.number(label + ":ll", 0, 30)) + "T0" +
                          str(self.number(label + ":h", 1, 9)) + ":" +
                          str(self.number(label + ":m", 10, 59)) + ":00Z",
            "first": first, "last": last, "first_th": first_th, "last_th": last_th,
            "name_th": f"{first_th} {last_th}", "title_th": title, "gender": gender, "dob": dob, "age": age,
            "citizen_id": self._foreign_id(label) if foreign else self.citizen_id(label, birth_year=int(dob[:4])),
            "address": addr["line"], "province": addr["province"],
            "postcode": addr["postcode"], "bank": bank, "bank_account": account, "salary": salary,
            "position": positions[level],
            "employee_id": f"{prefix}{start.year % 100:02d}{self.number(label + ':eid', 1, 9999):04d}",
            "start_date": start.isoformat(),
            "email_personal": f"{mail_user}@{self.pick(label + ':mail', fd.FREE_MAIL)}",
            "password": self.human_password(label, first), "phone_plain": phone_plain,
        }
        self._people[index] = person
        return dict(person)

    def people(self, count: int) -> list[dict]:
        return [self.person(i) for i in range(max(0, min(count, 200)))]


def _lookup(profile: dict, dotted: str):
    value = profile
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            raise KeyError(dotted)
        value = value[part]
    return value


def _secret(faker: Faker, parts: list) -> str:
    kind = parts[1] if len(parts) > 1 else ""
    simple = {"password": faker.password, "human": faker.human_password, "token": faker.token,
              "bcrypt": faker.bcrypt, "md5": lambda label: faker.hexstr("md5:" + label, 32),
              "uuid": faker.uuid, "aws_key": faker.aws_key, "aws_secret": faker.aws_secret,
              "jwt": faker.jwt, "github": faker.github_token, "slack": faker.slack_token,
              "phone": faker.phone, "citizen": faker.citizen_id}
    if kind in simple and len(parts) == 3:
        return simple[kind](parts[2])
    if kind == "hex" and len(parts) == 4:
        return faker.hexstr(parts[3], int(parts[2]))
    if kind == "int" and len(parts) == 5:
        return str(faker.number(parts[4], int(parts[2]), int(parts[3])))
    if kind == "amount" and len(parts) == 5:
        return faker.amount(parts[4], int(parts[2]), int(parts[3]))
    raise KeyError(":".join(parts))


def render(template: str, faker: Faker, node_paths: dict, context: dict | None = None) -> str:
    """Replace every placeholder; unknown placeholders raise KeyError."""
    context = context or {}

    def replace(match: re.Match) -> str:
        expr = match.group(1)
        if expr.startswith("org."):
            return str(_lookup(faker.profile, expr[4:]))
        if expr.startswith("ctx."):
            return str(_lookup(context, expr[4:]))
        if expr.startswith("node:"):
            return node_paths[expr[5:]]
        if expr == "date":
            return faker.day(0)
        if expr.startswith("date:"):
            return faker.day(int(expr[5:]))
        if expr.startswith("time:"):
            parts = expr.split(":")
            offset = int(parts[1])
            return faker.timestamp(parts[2] if len(parts) > 2 else f"t{offset}", offset)
        if expr.startswith("ip:"):
            return faker.ip(expr[3:])
        if expr.startswith("secret:"):
            return _secret(faker, expr.split(":"))
        if expr.startswith("person:"):
            _, index, field = expr.split(":")
            if field not in PERSON_FIELDS:
                raise KeyError(expr)
            return str(faker.person(int(index))[field])
        if expr.startswith("people_csv:"):
            rows = faker.people(int(expr.split(":")[1]))
            header = "id,name,email,department,role,phone,last_login"
            lines = [",".join(str(r[k]) for k in ("id", "name", "email", "department",
                                                  "role", "phone", "last_login")) for r in rows]
            return "\n".join([header] + lines)
        if expr.startswith("people_json:"):
            return json.dumps(faker.people(int(expr.split(":")[1])), indent=2, ensure_ascii=False)
        if expr.startswith(("csv:", "json:", "sql:")):
            fmt, preset, count = expr.split(":")
            found = records_mod.rows(faker, preset, int(count))
            if fmt == "csv":
                return records_mod.as_csv(found)
            if fmt == "json":
                return records_mod.as_json(found)
            return records_mod.as_sql(preset, found)
        if expr.startswith("row:"):
            _, preset, index, field = expr.split(":")
            record = records_mod.row(faker, preset, int(index))
            if field not in record:
                raise KeyError(expr)
            return str(record[field])
        raise KeyError(expr)

    return PLACEHOLDER.sub(replace, template)


def placeholders(template: str) -> list[str]:
    return [m.group(1) for m in PLACEHOLDER.finditer(template)]
