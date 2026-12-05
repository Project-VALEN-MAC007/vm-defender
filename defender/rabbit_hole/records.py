"""Record presets for Rabbit Hole decoys: ``{{csv:patients:40}}``, ``{{json:orders:5}}``,
``{{sql:accounts:20}}`` and single fields with ``{{row:patients:3:hn}}``.

Each preset builds row ``i`` from the session faker only, so the same row
number gives the same record in every file of one session (an HN in the
prescription export matches the patient list, an account number in the
transaction log matches the account list). Rows carry the small mess real
exports have: blank cells, mixed phone formats, inactive records, notes.
"""
from __future__ import annotations

import csv
import io
import json

from . import fakedata as fd

MAX_ROWS = 200


def _money(value: int, satang: int = 0) -> str:
    return f"{value:,}.{satang:02d}"


def _blank(faker, label: str, value, pct: int = 5):
    """Real exports have holes: drop a value now and then."""
    return "" if faker.chance(label + ":blank", pct) else value


def staff(faker, i: int) -> dict:
    p = faker.person(i)
    status = faker.pick(f"staff:{i}:st", ["active"] * 8 + ["probation", "resigned"])
    return {
        "employee_id": p["employee_id"], "title_th": p["title_th"], "first_name_th": p["first_th"],
        "last_name_th": p["last_th"], "name_en": p["name"], "email": p["email"],
        "department": p["department"], "position": p["position"],
        "phone": _blank(faker, f"staff:{i}:ph", p["phone"]),
        "citizen_id": _blank(faker, f"staff:{i}:cid", p["citizen_id"], 3),
        "bank": p["bank"], "bank_account": _blank(faker, f"staff:{i}:ba", p["bank_account"], 4),
        "salary": p["salary"], "start_date": p["start_date"], "status": status,
    }


def customers(faker, i: int) -> dict:
    p = faker.person(300 + i)
    addr = faker.address(f"cust:{i}")
    return {
        "customer_id": "C" + str(faker.number(f"cust:{i}:id", 100000, 999999)),
        "name": p["name_th"] if faker.chance(f"cust:{i}:th", 65) else p["name"],
        "email": _blank(faker, f"cust:{i}:em", p["email_personal"], 6),
        "phone": p["phone"], "address": addr["line"], "province": addr["province"],
        "postcode": addr["postcode"], "tier": faker.pick(f"cust:{i}:tier", fd.TIERS),
        "total_spent": _money(faker.skewed(f"cust:{i}:spent", 0, 185000), faker.pick(f"cust:{i}:sat", [0, 0, 25, 50])),
        "last_order": faker.day(-faker.number(f"cust:{i}:lo", 0, 400)),
        "note": faker.pick(f"cust:{i}:note", [""] * 7 + ["ลูกค้าขอใบกำกับภาษีทุกครั้ง", "เคยร้องเรียนเรื่องส่งช้า",
                                                       "VIP ห้ามโทรหลัง 18:00"]),
    }


def patients(faker, i: int) -> dict:
    p = faker.person(1000 + i)
    dob, age = faker.dob(f"pt:{i}", 0, 92)
    female = p["gender"] == "F"
    options = [d for d in fd.DIAGNOSES if d[0] != "O80" or (female and 18 <= age <= 45)]
    if age < 15:
        options = [d for d in options if d[0] in {"J00", "J45.9", "A90", "J18.9", "R51", "K35.8", "Z00.0"}]
    code, dx = faker.pick(f"pt:{i}:dx", options)
    if age < 15:
        clinic = "OPD กุมารเวช"
    else:
        clinic = {"E11.9": "คลินิกเบาหวาน", "N18.5": "คลินิกไต", "O80": "OPD สูติ-นรีเวช",
                  "Z00.0": "ตรวจสุขภาพ", "K35.8": "OPD ศัลยกรรม"}.get(code) or \
            faker.pick(f"pt:{i}:cl", ["OPD อายุรกรรม", "OPD อายุรกรรม", "ER"])
    scheme = faker.pick(f"pt:{i}:sc", fd.SCHEMES)
    if age < 15 and scheme == "ประกันสังคม":
        scheme = "บัตรทอง (UC)"
    return {
        "hn": faker.hn(i), "title": faker.title_th(f"pt:{i}", p["gender"], age),
        "name": f'{p["first_th"]} {p["last_th"]}',
        "gender": "หญิง" if female else "ชาย", "dob": dob, "age": age,
        "citizen_id": _blank(faker, f"pt:{i}:cid", faker.citizen_id(f"pt:{i}", birth_year=int(dob[:4])), 4),
        "phone": p["phone"] if age >= 15 else faker.phone(f"pt:{i}:parent"),
        "blood_group": faker.pick(f"pt:{i}:bg", fd.BLOOD),
        "allergy": faker.pick(f"pt:{i}:al", fd.ALLERGIES),
        "scheme": scheme, "clinic": clinic,
        "last_visit": faker.day(-faker.number(f"pt:{i}:lv", 0, 200)), "icd10": code, "diagnosis": dx,
    }


def prescriptions(faker, i: int) -> dict:
    patient = faker.number(f"rx:{i}:pt", 0, 60)
    drug, strength, sig = faker.pick(f"rx:{i}:drug", fd.DRUGS)
    doctor = faker.person(4000 + faker.number(f"rx:{i}:doc", 0, 7))
    return {
        "rx_no": "RX" + faker.day(-faker.number(f"rx:{i}:d", 0, 30)).replace("-", "")[2:] +
                 str(faker.number(f"rx:{i}:n", 1000, 9999)),
        "hn": faker.hn(patient), "drug": drug, "strength": strength,
        "qty": faker.pick(f"rx:{i}:q", [1, 1, 2, 3] if strength.endswith(("mcg", "U/ml")) else
                          [21, 30] if drug == "Amoxicillin" else [10, 20, 30, 30, 60, 90]), "sig": sig,
        "doctor": ("นพ. " if doctor["gender"] == "M" else "พญ. ") + f'{doctor["first_th"]} {doctor["last_th"]}',
        "dispensed": faker.pick(f"rx:{i}:ds", ["Y", "Y", "Y", "N"]),
    }


def accounts(faker, i: int) -> dict:
    p = faker.person(1500 + i)
    return {
        "account_no": faker.account_no(i), "branch": faker.pick(f"acc:{i}:br", fd.BRANCHES),
        "type": faker.pick(f"acc:{i}:ty", fd.ACCOUNT_TYPES),
        "holder": f'{p["title_th"]}{p["first_th"]} {p["last_th"]}', "citizen_id": p["citizen_id"],
        "phone": p["phone"],
        "balance": _money(faker.skewed(f"acc:{i}:bal", 0, 4500000), faker.number(f"acc:{i}:sat", 0, 99)),
        "opened": faker.day(-faker.number(f"acc:{i}:op", 30, 5000)),
        "status": faker.pick(f"acc:{i}:st", fd.ACCOUNT_STATUS),
        "kyc": faker.pick(f"acc:{i}:kyc", ["2.1", "2.1", "2.2", "2.3", "ต้องทบทวน"]),
    }


def transactions(faker, i: int) -> dict:
    account = faker.number(f"tx:{i}:acc", 0, 40)
    kind, sign, channels, (low, high) = faker.pick(f"tx:{i}:ty", fd.TXN_TYPES)
    other = faker.person(1500 + faker.number(f"tx:{i}:cp", 41, 140))
    if kind == "ชำระบิล":
        counterparty = faker.pick(f"tx:{i}:bill", fd.BILLERS)
    elif kind == "เงินเดือน":
        counterparty = "PAYROLL " + str(faker.profile.get("short_name", "")).upper()
    elif kind.startswith("โอนออก") or kind == "รับโอน":
        counterparty = faker.pick(f"tx:{i}:cpk", [
            f'{other["title_th"]}{other["first_th"]} {other["last_th"]}',
            f'{other["first_th"]} {other["last_th"].lstrip("เแโใไ")[:1]}.',
            "PromptPay XXX-XXX-" + str(faker.number(f"tx:{i}:pp", 1000, 9999))])
    else:
        counterparty = ""
    value = faker.skewed(f"tx:{i}:amt", low, high)
    amount = _money(value, 0 if kind in {"ถอนเงิน ATM", "เงินเดือน"} else faker.number(f"tx:{i}:sat", 0, 99))
    return {
        "txn_id": "T" + str(faker.number(f"tx:{i}:id", 10 ** 11, 10 ** 12 - 1)),
        "datetime": faker.timestamp(f"tx:{i}", -faker.number(f"tx:{i}:dd", 0, 45)),
        "account_no": faker.account_no(account), "type": kind,
        "channel": faker.pick(f"tx:{i}:ch", channels),
        "amount": ("-" if sign < 0 else "") + amount, "counterparty": counterparty,
        "ref": faker.hexstr(f"tx:{i}:ref", 12).upper(),
    }


def students(faker, i: int) -> dict:
    p = faker.person(2000 + i)
    fac_en, fac_th, code, majors = faker.pick(f"std:{i}:fac", fd.FACULTIES)
    year = faker.number(f"std:{i}:yr", 1, 4)
    entry = 69 - year  # Buddhist-era intake year, as on Thai student cards
    sid = f"{entry}10{code}{faker.number(f'std:{i}:n', 1000, 9999)}"
    status = faker.pick(f"std:{i}:st", fd.STUDENT_STATUS)
    gpa = faker.number(f"std:{i}:gpa", 150, 400) / 100
    if status == "รอพินิจ":
        gpa = min(gpa, 1.9)
    title = "นาย" if p["gender"] == "M" else "นางสาว"
    return {
        "student_id": sid, "name_th": f'{title}{p["first_th"]} {p["last_th"]}',
        "name_en": p["name"], "faculty": fac_th, "major": faker.pick(f"std:{i}:mj", majors),
        "year": year, "gpa": f"{gpa:.2f}", "email": f"{sid}@student.{faker.profile.get('domain', 'example.local')}",
        "phone": _blank(faker, f"std:{i}:ph", p["phone"], 8), "status": status,
        "tuition_paid": faker.pick(f"std:{i}:tp", ["Y", "Y", "Y", "Y", "N", "ผ่อนชำระ"]),
    }


def orders(faker, i: int) -> dict:
    p = faker.person(300 + faker.number(f"ord:{i}:c", 0, 80))
    lines, total = [], 0
    for n in range(faker.number(f"ord:{i}:ln", 1, 3)):
        sku, _name, price = faker.pick(f"ord:{i}:{n}:sku", fd.PRODUCTS)
        qty = faker.pick(f"ord:{i}:{n}:q", [1, 1, 1, 2, 3])
        lines.append(f"{sku}x{qty}")
        total += price * qty
    shipping = 0 if total >= 500 else 40
    status = faker.pick(f"ord:{i}:st", fd.ORDER_STATUS)
    carrier, pattern = faker.pick(f"ord:{i}:car", fd.CARRIERS)
    addr = faker.address(f"ord:{i}")
    created = faker.timestamp(f"ord:{i}", -faker.number(f"ord:{i}:d", 0, 60))
    return {
        "order_id": "ORD-" + created[2:4] + created[5:7] + "-" + str(faker.number(f"ord:{i}:id", 100000, 999999)),
        "created_at": created, "customer": p["name_th"], "phone": p["phone"],
        "email": _blank(faker, f"ord:{i}:em", p["email_personal"], 10), "items": ";".join(lines),
        "total": f"{total + shipping:,.2f}",
        "payment": faker.pick(f"ord:{i}:pay", ["PromptPay", "COD", "COD",
                                              "Credit Card ****" + str(faker.number(f"ord:{i}:cc", 1000, 9999)),
                                              "TrueMoney Wallet", "โอนผ่านธนาคาร"]),
        "status": status,
        "carrier": "" if status in {"รอชำระ", "ยกเลิก"} else carrier,
        "tracking": "" if status in {"รอชำระ", "ยกเลิก", "อยู่ระหว่างแพ็ค"} else faker.tracking(f"ord:{i}", pattern),
        "ship_to": addr["line"] + " " + addr["province"] + " " + addr["postcode"],
    }


def suppliers(faker, i: int) -> dict:
    words = list(dict.fromkeys(faker.pick(f"sup:{i}:w{n}", fd.COMPANY_WORDS) for n in range(2)))
    name = faker.pick(f"sup:{i}:t", fd.COMPANY_TYPES).format("".join(w[0] for w in words))
    domain = "".join(w[1] for w in words) + faker.pick(f"sup:{i}:tld", [".co.th", ".co.th", ".com"])
    contact = faker.person(3000 + i)
    bank, code, account = faker.bank_account(f"sup:{i}")
    return {
        "vendor_code": "V" + str(faker.number(f"sup:{i}:id", 10000, 99999)), "company": name,
        "tax_id": "0" + str(faker.number(f"sup:{i}:tax", 105500000000, 105569999999)),
        "contact": f'คุณ{contact["first_th"]}', "phone": contact["phone"],
        "email": faker.pick(f"sup:{i}:mail", [f'{contact["first"].lower()}@{domain}', f"sales@{domain}",
                                               f"info@{domain}", contact["email_personal"]]),
        "bank": bank, "bank_account": account, "terms": faker.pick(f"sup:{i}:terms", fd.TERMS),
        "credit_limit": faker.amount(f"sup:{i}:cl", 50000, 5000000).split(".")[0],
    }


def production(faker, i: int) -> dict:
    planned = faker.pick(f"prd:{i}:pl", [1200, 1500, 2000, 2400, 3000, 800])
    actual = planned - faker.number(f"prd:{i}:short", 0, planned // 6)
    defect = faker.number(f"prd:{i}:df", 0, max(1, actual // 40))
    leader = faker.person(3500 + faker.number(f"prd:{i}:ld", 0, 9))
    stamp = faker.timestamp(f"prd:{i}", -faker.number(f"prd:{i}:d", 0, 20))
    return {
        "lot_no": "L" + stamp[2:10].replace("-", "") + "-" + str(faker.number(f"prd:{i}:lot", 100, 999)),
        "line": faker.pick(f"prd:{i}:line", fd.LINES), "product": faker.pick(f"prd:{i}:fg", fd.FG_CODES),
        "shift": faker.pick(f"prd:{i}:sh", ["A", "B", "C"]), "planned": planned, "actual": actual,
        "defect": defect, "defect_type": "" if not defect else faker.pick(f"prd:{i}:dt", fd.DEFECTS[4:]),
        "oee": f"{faker.number(f'prd:{i}:oee', 520, 910) / 10:.1f}",
        "leader": leader["first_th"], "started": stamp,
    }


PRESETS = {
    "staff": ("employees", staff), "customers": ("customers", customers),
    "patients": ("patients", patients), "prescriptions": ("prescriptions", prescriptions),
    "accounts": ("accounts", accounts), "transactions": ("transactions", transactions),
    "students": ("students", students), "orders": ("orders", orders),
    "suppliers": ("suppliers", suppliers), "production": ("production_lots", production),
}


def rows(faker, preset: str, count: int) -> list:
    if preset not in PRESETS:
        raise KeyError(f"unknown record preset {preset}")
    builder = PRESETS[preset][1]
    return [builder(faker, i) for i in range(max(0, min(int(count), MAX_ROWS)))]


def row(faker, preset: str, index: int) -> dict:
    if preset not in PRESETS:
        raise KeyError(f"unknown record preset {preset}")
    return PRESETS[preset][1](faker, int(index))


def as_csv(records: list) -> str:
    if not records:
        return ""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(records[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(records)
    return out.getvalue().rstrip("\n")


def as_json(records: list) -> str:
    return json.dumps(records, ensure_ascii=False, indent=2)


def _sql_value(value) -> str:
    if value == "" or value is None:
        return "NULL"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def as_sql(preset: str, records: list) -> str:
    """CREATE TABLE plus one extended INSERT, the shape mysqldump writes."""
    table = PRESETS[preset][0]
    if not records:
        return f"-- table `{table}` is empty"
    columns = list(records[0])
    defs = []
    for name in columns:
        sample = records[0][name]
        kind = "int(11)" if isinstance(sample, int) and not isinstance(sample, bool) else "varchar(255)"
        defs.append(f"  `{name}` {kind} DEFAULT NULL")
    lines = [f"DROP TABLE IF EXISTS `{table}`;",
             f"CREATE TABLE `{table}` (", ",\n".join(defs), ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
             f"LOCK TABLES `{table}` WRITE;",
             f"INSERT INTO `{table}` (" + ",".join(f"`{c}`" for c in columns) + ") VALUES"]
    values = ["(" + ",".join(_sql_value(r[c]) for c in columns) + ")" for r in records]
    lines.append(",\n".join(values) + ";")
    lines.append("UNLOCK TABLES;")
    return "\n".join(lines)
