#!/usr/bin/env python3
"""Build TRAP's Suricata rule file from an extracted ET Open archive.

    tar xzf emerging.rules.tar.gz -C /tmp/etopen
    python3 tools/build_et_open.py /tmp/etopen/rules --version 11347 --md5 <md5 of the tar.gz>

Takes every enabled ET Open rule that can fire on the four services TRAP
protects (HTTP, HTTPS/TLS, SSH, Telnet) in the directions that involve those
servers, adds the flowbits/xbits setters they depend on, removes rules whose
detection is identical to another selected rule, and writes:

    defender/suricata/rules/et-open-selected.rules   the rule file Suricata loads
    defender/suricata/et-open-manifest.json         per-SID source, role, sha256
    defender/suricata/et-open-response-sids.json    SIDs that fire on server replies

Roles
    inbound     attacker -> our server (attacker is src_ip)
    response    our server -> attacker (attacker is dest_ip; the engine flips it)
    dependency  sets a flowbit/xbit a selected rule checks (most are noalert)

Rule text, SID and rev stay as upstream except the TRAP adaptations listed in
ADAPTATIONS (each bumps rev and adds a trap_adapted metadata tag).
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
OUT_RULES = ROOT / "defender/suricata/rules/et-open-selected.rules"
OUT_MANIFEST = ROOT / "defender/suricata/et-open-manifest.json"
OUT_RESPONSE = ROOT / "defender/suricata/et-open-response-sids.json"
SOURCE_URL = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"

ACTIONS = ("alert", "drop", "pass", "reject", "rejectsrc", "rejectdst", "rejectboth")
HEADER = re.compile(r"^(\w+)\s+(\S+)\s+(\[[^\]]*\]|\S+)\s+(\[[^\]]*\]|\S+)\s+(->|<>)\s+"
                    r"(\[[^\]]*\]|\S+)\s+(\[[^\]]*\]|\S+)\s*\((.*)\)\s*$")
APP_PROTOS = {"http": "http", "http1": "http", "http2": "http", "tls": "tls", "ssh": "ssh", "telnet": "telnet"}
TCP_PROTOS = {"tcp", "tcp-pkt", "tcp-stream"}
SERVICE_PORTS = {"80": "http", "8080": "http", "$HTTP_PORTS": "http", "443": "tls", "8443": "tls",
                 "22": "ssh", "2222": "ssh", "$SSH_PORTS": "ssh", "23": "telnet", "2323": "telnet"}
SERVER_VARS = ("$HOME_NET", "$HTTP_SERVERS", "$TELNET_SERVERS", "$SSH_SERVERS", "$SQL_SERVERS",
               "$SMTP_SERVERS", "$DNS_SERVERS")
LEGACY_SIDS = {2001219, 2002677, 2006446, 2006546, 2008538, 2009359, 2017616, 2031502, 2049400,
               2053468, 2100492, 2101071, 2101251}
# SIDs used by TRAP's own candidate/feedback rules; ET rules must never collide with them.
RESERVED_SIDS = {2200401, 2200901, 2200902, 9900001, 9901001, 9901101}
SEVERITY_RANK = {"Critical": 4, "Major": 3, "Minor": 2, "Informational": 1}
IGNORED_FOR_DUPES = {"msg", "sid", "rev", "metadata", "reference", "classtype", "priority", "gid", "target"}

ADAPTATIONS = {
    # Raw stream content never matched libssh banners on Suricata 7.0.3 (ssh-retest.pcap);
    # match the parsed client software name instead. Threshold, classtype and SID unchanged.
    2006546: {"replace": [('content:"SSH-"; content:"libssh"; within:20;', 'ssh.software; content:"libssh"; nocase;')],
              "tag": "trap_adapted ssh_software_buffer",
              "note": "Raw content \"SSH-\"/\"libssh\" on the stream never matched on Suricata 7.0.3; "
                      "the client banner is matched with the ssh.software sticky buffer instead."},
}


class RuleError(ValueError):
    pass


def split_options(body: str) -> list:
    out, cur, quoted, escaped = [], [], False, False
    for ch in body:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\":
            cur.append(ch)
            escaped = True
            continue
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            item = "".join(cur).strip()
            if item:
                out.append(item)
            cur = []
            continue
        cur.append(ch)
    if quoted or escaped:
        raise RuleError("unbalanced quote or escape")
    if "".join(cur).strip():
        raise RuleError("last option is not terminated with ;")
    options = []
    for item in out:
        key, _, value = item.partition(":")
        options.append((key.strip(), value.strip() if _ else None))
    return options


def parse_rule(line: str) -> dict | None:
    text = line.strip()
    enabled = not text.startswith("#")
    text = text.lstrip("#").strip()
    if not text.startswith(ACTIONS):
        return None
    match = HEADER.match(text)
    if not match:
        raise RuleError("unreadable header")
    action, proto, src, sport, direction, dst, dport, body = match.groups()
    options = split_options(body)
    first = {}
    for key, value in options:
        first.setdefault(key, value)
    if not first.get("sid", "").isdigit() or not first.get("rev", "").isdigit() or "msg" not in first:
        raise RuleError("msg, sid and rev are required")
    meta = defaultdict(list)
    for key, value in options:
        if key == "metadata" and value:
            for part in value.split(","):
                name, _, val = part.strip().partition(" ")
                if val:
                    meta[name].append(val.strip())
    return {"enabled": enabled, "text": text, "action": action, "proto": proto, "src": src, "sport": sport,
            "dir": direction, "dst": dst, "dport": dport, "options": options, "first": first,
            "meta": dict(meta), "sid": int(first["sid"]), "rev": int(first["rev"]),
            "msg": first["msg"].strip('"')}


def side(spec: str) -> str:
    """server / external / any for an address spec."""
    spec = spec.replace(" ", "")
    if spec == "any":
        return "any"
    has_server = any(var in spec and "!" + var not in spec for var in SERVER_VARS)
    has_external = "$EXTERNAL_NET" in spec or "!$HOME_NET" in spec
    if has_server and not has_external:
        return "server"
    if has_external and not has_server:
        return "external"
    if has_server and has_external:
        return "any"
    return "external" if re.search(r"\d+\.\d+\.\d+\.\d+", spec) else "any"


def port_services(spec: str) -> set:
    tokens = re.split(r"[\[\],\s]+", spec.replace("!", " !"))
    return {SERVICE_PORTS[t] for t in tokens if t in SERVICE_PORTS}


RESPONSE_KEYWORDS = {"http.stat_code", "http.stat_msg", "http.response_line", "http.response_header",
                     "http.response_body", "http.server", "http.location", "http_stat_code", "http_stat_msg",
                     "http_server_body", "tls.cert_subject", "tls.cert_issuer", "tls.cert_serial",
                     "tls.cert_fingerprint", "tls.certs", "tls.cert_chain_len", "tls_cert_notbefore",
                     "tls_cert_notafter", "tls_cert_expired", "tls_cert_valid", "ja3s.hash", "ja3s.string"}
REQUEST_KEYWORDS = {"http.uri", "http.uri.raw", "http.method", "http.user_agent", "http.request_line",
                    "http.request_body", "http.host", "http.host.raw", "http.cookie", "http_uri", "http_method",
                    "http_user_agent", "http_client_body", "tls.sni", "ja3.hash", "ja3.string",
                    "http.request_header"}


def flow_direction(rule: dict) -> str:
    """to_server or to_client. Uses flow:, else the buffers the rule inspects
    (a rule on http.stat_code without flow: still only matches server replies)."""
    flow = (rule["first"].get("flow") or "").replace(" ", "")
    if "to_client" in flow or "from_server" in flow:
        return "to_client"
    if "to_server" in flow or "from_client" in flow:
        return "to_server"
    keys = {k for k, _ in rule["options"]}
    if keys & RESPONSE_KEYWORDS:
        return "to_client"
    if "file.data" in keys and not keys & REQUEST_KEYWORDS:
        return "to_client"
    return "to_server"


def direction_role(rule: dict) -> str:
    """inbound / response when the rule looks at traffic where our host is the server, else the reason."""
    if rule["dir"] == "<>":
        return "inbound"
    src, dst = side(rule["src"]), side(rule["dst"])
    if flow_direction(rule) == "to_server":
        return "outbound_client" if dst == "external" or src == "server" else "inbound"
    return "client_side_content" if src == "external" or dst == "server" else "response"


def classify(rule: dict) -> tuple:
    """(service, role) when the rule concerns TRAP's servers, else (None, reason)."""
    proto = rule["proto"]
    to_client = flow_direction(rule) == "to_client"
    src, dst = side(rule["src"]), side(rule["dst"])
    if proto in APP_PROTOS:
        service = APP_PROTOS[proto]
    elif proto in TCP_PROTOS:
        server_port = rule["sport"] if to_client else rule["dport"]
        found = port_services(server_port)
        if rule["dir"] == "<>":
            found |= port_services(rule["sport"])
        if not found:
            return None, "other_protocol"
        service = sorted(found)[0] if len(found) == 1 else "+".join(sorted(found))
    else:
        return None, "other_protocol"
    role = direction_role(rule)
    if role not in {"inbound", "response"}:
        return None, role
    return service, role


def flowbit_ops(rule: dict) -> tuple:
    sets, checks = set(), set()
    for key, value in rule["options"]:
        if key not in {"flowbits", "xbits"} or not value:
            continue
        parts = [p.strip() for p in value.split(",")]
        op = parts[0]
        names = parts[1].split("|") if len(parts) > 1 else []
        names = [f"{key}:{n.strip()}" for n in names if n.strip()]
        if op in {"set", "setx", "toggle", "unset"}:
            sets.update(names)
        elif op in {"isset", "isnotset"}:
            checks.update(names)
    return sets, checks


def detection_key(rule: dict) -> str:
    """Same protocol, ports, direction and detection options. Address groups are left
    out: on TRAP $HTTP_SERVERS sits inside $HOME_NET, which sits inside any, so two
    rules that differ only there fire on the same request."""
    body = [(k, v) for k, v in rule["options"] if k not in IGNORED_FOR_DUPES]
    return json.dumps([rule["action"], rule["proto"], rule["sport"], rule["dir"], rule["dport"],
                       flow_direction(rule), body])


def adapt(rule: dict) -> dict:
    spec = ADAPTATIONS.get(rule["sid"])
    if not spec:
        return rule
    text = rule["text"]
    for old, new in spec["replace"]:
        if old not in text:
            raise RuleError(f"adaptation for {rule['sid']} no longer matches upstream rev {rule['rev']}")
        text = text.replace(old, new)
    text = re.sub(r"\brev:\s*\d+;", f"rev:{rule['rev'] + 1};", text, count=1)
    text = re.sub(r"(metadata:[^;]*)", r"\1, " + spec["tag"], text, count=1)
    adapted = parse_rule(text)
    adapted.update({"file": rule["file"], "upstream_sha256": sha(rule["text"]), "upstream_rev": rule["rev"],
                    "trap_modification": spec["note"]})
    return adapted


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load(rule_dir: Path) -> tuple:
    rules, unreadable = [], []
    for path in sorted(rule_dir.glob("*.rules")):
        if path.name in {"emerging-deleted.rules", "emerging-retired.rules"}:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            try:
                rule = parse_rule(line)
            except RuleError as exc:
                if not line.lstrip().startswith("#"):
                    unreadable.append({"file": path.name, "line": number, "error": str(exc)})
                continue
            if rule:
                rule["file"] = path.name
                rules.append(rule)
    return rules, unreadable


def build(rule_dir: Path, version: str, archive_md5: str) -> dict:
    rules, unreadable = load(rule_dir)
    sids = Counter(r["sid"] for r in rules)
    clashes = sorted(s for s, c in sids.items() if c > 1)
    if clashes:
        raise SystemExit(f"upstream SID used twice: {clashes[:10]}")
    enabled = [r for r in rules if r["enabled"] and r["action"] == "alert"]
    excluded = Counter()
    disabled_in_scope = Counter()
    chosen = {}
    for rule in rules:
        service, role = classify(rule)
        if not rule["enabled"]:
            if service:
                disabled_in_scope[service] += 1
            continue
        if rule["action"] != "alert":
            continue
        if service is None:
            excluded[role] += 1
            continue
        chosen[rule["sid"]] = {**rule, "service": service, "role": role}

    # flowbits / xbits dependencies (transitive).
    setters = defaultdict(list)
    for rule in enabled:
        for name in flowbit_ops(rule)[0]:
            setters[name].append(rule)
    # A bit is usable only when some enabled rule sets it on traffic where our host is
    # the server; bits set while our host is the client (phishing, JA3 C2) belong to
    # client-side chains, so the rules that check them are left out.
    missing_bits = set()
    queue = list(chosen.values())
    while queue:
        rule = queue.pop()
        for name in flowbit_ops(rule)[1]:
            usable = [s for s in setters.get(name, []) if direction_role(s) in {"inbound", "response"}]
            if not usable:
                missing_bits.add(name)
            for setter in usable:
                if setter["sid"] not in chosen:
                    service, _role = classify(setter)
                    chosen[setter["sid"]] = {**setter, "service": service or "other", "role": "dependency"}
                    queue.append(chosen[setter["sid"]])
    dead = set()
    while True:
        newly = {sid for sid, r in chosen.items() if sid not in dead and flowbit_ops(r)[1] & missing_bits}
        if not newly:
            break
        dead |= newly
        for sid in newly:
            missing_bits |= flowbit_ops(chosen[sid])[0] - {n for r in chosen.values() if r["sid"] not in dead
                                                          for n in flowbit_ops(r)[0]}
    for sid in dead:
        chosen.pop(sid)
    # Dependencies nobody needs any more (their dependants were dropped).
    while True:
        needed = {n for r in chosen.values() for n in flowbit_ops(r)[1]}
        orphans = [sid for sid, r in chosen.items() if r["role"] == "dependency" and not (flowbit_ops(r)[0] & needed)]
        if not orphans:
            break
        for sid in orphans:
            chosen.pop(sid)

    # Identical detection under another SID: keep one, record the rest.
    by_key = defaultdict(list)
    for rule in chosen.values():
        by_key[detection_key(rule)].append(rule)
    duplicates = []
    for group in by_key.values():
        if len(group) < 2:
            continue
        # Keep the most severe; on a tie the one that covers the most hosts.
        breadth = {"any": 0, "external": 1, "server": 2}
        group.sort(key=lambda r: (-SEVERITY_RANK.get((r["meta"].get("signature_severity") or [""])[0], 0),
                                  breadth[side(r["dst"])] + breadth[side(r["src"])],
                                  "$HTTP_SERVERS" in r["dst"] + r["src"],
                                  r["sid"] not in LEGACY_SIDS, r["sid"]))
        keep = group[0]
        for other in group[1:]:
            duplicates.append({"dropped_sid": other["sid"], "kept_sid": keep["sid"], "msg": other["msg"]})
            chosen.pop(other["sid"])

    collisions = sorted(set(chosen) & RESERVED_SIDS)
    if collisions:
        raise SystemExit(f"selected ET SIDs collide with TRAP reserved SIDs: {collisions}")
    missing_legacy = sorted(LEGACY_SIDS - set(chosen))

    final = [{**adapt(r), "service": r["service"], "role": r["role"]} if r["sid"] in ADAPTATIONS else r
             for r in chosen.values()]
    final.sort(key=lambda r: (r["role"] != "dependency", r["file"], r["sid"]))
    return {"rules": final, "unreadable": unreadable, "excluded": excluded, "duplicates": duplicates,
            "dead": sorted(dead), "missing_bits": sorted(missing_bits), "missing_legacy": missing_legacy,
            "disabled_in_scope": disabled_in_scope, "enabled_total": len(enabled), "version": version,
            "md5": archive_md5}


def write(result: dict, today: str) -> None:
    rules = result["rules"]
    counts = Counter((r["service"], r["role"]) for r in rules)
    lines = [
        "# TRAP default rules: ET Open, every enabled rule for HTTP, HTTPS/TLS, SSH and Telnet",
        f"# ET Open version {result['version']}, retrieved {today} from {SOURCE_URL}",
        f"# archive md5 {result['md5']}. Built by tools/build_et_open.py; do not edit by hand.",
        "# Upstream rule text, SID and rev preserved except TRAP adaptations (metadata trap_adapted).",
        "# Load this file once; do not also load the full ET Open ruleset (duplicate SIDs).",
        f"# {len(rules)} rules. Roles: inbound = attacker->server, response = server->attacker,",
        "# dependency = sets a flowbit/xbit another rule checks. See ../et-open-selection.md and ../licenses/.",
        "",
    ]
    current = None
    for rule in rules:
        header = f"{rule['role']} / {rule['file']}"
        if header != current:
            lines += ["", f"# ---- {header}"]
            current = header
        lines.append(rule["text"])
    OUT_RULES.write_text("\n".join(lines) + "\n", encoding="utf-8")

    manifest = {
        "retrieved_date": today, "source": SOURCE_URL, "et_open_version": result["version"],
        "archive_md5": result["md5"], "rule_count": len(rules),
        "scope": "enabled ET Open alert rules for HTTP (http/http1/http2 and TCP on HTTP ports), TLS "
                 "(tls and TCP 443/8443), SSH (ssh and TCP 22/2222/$SSH_PORTS) and Telnet (telnet and TCP 23/2323) "
                 "where TRAP's servers are the server side, plus flowbits/xbits dependencies",
        "counts": {f"{s}/{r}": n for (s, r), n in sorted(counts.items())},
        "upstream_enabled_alert_rules": result["enabled_total"],
        "excluded_enabled": dict(result["excluded"]),
        "disabled_upstream_in_scope": dict(result["disabled_in_scope"]),
        "dropped_identical_detection": result["duplicates"],
        "dropped_unsatisfiable_flowbits": result["dead"],
        "unreadable_enabled_lines": result["unreadable"],
        "legacy_sids_missing": result["missing_legacy"],
        "rules": [],
    }
    for rule in rules:
        entry = {"sid": rule["sid"], "rev": rule["rev"], "upstream_file": "rules/" + rule["file"],
                 "msg": rule["msg"], "service": rule["service"], "role": rule["role"],
                 "signature_severity": (rule["meta"].get("signature_severity") or [""])[0],
                 "rule_sha256": rule.get("upstream_sha256") or sha(rule["text"])}
        if "trap_modification" in rule:
            entry.update({"upstream_rev": rule["upstream_rev"], "trap_modification": rule["trap_modification"],
                          "local_rule_sha256": sha(rule["text"])})
        manifest["rules"].append(entry)
    OUT_MANIFEST.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    response = sorted(r["sid"] for r in rules if r["role"] == "response" or
                      (r["role"] == "dependency" and flow_direction(r) == "to_client"))
    OUT_RESPONSE.write_text(json.dumps({"et_open_version": result["version"],
                                        "note": "SIDs that alert on server->client traffic; the Decision Engine "
                                                "attributes them to dest_ip (the client).",
                                        "sids": response}, indent=0) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("rule_dir", type=Path, help="extracted rules/ directory of emerging.rules.tar.gz")
    parser.add_argument("--version", required=True, help="ET Open version (version.txt)")
    parser.add_argument("--md5", required=True, help="md5 of the downloaded archive")
    parser.add_argument("--date", default=date.today().isoformat())
    args = parser.parse_args()
    result = build(args.rule_dir, args.version, args.md5)
    write(result, args.date)
    counts = Counter((r["service"], r["role"]) for r in result["rules"])
    print(json.dumps({"rules": len(result["rules"]), "counts": {f"{s}/{r}": n for (s, r), n in sorted(counts.items())},
                      "excluded": dict(result["excluded"]), "duplicates": len(result["duplicates"]),
                      "dead": len(result["dead"]), "missing_legacy": result["missing_legacy"],
                      "unreadable": len(result["unreadable"]),
                      "disabled_in_scope": dict(result["disabled_in_scope"])}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
