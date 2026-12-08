"""Rabbit Hole configuration: organisation profile, chosen scenarios and limits."""
from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import date, datetime, timezone
import ipaddress
from urllib.parse import urlsplit
import json
import os
from pathlib import Path
import re
import secrets

from . import pool as pool_mod
from . import scenario as scenario_mod
from .render import Faker

STRATEGIES = ("jev", "fixed")

DEFAULTS = {
    "enabled": True,
    # "jev": web clues are picked per attacker from the decoy pool (Jev plan, then fallback).
    # "fixed": the selected web scenarios, unchanged - kept as the comparison baseline.
    # Missing in older config files means "fixed", so existing installs keep their behaviour.
    "strategy": "fixed",
    "organization": {
        "name": "Example Co., Ltd.",
        "short_name": "example",
        "domain": "example.local",
        "hostname": "web-prod-01",
        "admin_user": "sysadmin",
        "db_name": "example_erp",
        "internal_subnet": "10.20.0",
        # Industry decoy pack loaded on top of the general pool (pool/industries/<id>.json).
        "industry": "general",
    },
    "scenarios": {"web": ["web-backup-api", "web-env-admin"], "shell": "linux-server"},
    "limits": {
        "max_depth": 5,
        "max_branches": 2,
        "max_resources_per_session": 40,
        "idle_timeout_seconds": 300,
        "session_ttl_seconds": 3600,
        "max_sessions": 5000,
    },
    "web": {
        "host": "127.0.0.1",
        "port": 8084,
        "log_path": "evidence/rabbit-hole/web.jsonl",
        "trusted_proxies": ["127.0.0.1/32"],
        "server_header": "nginx/1.24.0",
        "upstream": None,
        "plan_path": "evidence/rabbit-hole/plan.json",
    },
    "ai": {
        "enabled": False,
        "provider": "jev",
        "api_url": "https://api.typesafe.ai/v1/systemone",
        "model": "jev-latest",
        "api_key_env": "TYPESAFE_API_KEY",
        "api_key_path": "config/jev.key",
        "timeout_seconds": 5,
        "min_confidence": 0.5,
        # A clue pick below min_confidence is still used when Jev ranks it clearly
        # first: confidence >= min_confidence_floor and its probability beats the
        # runner-up by at least min_margin. min_margin 0 turns this off.
        "min_margin": 0.2,
        "min_confidence_floor": 0.3,
        # Level 2: presentation knobs Jev picks per attacker (see rabbit_hole/knobs.py).
        # [] keeps every decoy exactly as level 1 renders it.
        "knobs": ["style", "richness", "naming"],
        "cache_size": 500,
        "plan_interval_seconds": 5,
        "plan_window_minutes": 30,
        "plan_max_calls_per_ip_hour": 30,
    },
    "secret_path": "config/rabbit-hole.secret",
    "custom_scenario_dir": "config/rabbit-hole-scenarios",
    "custom_pool_dir": "config/rabbit-hole-pool",
    "extra_scenario_dirs": [],
}
ORG_FIELD = re.compile(r"^[A-Za-z0-9 .,&()'_-]{1,80}$")
HOST_FIELD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
USER_FIELD = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
SUBNET_FIELD = re.compile(r"^(10|172|192)\.\d{1,3}\.\d{1,3}$")
ENV_FIELD = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
MODEL_FIELD = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
LIMIT_RANGES = {
    "max_depth": (1, 10),
    "max_branches": (1, 5),
    "max_resources_per_session": (1, 500),
    "idle_timeout_seconds": (30, 3600),
    "session_ttl_seconds": (300, 86400),
    "max_sessions": (10, 100000),
}


def _merge(base: dict, override: dict) -> dict:
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def validate_raw(raw: dict) -> dict:
    """Validate and normalise a raw config dict. Raises ValueError with a short code."""
    data = _merge(DEFAULTS, raw)
    if not isinstance(data["enabled"], bool):
        raise ValueError("enabled_must_be_boolean")
    if data.get("strategy") not in STRATEGIES:
        raise ValueError("invalid_strategy")
    plan_path = data["web"].get("plan_path")
    if not isinstance(plan_path, str) or not plan_path.strip() or "\0" in plan_path:
        raise ValueError("invalid_web_plan_path")
    plan_log = data["web"].get("plan_log_path")
    if plan_log is not None and (not isinstance(plan_log, str) or not plan_log.strip() or "\0" in plan_log):
        raise ValueError("invalid_web_plan_log_path")
    org = data["organization"]
    for key in ("name", "short_name"):
        if not isinstance(org.get(key), str) or not ORG_FIELD.match(org[key]):
            raise ValueError(f"invalid_organization_{key}")
    for key in ("domain", "hostname"):
        if not isinstance(org.get(key), str) or not HOST_FIELD.match(org[key]):
            raise ValueError(f"invalid_organization_{key}")
    for key in ("admin_user", "db_name"):
        if not isinstance(org.get(key), str) or not USER_FIELD.match(org[key]):
            raise ValueError(f"invalid_organization_{key}")
    if not isinstance(org.get("internal_subnet"), str) or not SUBNET_FIELD.match(org["internal_subnet"]):
        raise ValueError("invalid_organization_internal_subnet")
    if any(int(p) > 255 for p in org["internal_subnet"].split(".")):
        raise ValueError("invalid_organization_internal_subnet")
    if not isinstance(org.get("industry"), str) or org["industry"] not in pool_mod.industries():
        raise ValueError("invalid_organization_industry")
    limits = data["limits"]
    for key, (low, high) in LIMIT_RANGES.items():
        value = limits.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f"invalid_limit_{key}")
    scenarios = data["scenarios"]
    web = scenarios.get("web")
    if not isinstance(web, list) or not all(isinstance(x, str) for x in web):
        raise ValueError("invalid_web_scenarios")
    shell = scenarios.get("shell")
    if shell is not None and not isinstance(shell, str):
        raise ValueError("invalid_shell_scenario")
    web_cfg = data["web"]
    if web_cfg.get("host") not in {"127.0.0.1", "::1", "localhost", "0.0.0.0"} and not _is_ip(web_cfg.get("host")):
        raise ValueError("invalid_web_host")
    port = web_cfg.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("invalid_web_port")
    upstream = web_cfg.get("upstream")
    if upstream is not None:
        if not isinstance(upstream, str):
            raise ValueError("invalid_web_upstream")
        parts = urlsplit(upstream)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("invalid_web_upstream")
    for cidr in web_cfg.get("trusted_proxies") or []:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise ValueError("invalid_trusted_proxy") from exc
    _validate_ai(data["ai"])
    return data


def _validate_ai(ai: dict) -> None:
    """Jev attacker profiling (optional, off by default). The API key itself is
    never stored here, only the name of the environment variable holding it."""
    if not isinstance(ai.get("enabled"), bool):
        raise ValueError("invalid_ai_enabled")
    if ai.get("provider") != "jev":
        raise ValueError("invalid_ai_provider")
    parts = urlsplit(str(ai.get("api_url") or ""))
    local = parts.hostname in {"127.0.0.1", "localhost", "::1"}
    if not parts.hostname or parts.scheme not in ({"https", "http"} if local else {"https"}):
        raise ValueError("invalid_ai_api_url")
    if not isinstance(ai.get("model"), str) or not MODEL_FIELD.match(ai["model"]):
        raise ValueError("invalid_ai_model")
    if not isinstance(ai.get("api_key_env"), str) or not ENV_FIELD.match(ai["api_key_env"]):
        raise ValueError("invalid_ai_api_key_env")
    path = ai.get("api_key_path")
    if not isinstance(path, str) or not path.strip() or "\0" in path:
        raise ValueError("invalid_ai_api_key_path")
    for key, low, high in (("timeout_seconds", 1, 30), ("min_confidence", 0, 1), ("cache_size", 10, 10000),
                           ("min_margin", 0, 1), ("min_confidence_floor", 0, 1),
                           ("plan_interval_seconds", 1, 300), ("plan_window_minutes", 1, 1440),
                           ("plan_max_calls_per_ip_hour", 1, 1000)):
        value = ai.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
            raise ValueError(f"invalid_ai_{key}")
    knob_names = ai.get("knobs", [])
    if not isinstance(knob_names, list) or any(n not in ("style", "richness", "naming") for n in knob_names) \
            or len(set(knob_names)) != len(knob_names):
        raise ValueError("invalid_ai_knobs")


def _is_ip(value) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


@dataclass
class RabbitConfig:
    path: Path | None
    root: Path
    data: dict

    @property
    def enabled(self) -> bool:
        return bool(self.data["enabled"])

    @property
    def strategy(self) -> str:
        return self.data.get("strategy", "fixed")

    @property
    def plan_path(self) -> Path:
        return self.resolve(self.web["plan_path"])

    @property
    def plan_log_path(self) -> Path:
        """Where the planner appends each Jev decision (its --plan-log). Not set: the production
        location next to the other TRAP logs, or plan-log.jsonl beside a lab plan file."""
        configured = self.web.get("plan_log_path")
        if configured:
            return self.resolve(configured)
        # Decide on the configured text, not the resolved Path: on Windows "/var/lib/trap/..."
        # is not absolute and str() uses backslashes, but the meaning is the same.
        if str(self.web["plan_path"]).replace("\\", "/").startswith("/var/lib/trap/"):
            return Path("/var/log/trap/rabbit-hole-plan.jsonl")
        return self.plan_path.with_name("plan-log.jsonl")

    @property
    def pool_dir(self) -> Path:
        return self.resolve(self.data.get("custom_pool_dir") or "config/rabbit-hole-pool")

    def pool(self, errors: list | None = None, protocol: str = "web") -> "pool_mod.Pool":
        """Built-in decoy pool plus the admin's own items, paths resolved for this deployment."""
        return pool_mod.load_pool([self.pool_dir], self.deployment_faker(), errors, protocol,
                                  self.organization.get("industry"))

    @property
    def organization(self) -> dict:
        return self.data["organization"]

    @property
    def limits(self) -> dict:
        return self.data["limits"]

    @property
    def ai(self) -> dict:
        return self.data["ai"]

    @property
    def web(self) -> dict:
        return self.data["web"]

    def resolve(self, value: str) -> Path:
        path = Path(value)
        return path if path.is_absolute() else (self.root / path)

    @property
    def log_path(self) -> Path:
        return self.resolve(self.web["log_path"])

    def secret(self) -> bytes:
        """Per-deployment secret; created on first use and never shown on the dashboard."""
        path = self.resolve(self.data["secret_path"])
        if path.is_file():
            value = path.read_text(encoding="utf-8").strip()
            if len(value) >= 32:
                return value.encode("utf-8")
        path.parent.mkdir(parents=True, exist_ok=True)
        value = secrets.token_hex(32)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(value + "\n", encoding="utf-8")
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, path)
        return value.encode("utf-8")

    def anchor_date(self) -> date:
        """Fixed date of this deployment (secret creation), so dated decoy paths
        such as ``users_export_<date>.csv`` stay the same from day to day."""
        self.secret()
        path = self.resolve(self.data["secret_path"])
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).date()

    def deployment_faker(self, today: date | None = None) -> Faker:
        return Faker(self.secret(), "deployment", self.organization, today or self.anchor_date())

    @property
    def custom_dir(self) -> Path:
        return self.resolve(self.data.get("custom_scenario_dir") or "config/rabbit-hole-scenarios")

    def scenario_dirs(self) -> list:
        return [self.custom_dir] + [self.resolve(d) for d in self.data.get("extra_scenario_dirs") or []]

    def all_scenarios(self, errors: list | None = None) -> dict:
        return scenario_mod.available(self.scenario_dirs(), errors)

    def scenario_signature(self) -> tuple:
        """Changes whenever a scenario file is added, edited or removed."""
        items = []
        for directory in self.scenario_dirs():
            if directory.is_dir():
                items += [(str(p), p.stat().st_mtime) for p in sorted(directory.glob("*.json"))]
        if self.pool_dir.is_dir():
            items += [(str(p), p.stat().st_mtime) for p in sorted(self.pool_dir.glob("*.json"))]
        return tuple(items)

    def selected(self, protocol: str) -> list:
        """Selected scenarios with paths resolved for this deployment."""
        catalog = self.all_scenarios()
        names = self.data["scenarios"]["web"] if protocol == "web" else (
            [self.data["scenarios"]["shell"]] if self.data["scenarios"].get("shell") else [])
        faker = self.deployment_faker()
        chosen = []
        for name in names:
            if name not in catalog:
                raise ValueError(f"unknown_scenario:{name}")
            item = catalog[name]
            if item.protocol != protocol:
                raise ValueError(f"scenario_protocol_mismatch:{name}")
            chosen.append(scenario_mod.resolve_paths(item, faker))
        return chosen

    def problems(self) -> list:
        """Validation report used by the CLI and dashboard before enabling a config."""
        issues = []
        if self.strategy == "jev":
            try:
                errors: list = []
                issues += self.pool(errors).problems(self.limits, self.organization)
                issues += ["shell pool: " + p for p in
                           self.pool(errors, "shell").problems(self.limits, self.organization)]
                issues += errors
            except (pool_mod.PoolError, KeyError, ValueError) as exc:
                issues.append(str(exc))
        try:
            catalog = self.all_scenarios()
        except scenario_mod.ScenarioError as exc:
            return [str(exc)]
        names = list(self.data["scenarios"]["web"])
        if self.data["scenarios"].get("shell"):
            names.append(self.data["scenarios"]["shell"])
        for name in names:
            if name not in catalog:
                issues.append(f"unknown scenario {name}")
                continue
            issues += scenario_mod.check_limits(catalog[name], self.limits)
            issues += scenario_mod.check_templates(catalog[name], self.organization)
        try:
            seen = {}
            for item in self.selected("web"):
                for node in item.nodes.values():
                    if node.path in seen:
                        issues.append(f"path {node.path} used by {seen[node.path]} and {item.id}")
                    seen[node.path] = item.id
        except (ValueError, KeyError) as exc:
            issues.append(str(exc))
        return issues

    def public(self) -> dict:
        """Config without secrets for the dashboard."""
        data = copy.deepcopy(self.data)
        data.pop("secret_path", None)
        data.pop("custom_scenario_dir", None)
        data.pop("custom_pool_dir", None)
        data.pop("extra_scenario_dirs", None)
        data.get("ai", {}).pop("api_key_path", None)
        return data

    def ai_key_path(self) -> Path:
        return self.resolve(self.ai["api_key_path"])

    def save_ai(self, enabled: bool) -> "RabbitConfig":
        """Only the on/off switch is editable from the dashboard; the endpoint,
        model and key location stay as the operator wrote them in the file."""
        if self.path is None:
            raise ValueError("rabbit_hole_config_path_missing")
        if not isinstance(enabled, bool):
            raise ValueError("invalid_ai_enabled")
        raw = json.loads(self.path.read_text(encoding="utf-8")) if self.path.is_file() else {}
        raw.setdefault("ai", {})
        if not isinstance(raw["ai"], dict):
            raw["ai"] = {}
        raw["ai"]["enabled"] = enabled
        validated = validate_raw({k: v for k, v in raw.items() if k != "project_root"})
        temporary = self.path.with_name(self.path.name + "." + secrets.token_hex(4) + ".tmp")
        temporary.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(temporary, self.path)
        return RabbitConfig(self.path, self.root, validated)

    def save(self, data: dict) -> "RabbitConfig":
        if self.path is None:
            raise ValueError("rabbit_hole_config_path_missing")
        current = self.data
        merged = _merge(current, data)
        merged["secret_path"] = current["secret_path"]
        merged["web"] = current["web"]
        merged["ai"] = current["ai"]
        merged["extra_scenario_dirs"] = current.get("extra_scenario_dirs", [])
        merged["custom_scenario_dir"] = current.get("custom_scenario_dir")
        merged["custom_pool_dir"] = current.get("custom_pool_dir")
        validated = validate_raw(merged)
        candidate = RabbitConfig(self.path, self.root, validated)
        issues = candidate.problems()
        if issues:
            raise ValueError("scenario_check_failed: " + "; ".join(issues[:5]))
        raw = json.loads(self.path.read_text(encoding="utf-8")) if self.path.is_file() else {}
        raw.update({k: validated[k] for k in ("enabled", "strategy", "organization", "scenarios", "limits")})
        temporary = self.path.with_name(self.path.name + "." + secrets.token_hex(4) + ".tmp")
        temporary.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(temporary, self.path)
        return candidate


def load(path: str | Path | None, root: Path | None = None) -> RabbitConfig:
    if path is None:
        return RabbitConfig(None, root or Path.cwd(), validate_raw({}))
    path = Path(path).resolve()
    raw = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    project_root = raw.get("project_root")
    if root is None:
        root = (path.parent / project_root).resolve() if project_root else path.parent.parent
    return RabbitConfig(path, root, validate_raw({k: v for k, v in raw.items() if k != "project_root"}))
