from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from .models import Decision, Event


@dataclass
class SourceState:
    score: float
    updated: datetime
    scan_until: datetime | None = None
    ssh_until: datetime | None = None
    telnet_until: datetime | None = None


# ET categories that mostly describe ordinary traffic. Their Informational/Minor
# rules still count, but slowly, so a normal client is not redirected by them.
LOW_SIGNAL_CATEGORIES = frozenset({"INFO", "POLICY", "HUNTING"})
LOW_SIGNAL_POINTS = {"Informational": 5, "Minor": 10}
CRITICAL_POINTS = 40


def severity_score(event: Event) -> tuple[int, str]:
    """Points from the rule's own risk: Suricata priority (classtype) first,
    adjusted by ET's signature_severity metadata."""
    points = {1: 35, 2: 25, 3: 12}.get(event.severity, 8)
    reason = f"severity={event.severity}:+{points}"
    if event.signature_severity == "Critical":
        points = max(points, CRITICAL_POINTS)
        reason = f"severity={event.severity},signature_severity=Critical:+{points}"
    elif event.category in LOW_SIGNAL_CATEGORIES and event.signature_severity in LOW_SIGNAL_POINTS:
        points = LOW_SIGNAL_POINTS[event.signature_severity]
        reason = f"severity={event.severity},{event.category}/{event.signature_severity}:+{points}"
    return points, reason


class RiskEngine:
    def __init__(self, thresholds: dict[str, float], decay_per_minute: float, expiry_seconds: int,
                 clock: Callable[[], datetime] | None = None, web_profile: str = "wordpress",
                 scan_only_signatures: frozenset[int] | set[int] = frozenset({2017616})):
        if web_profile not in {"wordpress", "phpmyadmin", "snare", "rabbithole"}:
            raise ValueError("unsupported web_profile")
        self.web_profile = web_profile
        # Network scans are detected and alerted only, whatever the thresholds.
        self.scan_only_signatures = frozenset(scan_only_signatures)
        self.thresholds = thresholds
        self.decay_per_minute = decay_per_minute
        self.expiry_seconds = expiry_seconds
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.states: dict[str, SourceState] = {}
        self.seen: dict[str, datetime] = {}
        # Points already counted per request (source, flow_id, tx_id): several ET rules
        # matching the same request count once, at the highest of their scores.
        self.counted: dict[tuple, tuple[float, datetime]] = {}

    def _prune(self, now: datetime) -> None:
        cutoff = now - timedelta(seconds=self.expiry_seconds)
        self.seen = {key: value for key, value in self.seen.items() if value >= cutoff}
        self.counted = {key: value for key, value in self.counted.items() if value[1] >= cutoff}

    def decide(self, event: Event) -> Decision | None:
        now = self.clock()
        self._prune(now)
        if event.event_id in self.seen:
            return None
        self.seen[event.event_id] = now
        state = self.states.get(event.source_ip, SourceState(0.0, now))
        elapsed_minutes = max(0.0, (now - state.updated).total_seconds() / 60)
        state.score = max(0.0, state.score - elapsed_minutes * self.decay_per_minute)
        severity_points, severity_reason = severity_score(event)
        protocol_points = {"scan": 25, "ssh": 10, "telnet": 10, "http": 5, "https": 5, "tls": 5}.get(event.protocol, 3)
        reasons = [severity_reason, f"protocol={event.protocol}:+{protocol_points}"]
        if event.signature_id in {2002677, 2008538, 2009359, 2017616, 2001219} or event.protocol == "scan":
            state.scan_until = now + timedelta(seconds=self.expiry_seconds)
        if event.protocol == "ssh":
            state.ssh_until = now + timedelta(seconds=self.expiry_seconds)
        if event.protocol == "telnet":
            state.telnet_until = now + timedelta(seconds=self.expiry_seconds)
        if event.protocol in {"http", "https", "tls"} and state.scan_until and state.scan_until > now:
            protocol_points += 20
            reasons.append("active_scan_history:+20")
        if event.protocol in {"http", "https", "tls"} and state.ssh_until and state.ssh_until > now:
            protocol_points += 10
            reasons.append("active_ssh_history:+10")
        if event.protocol in {"http", "https", "tls"} and state.telnet_until and state.telnet_until > now:
            protocol_points += 10
            reasons.append("active_telnet_history:+10")
        points = severity_points + protocol_points
        if event.flow_id:
            key = (event.source_ip, event.flow_id, event.tx_id)
            already = self.counted.get(key, (0.0, now))[0]
            if already:
                reasons.append(f"same_request_already_counted:-{min(points, already):g}")
            self.counted[key] = (max(points, already), now)
            points = max(0.0, points - already)
        state.score = min(100.0, state.score + points)
        state.updated = now
        self.states[event.source_ip] = state
        if state.score >= self.thresholds["redirect"]:
            if event.protocol == "ssh":
                action, profile = "redirect_ssh", "cowrie"
            elif event.protocol == "telnet":
                action, profile = "redirect_telnet", "cowrie"  # Cowrie Telnet, same honeypot as SSH
            else:
                action = "redirect_web"
                profile = self.web_profile
        elif state.score >= self.thresholds["monitor"]:
            action, profile = "monitor", "real"
        else:
            action, profile = "allow", "real"
        if action.startswith("redirect_") and (
                event.signature_id in self.scan_only_signatures or event.protocol == "scan"):
            action, profile = "monitor", "real"
            reasons.append("scan_only_policy:monitor")
        expiry = now + timedelta(seconds=self.expiry_seconds)
        return Decision(
            event_id=event.event_id, source_ip=event.source_ip, protocol=event.protocol,
            signature_id=event.signature_id, severity=event.severity,
            risk_score=round(state.score, 2), action=action, profile=profile,
            reason=";".join(reasons), start_time=now.isoformat(), expiry=expiry.isoformat(),
        )
