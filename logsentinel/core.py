"""Parse bounded JSON Lines input and derive explainable security signals."""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from typing import BinaryIO, Iterable

EVENT_TYPES = frozenset({"login_failure", "login_success", "access_denied", "request_ok"})
MAX_LINE_BYTES = 4096
MAX_ROWS = 50_000
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_ALERTS = 1000
MAX_ISSUES = 20
MITIGATIONS = {
    "repeated_failures": "Review authentication records; evaluate MFA, throttling, and account lockout policies.",
    "password_spray_signal": "Check for shared gateways and legitimate activity; investigate affected accounts and apply rate controls.",
    "success_after_failures": "Verify the login with the account owner; review session history and consider revoking suspicious sessions.",
    "repeated_denials": "Inspect authorization decisions, role assignments, and access-control tests; confirm least privilege.",
}


@dataclass(frozen=True)
class Config:
    window_minutes: int = 10
    failure_threshold: int = 5
    spray_threshold: int = 4
    denial_threshold: int = 3

    def __post_init__(self) -> None:
        if type(self.window_minutes) is not int or not 1 <= self.window_minutes <= 1440:
            raise ValueError("window_minutes must be an integer from 1 to 1440")
        for name in ("failure_threshold", "spray_threshold", "denial_threshold"):
            value = getattr(self, name)
            if type(value) is not int or not 2 <= value <= 1000:
                raise ValueError(f"{name} must be an integer from 2 to 1000")


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    account: str
    source: str
    event: str


@dataclass(frozen=True)
class Alert:
    rule: str
    severity: str
    observed_at: str
    source: str
    account: str | None
    count: int
    window_minutes: int
    mitigation: str


class InputError(ValueError):
    """A row cannot be safely interpreted; contains a controlled message."""


def _reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InputError("duplicate_json_key")
        obj[key] = value
    return obj


def _reject_constant(_):
    raise InputError("nonstandard_json_constant")


def _timestamp(value) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise InputError("invalid_timestamp")
    try:
        if "T" not in value:
            raise ValueError
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None or result.utcoffset() is None:
            raise ValueError
        return result.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise InputError("invalid_timestamp") from exc


def parse_row(raw: bytes) -> Event:
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys,
                         parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InputError("invalid_json") from exc
    if not isinstance(obj, dict):
        raise InputError("invalid_object")
    if not {"timestamp", "account", "source_ip", "event"}.issubset(obj):
        raise InputError("missing_required_field")
    account = obj["account"]
    if not isinstance(account, str) or not 1 <= len(account) <= 128 or not account.isprintable():
        raise InputError("invalid_account")
    source = obj["source_ip"]
    if not isinstance(source, str) or "%" in source or len(source) > 45:
        raise InputError("invalid_source")
    try:
        source = str(ipaddress.ip_address(source))
    except ValueError as exc:
        raise InputError("invalid_source") from exc
    event = obj["event"]
    if not isinstance(event, str) or event not in EVENT_TYPES:
        raise InputError("unsupported_event")
    return Event(_timestamp(obj["timestamp"]), account, source, event)


def _bounded_lines(stream: BinaryIO) -> Iterable[tuple[int, bytes | None]]:
    """Never allocate an unbounded line; drain overlong rows and report once."""
    consumed = 0

    def read_chunk():
        nonlocal consumed
        raw = stream.readline(MAX_LINE_BYTES + 1)
        consumed += len(raw)
        if consumed > MAX_INPUT_BYTES:
            raise InputError("input_byte_limit_exceeded")
        return raw

    for number in range(1, MAX_ROWS + 2):
        raw = read_chunk()
        if not raw:
            break
        if number > MAX_ROWS:
            raise InputError("input_row_limit_exceeded")
        if len(raw) > MAX_LINE_BYTES:
            while not raw.endswith(b"\n"):
                raw = read_chunk()
                if not raw:
                    break
            yield number, None
        else:
            yield number, raw


def read_events(stream: BinaryIO) -> tuple[list[Event], dict]:
    events: list[Event] = []
    reasons: Counter[str] = Counter()
    excerpts = []
    lines = blank = 0
    for lines, raw in _bounded_lines(stream):
        if raw is not None and not raw.strip():
            blank += 1
            continue
        try:
            if raw is None:
                raise InputError("line_too_long")
            events.append(parse_row(raw))
        except InputError as exc:
            reason = str(exc)
            reasons[reason] += 1
            if len(excerpts) < MAX_ISSUES:
                excerpts.append({"line": lines, "reason": reason})
    return events, {
        "rows": lines, "valid_rows": len(events), "blank_rows": blank,
        "rejected_rows": sum(reasons.values()),
        "rejection_reasons": dict(sorted(reasons.items())), "issue_examples": excerpts,
    }


def _iso(timestamp: datetime) -> str:
    return timestamp.isoformat().replace("+00:00", "Z")


def analyze(events: list[Event], config: Config) -> dict:
    """Detect threshold crossings over rolling, inclusive UTC windows."""
    source_ids = {value: f"src-{i}" for i, value in enumerate(sorted({e.source for e in events}), 1)}
    account_ids = {value: f"acct-{i}" for i, value in enumerate(sorted({e.account for e in events}), 1)}
    events = sorted(events, key=lambda e: e.timestamp)
    window = timedelta(minutes=config.window_minutes)
    account_failures: dict[tuple[str, str], deque] = defaultdict(deque)
    source_failures: dict[str, deque] = defaultdict(deque)
    source_counts: dict[str, Counter] = defaultdict(Counter)
    account_denials: dict[tuple[str, str], deque] = defaultdict(deque)
    alerts: list[Alert] = []
    rule_counts: Counter[str] = Counter()

    def emit(rule: str, severity: str, event: Event, count: int, *, identify_account: bool = True):
        rule_counts[rule] += 1
        if len(alerts) < MAX_ALERTS:
            alerts.append(Alert(rule, severity, _iso(event.timestamp), source_ids[event.source],
                                account_ids[event.account] if identify_account else None,
                                count, config.window_minutes, MITIGATIONS[rule]))

    def expire(queue: deque, now: datetime):
        while queue and now - queue[0] > window:
            queue.popleft()

    for event in events:
        key = (event.source, event.account)
        now = event.timestamp
        if event.event in {"login_failure", "login_success"}:
            failures = account_failures[key]
            expire(failures, now)
            if event.event == "login_success":
                if len(failures) >= config.failure_threshold:
                    emit("success_after_failures", "high", event, len(failures))
                # Consume this group of failures so subsequent benign successes do not re-alert.
                failures.clear()
                continue
            failures.append(now)
            if len(failures) == config.failure_threshold:
                emit("repeated_failures", "medium", event, len(failures))
            src = source_failures[event.source]
            counts = source_counts[event.source]
            while src and now - src[0][0] > window:
                _, account = src.popleft()
                counts[account] -= 1
                if not counts[account]:
                    del counts[account]
            before = len(counts)
            src.append((now, event.account))
            counts[event.account] += 1
            if before < config.spray_threshold <= len(counts):
                emit("password_spray_signal", "high", event, len(counts), identify_account=False)
        elif event.event == "access_denied":
            denials = account_denials[key]
            expire(denials, now)
            denials.append(now)
            if len(denials) == config.denial_threshold:
                emit("repeated_denials", "medium", event, len(denials))

    return {
        "schema_version": 1,
        "config": asdict(config),
        "period": {"start": _iso(events[0].timestamp), "end": _iso(events[-1].timestamp)} if events else None,
        "event_types": dict(sorted(Counter(e.event for e in events).items())),
        "alert_count": sum(rule_counts.values()),
        "alerts_omitted": sum(rule_counts.values()) - len(alerts),
        "rule_counts": dict(sorted(rule_counts.items())),
        "alerts": [asdict(alert) for alert in alerts],
    }


def build_report(stream: BinaryIO, config: Config) -> dict:
    events, intake = read_events(stream)
    report = analyze(events, config)
    report["input"] = intake
    return report


def render_text(report: dict) -> str:
    intake = report["input"]
    lines = [
        "LOGSENTINEL | DEFENSIVE TRIAGE REPORT",
        "Signals are hypotheses, not proof of compromise.",
        f"Rows: {intake['rows']} | Valid: {intake['valid_rows']} | Blank: {intake['blank_rows']} | Rejected: {intake['rejected_rows']}",
        f"Alerts: {report['alert_count']} ({report['alerts_omitted']} omitted by report limit)",
    ]
    if report["period"]:
        lines += [f"Period: {report['period']['start']} to {report['period']['end']}"]
    for alert in report["alerts"]:
        label = f"{alert['source']} / {alert['account'] or 'multiple accounts'}"
        lines.extend([
            f"[{alert['severity'].upper()}] {alert['observed_at']} {alert['rule']} | {label}",
            f"  Count: {alert['count']} within {alert['window_minutes']} min",
            f"  Mitigation: {alert['mitigation']}",
        ])
    if intake["rejection_reasons"]:
        lines += ["Input issues: " + ", ".join(f"{k}={v}" for k,v in intake["rejection_reasons"].items())]
    return "\n".join(lines) + "\n"
