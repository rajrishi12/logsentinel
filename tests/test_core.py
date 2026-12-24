import io
import json
import unittest
from unittest.mock import patch

from logsentinel.core import Config, InputError, build_report, parse_row, render_text, MAX_LINE_BYTES


def row(ts="2026-01-01T01:00:00Z", account="synthetic-user", ip="192.0.2.5", event="login_failure"):
    return json.dumps({"timestamp": ts, "account": account, "event": event, "source_ip": ip}).encode()


def report(*rows, config=None):
    return build_report(io.BytesIO(b"\n".join(rows) + b"\n"), config or Config())


class ParserTests(unittest.TestCase):
    def test_timezone_and_ipv6_are_normalized(self):
        actual = parse_row(row("2026-01-01T06:30:00+05:30", ip="2001:db8:0:0::5"))
        self.assertEqual(actual.timestamp.isoformat(), "2026-01-01T01:00:00+00:00")
        self.assertEqual(actual.source, "2001:db8::5")

    def test_rejects_invalid_timestamp(self):
        for ts in ("2026-01-01T01:00:00", "2026-02-30T03:00:00Z", "today"):
            with self.subTest(ts=ts), self.assertRaisesRegex(InputError, "invalid_timestamp"):
                parse_row(row(ts=ts))

    def test_strict_json_and_fields(self):
        samples = [
            (b"[]", "invalid_object"),
            (b'{"account":"a","account":"b"}', "duplicate_json_key"),
            (b'{"x":NaN}', "nonstandard_json_constant"),
            (b"\xff", "invalid_json"),
            (b"{}", "missing_required_field"),
            (row(ip="not-an-ip"), "invalid_source"),
            (row(account="line\nbreak"), "invalid_account"),
            (row(event="unknown"), "unsupported_event"),
        ]
        for sample, reason in samples:
            with self.subTest(reason=reason), self.assertRaisesRegex(InputError, reason):
                parse_row(sample)

    def test_oversize_row_drains_and_continues(self):
        r = report(b"x" * (MAX_LINE_BYTES * 2), row(), b"bad", b"")
        self.assertEqual(r["input"]["valid_rows"], 1)
        self.assertEqual(r["input"]["rejected_rows"], 2)
        self.assertEqual(r["input"]["blank_rows"], 1)
        self.assertEqual(r["input"]["issue_examples"][0], {"line": 1, "reason": "line_too_long"})

    def test_row_and_byte_limits_are_fatal(self):
        with patch("logsentinel.core.MAX_ROWS", 1):
            with self.assertRaisesRegex(InputError, "input_row_limit"):
                report(row(), row())
        with patch("logsentinel.core.MAX_INPUT_BYTES", 10):
            with self.assertRaisesRegex(InputError, "input_byte_limit"):
                report(row())


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.config = Config(failure_threshold=2, spray_threshold=3, denial_threshold=2)

    def test_repeated_failure_crossing_and_success_consumption(self):
        r = report(row("2026-01-01T01:00:00Z"), row("2026-01-01T01:01:00Z"),
                   row("2026-01-01T01:02:00Z"),
                   row("2026-01-01T01:03:00Z", event="login_success"),
                   row("2026-01-01T01:04:00Z", event="login_success"), config=self.config)
        self.assertEqual(r["rule_counts"], {"repeated_failures": 1, "success_after_failures": 1})
        self.assertEqual(r["alerts"][1]["severity"], "high")
        self.assertEqual(r["alerts"][1]["count"], 3)

    def test_spray_counts_distinct_accounts_not_rows(self):
        r = report(row(account="a"), row(account="a"), row(account="b"), row(account="c"), config=self.config)
        spray = next(a for a in r["alerts"] if a["rule"] == "password_spray_signal")
        self.assertEqual(spray["count"], 3)
        self.assertIsNone(spray["account"])

    def test_out_of_order_and_inclusive_window(self):
        r = report(row("2026-01-01T01:10:00Z"), row("2026-01-01T01:00:00Z"), config=self.config)
        self.assertEqual(r["alert_count"], 1)
        r = report(row("2026-01-01T01:10:01Z"), row("2026-01-01T01:00:00Z"), config=self.config)
        self.assertEqual(r["alert_count"], 0)

    def test_expiry_rearms_rule(self):
        r = report(row("2026-01-01T01:00:00Z"), row("2026-01-01T01:01:00Z"),
                   row("2026-01-01T01:12:00Z"), row("2026-01-01T01:13:00Z"), config=self.config)
        self.assertEqual(r["rule_counts"], {"repeated_failures": 2})

    def test_distinct_sources_and_accounts_independent(self):
        r = report(row(account="a"), row(account="b"), row(account="a", ip="192.0.2.6"), config=self.config)
        self.assertEqual(r["alert_count"], 0)

    def test_denials_and_privacy(self):
        r = report(row(event="access_denied"), row(event="access_denied"), config=self.config)
        self.assertEqual(r["rule_counts"], {"repeated_denials": 1})
        for output in (json.dumps(r), render_text(r)):
            self.assertNotIn("synthetic-user", output)
            self.assertNotIn("192.0.2.5", output)
        self.assertIn("src-1 / acct-1", render_text(r))

    def test_empty_and_invalid_inputs(self):
        r = build_report(io.BytesIO(b""), self.config)
        self.assertIsNone(r["period"])
        self.assertEqual(r["input"]["rows"], 0)
        self.assertEqual(r["alert_count"], 0)
        r = report(b"bad", config=self.config)
        self.assertIsNone(r["period"])
        self.assertEqual(r["input"]["rejected_rows"], 1)

    def test_config_and_alert_cap(self):
        for kwargs in ({"window_minutes": 0}, {"spray_threshold": True}, {"denial_threshold": 1}):
            with self.assertRaises(ValueError):
                Config(**kwargs)
        with patch("logsentinel.core.MAX_ALERTS", 1):
            r = report(row(), row(), row(event="login_success"), config=self.config)
            self.assertEqual(r["alert_count"], 2)
            self.assertEqual(r["alerts_omitted"], 1)
            self.assertEqual(len(r["alerts"]), 1)


if __name__ == "__main__":
    unittest.main()
