"""Daily expiry reminders use synthetic inventory and a fake HA service."""
from datetime import UTC, datetime, timedelta
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from client_certificates_ha import alerts, web


class DailyExpiryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "daily.json"
        self.now = datetime(2026, 1, 1, 9, 15, tzinfo=UTC)
        self.messages = []

    def device(self, serial, days, seconds=0):
        return {"serial": serial, "expires": (self.now + timedelta(days=days, seconds=seconds)).isoformat(),
                "label": "Private fixture name"}

    def check(self, *devices, delta=timedelta(0), enabled=True):
        alerts.check_daily({"devices": devices}, self.state, lambda *args: self.messages.append(args),
                           enabled=enabled, now=self.now + delta)

    def test_exact_60_day_threshold_and_per_record_notifications(self):
        old = self.device("AAA012345678", 60)
        future = self.device("B123456789", 60, 1)
        self.check(old, future)
        key, title, message = self.messages[0]
        self.assertEqual(len(self.messages), 1)
        self.assertTrue(title.startswith("Critical:"))
        self.assertIn("60 days", title)
        self.assertIn("12345678", message)
        self.assertNotIn("Private fixture name", message)
        self.assertNotIn(old["serial"], self.state.read_text())
        self.check(old, future, delta=timedelta(seconds=1))
        self.assertEqual(len(self.messages), 2)
        self.assertNotEqual(self.messages[-1][0], key)

    def test_repeats_across_restarts_and_after_expiry_no_duplicate_daily(self):
        leaf = self.device("ABCDABCD", 1)
        self.check(leaf)
        self.check(leaf, delta=timedelta(hours=23, minutes=59))
        self.assertEqual(len(self.messages), 1)
        self.check(leaf, delta=timedelta(days=1))
        self.check(leaf, delta=timedelta(days=2))
        self.check(leaf, delta=timedelta(days=5))
        self.assertEqual(len(self.messages), 4)
        self.assertEqual(len({x[0] for x in self.messages}), 1)
        self.assertTrue(all("expired" in msg[1] for msg in self.messages[1:]))

    def test_delete_dismisses_only_the_removed_record_and_stops_daily_updates(self):
        old, keep = self.device("AAAAAA", -30), self.device("BBBBBB", -1)
        self.check(old, keep)
        old_id, keep_id = [m[0] for m in self.messages]
        self.check(keep, delta=timedelta(seconds=1))
        self.assertEqual(self.messages[-1], (old_id, "", ""))
        self.check(keep, delta=timedelta(days=1))
        self.assertEqual(self.messages[-1][0], keep_id)
        self.assertEqual(set(json.loads(self.state.read_text())), {keep_id})

    def test_disabled_cleans_existing_reminders_without_creating(self):
        leaf = self.device("AAABBB", 10)
        self.check(leaf)
        key = self.messages[0][0]
        self.check(leaf, enabled=False)
        self.check(leaf, enabled=False, delta=timedelta(days=1))
        self.assertEqual(len(self.messages), 2)
        self.assertEqual(self.messages[-1], (key, "", ""))
        self.assertEqual(json.loads(self.state.read_text()), {})

    def test_retry_failure_does_not_advance_or_block_other_certificates(self):
        first, second = self.device("ABCABC", 30), self.device("BBBCCC", 30)
        history = []
        def flaky(key, title, message):
            if "ABCABC" in message:
                raise OSError("synthetic service outage")
            history.append(key)
        with self.assertRaises(OSError):
            alerts.check_daily({"devices":[first, second]}, self.state, flaky, now=self.now)
        self.assertEqual(len(history), 1)
        self.assertEqual(set(json.loads(self.state.read_text())), set(history))
        self.check(first, second, delta=timedelta(minutes=15))
        self.assertEqual(len(self.messages), 1)
        self.assertNotIn(self.messages[0][0], history)

    def test_upgrade_defaults_daily_on_and_maintains_old_summary_choice(self):
        path = self.state
        self.assertEqual(web._notification_options(path), (False, True))
        path.write_text('{"notifications": true}')
        self.assertEqual(web._notification_options(path), (True, True))
        path.write_text('{"notifications": true, "daily_expiry_alerts": false}')
        self.assertEqual(web._notification_options(path), (True, False))

    @patch("client_certificates_ha.alerts.http.client.HTTPConnection")
    def test_service_uses_stable_owned_notification_id_and_critical_title(self, conn):
        http = conn.return_value
        http.getresponse.return_value.status = 200
        key = alerts.DAILY_PREFIX + "c" * 64
        alerts.send_notification("synthetic-token", "reminder", notification_id=key, title="Critical: fixture")
        path = http.request.call_args.args[1]
        body = json.loads(http.request.call_args.kwargs["body"])
        self.assertEqual(path, "/core/api/services/persistent_notification/create")
        self.assertEqual(body, {"notification_id":key,"title":"Critical: fixture","message":"reminder"})
        alerts.send_notification("synthetic-token", "", notification_id=key)
        self.assertEqual(http.request.call_args.args[1], "/core/api/services/persistent_notification/dismiss")
        with self.assertRaises(ValueError):
            alerts.send_notification("synthetic-token", "", notification_id="other_service_notification")

    @patch("client_certificates_ha.alerts.http.client.HTTPConnection")
    def test_service_logs_http_outcomes_without_private_payload_or_transport_details(self, conn):
        http = conn.return_value
        token = "private-synthetic-token"
        message = "secret synthetic body"
        title = "secret synthetic title"
        notification_id = alerts.DAILY_PREFIX + "d" * 64
        with self.assertLogs("client_certificates_ha.alerts", level="INFO") as capture:
            http.getresponse.return_value.status = 200
            alerts.send_notification(token, message, notification_id=notification_id, title=title)
            http.getresponse.return_value.status = 403
            with self.assertRaises(OSError):
                alerts.send_notification(token, "", notification_id=notification_id)
            http.getresponse.side_effect = OSError("synthetic private host or callback")
            with self.assertRaises(OSError):
                alerts.send_notification(token, message, notification_id=notification_id, title=title)
        self.assertIn("scope=daily action=create outcome=accepted http_status=200", capture.output[0])
        self.assertIn("scope=daily action=dismiss outcome=rejected http_status=403", capture.output[1])
        self.assertIn("scope=daily action=create outcome=transport_error", capture.output[2])
        for line in capture.output:
            for private in (token, message, title, notification_id, "synthetic private host"):
                self.assertNotIn(private, line)
