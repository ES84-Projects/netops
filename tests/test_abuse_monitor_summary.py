"""Offline collection/digest tests. Telegram and router access stay mocked."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import importlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from click.testing import CliRunner

from netops.abuse_monitor import TAG, fingerprint
from netops.junos_incremental import export_lock
from netops.reports import abuse_monitor as reports

cli = importlib.import_module("netops.cli.abuse_monitor")
NOW = datetime(2026, 12, 29, 14, 0, tzinfo=timezone.utc)


def activity(origin="forwarded", source="192.0.2.10", count=1, destination="77.247.67.194", port=443):
    return {"origin": origin, "source": source, "observations": count, "destination": destination, "port": port}


def snapshot(when=NOW - timedelta(minutes=1), *, sites=("Colony Village",), matches=None,
             failed=(), warnings=(), baseline=False):
    matches = matches or {}
    return {"version": 1, "summary_version": 1, "incident": TAG, "collected_at": when.isoformat(),
            "targets": [{"site": site, "ip": f"192.0.2.{i}", "port": 22} for i, site in enumerate(sites, 1)],
            "devices": [{"site": site, "verification": "OK", "warnings": list(warnings),
                         "initial_baseline": baseline, "activity": matches.get(site, []), "logs": []}
                        for site in sites if site not in failed],
            "errors": [f"{site}: SSH connection timed out" for site in failed]}


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.directory = self.root / "captures"
        self.state = self.root / "summary.json"
        self.sender = Mock()
        self.sites = ("Colony Village",)

    def write(self, data):
        self.directory.mkdir(exist_ok=True)
        path = self.directory / f"capture_{len(list(self.directory.glob('*.json')))}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def run_summary(self, **kwargs):
        options = {"now": NOW, "sender": self.sender}
        options.update(kwargs)
        return reports.summarize(self.directory, self.state, self.sites, **options)

    def scope(self):
        return next(iter(reports.load_summary_state(self.state)["scopes"].values()))

    def test_one_combined_message_for_multiple_sites_and_polls_separates_origins(self):
        self.sites = ("Colony Village", "Norge")
        self.write(snapshot(NOW - timedelta(minutes=6), sites=self.sites,
                            matches={"Colony Village": [activity(count=3)], "Norge": [activity("router", count=2)]}, baseline=True))
        self.write(snapshot(sites=self.sites, matches={"Colony Village": [activity(count=4), activity(port=80)]}))
        result = self.run_summary(telegram=True)
        self.sender.assert_called_once()
        self.assertTrue(result["sent"])
        self.assertIn("10 captured log observations", result["message"])
        self.assertIn("Colony Village: FWD 8 (1 sources), RTR 0", result["message"])
        self.assertIn("Norge: FWD 0 (0 sources), RTR 2", result["message"])
        self.assertIn("2/2 sites currently healthy", result["message"])
        self.assertIn("initial buffered baseline", result["message"])
        report = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
        self.assertEqual(len(report["activity"]), 3)
        self.assertTrue(Path(result["path"]).with_suffix(".txt").exists())

    def test_quiet_period_suppresses_delivery_but_advances_acknowledged_progress(self):
        self.write(snapshot())
        result = self.run_summary(telegram=True)
        self.assertTrue(result["quiet"])
        self.assertFalse(result["sent"])
        self.sender.assert_not_called()
        self.assertEqual(len(self.scope()["seen"]), 1)
        self.assertEqual(self.scope()["through"], NOW.isoformat())

    def test_copied_archive_is_counted_once_even_under_a_different_filename(self):
        data = snapshot(matches={"Colony Village": [activity(count=3)]})
        self.write(data)
        self.write(data)
        result = self.run_summary(telegram=True)
        self.assertIn("3 captured log observations", result["message"])
        self.assertEqual(len(self.scope()["seen"]), 1)

    def test_include_quiet_override_sends_one_health_digest(self):
        self.write(snapshot())
        result = self.run_summary(telegram=True, only_active=False)
        self.assertTrue(result["sent"])
        self.sender.assert_called_once()

    def test_repeated_poll_does_not_replay_yesterdays_activity_and_recurring_source_is_reported(self):
        self.write(snapshot(matches={"Colony Village": [activity(count=3)]}))
        self.run_summary(telegram=True)
        self.write(snapshot(NOW + timedelta(hours=24) - timedelta(minutes=1)))
        quiet = self.run_summary(telegram=True, now=NOW + timedelta(hours=24))
        self.assertTrue(quiet["quiet"])
        self.assertEqual(self.sender.call_count, 1)
        self.write(snapshot(NOW + timedelta(hours=48) - timedelta(minutes=1), matches={"Colony Village": [activity(count=2)]}))
        result = self.run_summary(telegram=True, now=NOW + timedelta(hours=48))
        self.assertIn("2 captured log observations", result["message"])
        self.assertEqual(self.sender.call_count, 2)

    def test_collection_failure_is_reported_even_without_matches(self):
        self.write(snapshot(failed=self.sites))
        result = self.run_summary(telegram=True)
        self.assertTrue(result["has_problems"])
        self.assertTrue(result["sent"])
        self.assertIn("0/1 sites currently healthy", result["message"])

    def test_staleness_is_reported_even_without_matches(self):
        self.write(snapshot(NOW - timedelta(minutes=16)))
        result = self.run_summary(telegram=True)
        self.assertTrue(result["has_problems"])
        self.assertTrue(result["sent"])
        self.assertIn("stale collection", result["message"])

    def test_recovered_outage_is_retained_as_period_problem(self):
        self.write(snapshot(NOW - timedelta(minutes=6), failed=self.sites))
        self.write(snapshot())
        result = self.run_summary(telegram=True)
        self.assertTrue(result["sent"])
        self.assertTrue(result["has_problems"])
        self.assertIn("1/1 sites currently healthy", result["message"])

    def test_gap_warning_sends_summary_and_keeps_details(self):
        self.write(snapshot(warnings=("Previous logs no longer overlap: possible collection gap",)))
        result = self.run_summary(telegram=True)
        self.assertTrue(result["has_problems"])
        report = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
        self.assertEqual(report["sites"][0]["warnings"], 1)

    def test_selected_site_does_not_consume_or_notify_other_properties_activity(self):
        self.write(snapshot(sites=("Colony Village", "Norge"), matches={"Norge": [activity(count=100)]}, failed=("Norge",)))
        result = self.run_summary(telegram=True)
        self.assertTrue(result["quiet"])
        self.assertNotIn("Norge", result["message"])
        self.sender.assert_not_called()

    def test_missing_archives_and_old_archive_format_are_never_an_all_clear(self):
        result = self.run_summary(telegram=True)
        self.assertTrue(result["has_problems"])
        old = snapshot()
        old.pop("summary_version")
        old["devices"][0].pop("activity")
        self.write(old)
        result = self.run_summary(telegram=True)
        report = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
        self.assertTrue(any("predates" in issue for issue in report["problems"]))

    def test_corrupt_archive_and_invalid_activity_are_visible_collection_problems(self):
        path = self.write(snapshot())
        path.write_text("invalid JSON", encoding="utf-8")
        bad = snapshot(matches={"Colony Village": [activity()]})
        bad["devices"][0]["activity"][0]["observations"] = -1
        self.write(bad)
        result = self.run_summary(telegram=True)
        self.assertTrue(result["has_problems"])
        self.assertIn("0 captured log observations", result["message"])

    def test_dry_run_has_no_state_lock_artifact_or_telegram_side_effects(self):
        self.write(snapshot(matches={"Colony Village": [activity()]}))
        result = self.run_summary(telegram=True, dry_run=True)
        self.assertIn("1 captured log observations", result["message"])
        self.assertFalse(self.state.exists())
        self.assertFalse(self.state.with_suffix(".json.lock").exists())
        self.assertFalse((self.directory / "summaries").exists())
        self.sender.assert_not_called()

    def test_local_report_does_not_consume_telegram_backlog(self):
        self.write(snapshot(matches={"Colony Village": [activity()]}))
        result = self.run_summary()
        self.assertTrue(Path(result["path"]).exists())
        self.assertFalse(self.state.exists())
        self.sender.assert_not_called()
        self.assertTrue(self.run_summary(telegram=True)["sent"])

    def test_failed_send_retries_exact_message_before_summarizing_new_data(self):
        first = self.write(snapshot(matches={"Colony Village": [activity(count=2)]}))
        self.sender.side_effect = RuntimeError("secret-token")
        with self.assertRaisesRegex(RuntimeError, "exact summary remains pending") as raised:
            self.run_summary(telegram=True)
        self.assertNotIn("secret-token", str(raised.exception))
        before = deepcopy(self.scope())
        self.assertIsNone(before["through"])
        message = self.sender.call_args.args[1]
        self.write(snapshot(NOW + timedelta(minutes=1), matches={"Colony Village": [activity("router", count=5)]}))
        first.unlink()  # queued summary survives source archive removal
        self.sender.side_effect = None
        result = self.run_summary(telegram=True, now=NOW + timedelta(minutes=2))
        self.assertTrue(result["pending_retry"])
        self.assertEqual(self.sender.call_args.args[1], message)
        result = self.run_summary(telegram=True, now=NOW + timedelta(minutes=2))
        self.assertIn("5 captured log observations", result["message"])
        self.assertFalse(result["pending_retry"])

    def test_report_write_or_pending_checkpoint_failure_prevents_delivery(self):
        self.write(snapshot(matches={"Colony Village": [activity()]}))
        for target in ("write_exclusive", "save_summary_state"):
            with patch.object(reports, target, side_effect=OSError("disk unavailable")), self.assertRaises(OSError):
                self.run_summary(telegram=True)
        self.sender.assert_not_called()

    def test_ack_write_failure_retains_pending_for_recovery(self):
        self.write(snapshot(matches={"Colony Village": [activity()]}))
        real_save = reports.save_summary_state
        calls = []

        def save(path, state):
            calls.append(None)
            if len(calls) == 2:
                raise OSError("acknowledgment unavailable")
            real_save(path, state)

        with patch.object(reports, "save_summary_state", side_effect=save), self.assertRaises(OSError):
            self.run_summary(telegram=True)
        self.sender.assert_called_once()
        self.assertIsNotNone(self.scope()["pending"])
        self.assertIsNone(self.scope()["through"])

    def test_late_written_collection_is_included_even_if_its_timestamp_precedes_last_report(self):
        self.write(snapshot())
        self.run_summary(telegram=True)
        self.write(snapshot(NOW - timedelta(minutes=2), matches={"Colony Village": [activity(count=7)]}))
        result = self.run_summary(telegram=True, now=NOW + timedelta(minutes=1))
        self.assertIn("7 captured log observations", result["message"])
        self.assertIn("late-written", result["message"])

    def test_corrupt_or_locked_summary_state_stops_before_delivery(self):
        self.state.write_text("{}", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.run_summary(telegram=True)
        self.state.unlink()
        with export_lock(self.state.with_suffix(".json.lock")), self.assertRaisesRegex(RuntimeError, "summary"):
            self.run_summary(telegram=True)
        self.sender.assert_not_called()

    def test_top_sources_are_bounded_for_telegram_full_details_remain_in_json(self):
        self.sites = tuple(reports.SITES)
        matches = {site: [activity(source=f"10.0.{i // 256}.{i % 256}") for i in range(500)] for site in self.sites}
        self.write(snapshot(sites=self.sites, matches=matches))
        result = self.run_summary(telegram=True)
        self.assertLessEqual(len((reports.TITLE + "\n" + result["message"]).encode("utf-16-le")) // 2, 4000)
        report = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
        self.assertEqual(len(report["activity"]), 3500)

    def test_initial_lookback_and_independent_site_scopes(self):
        self.write(snapshot(NOW - timedelta(hours=25), matches={"Colony Village": [activity(count=100)]}))
        self.write(snapshot(sites=("Colony Village", "Norge")))
        result = self.run_summary(telegram=True)
        self.assertTrue(result["quiet"])
        self.sites = ("Norge",)
        self.run_summary(telegram=True)
        self.assertEqual(len(reports.load_summary_state(self.state)["scopes"]), 2)


class SummaryCLITests(unittest.TestCase):
    def test_summary_is_offline_even_without_inventory_and_never_resolves_router_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = snapshot(datetime.now(timezone.utc) - timedelta(minutes=1), matches={"Colony Village": [activity()]})
            (root / "capture.json").write_text(json.dumps(data), encoding="utf-8")
            with patch.object(cli, "make_ssh_client") as ssh, patch.object(cli, "resolve_env") as credentials, \
                 patch.object(cli, "load_inventory_csv") as inventory, patch.object(cli, "send_notification") as sender:
                result = CliRunner().invoke(cli.abuse_monitor, ["summary", "--site", "Colony Village", "--dry-run", "--telegram",
                    "--inventory", str(root / "missing.csv"), "--output-dir", str(root), "--summary-state", str(root / "state.json")])
            self.assertEqual(result.exit_code, 0, result.output)
            self.assertIn("Colony Village: FWD 1", result.output)
            ssh.assert_not_called()
            credentials.assert_not_called()
            inventory.assert_not_called()
            sender.assert_not_called()

    def test_summary_rejects_apply_and_collection_state_option(self):
        for args in (("--apply",), ("--state", "collection.json")):
            result = CliRunner().invoke(cli.abuse_monitor, ["summary", "--reported", *args])
            self.assertNotEqual(result.exit_code, 0)


if __name__ == "__main__":
    unittest.main()
