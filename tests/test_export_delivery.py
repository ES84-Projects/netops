from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile
from datetime import date
from unittest.mock import AsyncMock, patch
from types import SimpleNamespace

from click.testing import CliRunner

from netops.cli.daily_export import daily_export_cli
from netops.emailer import attachment_message, send_email_with_attachment
from netops.export_delivery import build_email_archives
from netops.inventory import Device
from netops.junos_incremental import incremental_logs, export_lock, load_state, save_state


class ArchiveDeliveryTests(unittest.TestCase):
    def test_size_bounded_sanitized_zips_restore_all_allowed_bytes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "full.zip"
            large = os.urandom(75_000)
            originals = {"site/config.conf": b"configuration", "site/large.log": large,
                         "site/hotspot/index.html": b"private", "site/run.PS1": b"blocked"}
            with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for name, data in originals.items():
                    archive.writestr(name, data)
            before = hashlib.sha256(source.read_bytes()).digest()
            parts, omitted = build_email_archives(source, root / "email", max_archive_bytes=12_000)
            self.assertEqual(omitted, 2)
            self.assertGreater(len(parts), 1)
            extracted = {}
            for part in parts:
                self.assertLessEqual(part.stat().st_size, 12_000)
                with zipfile.ZipFile(part) as archive:
                    self.assertIsNone(archive.testzip())
                    for name in archive.namelist():
                        self.assertNotIn(name, extracted)
                        extracted[name] = archive.read(name)
            manifest = json.loads(extracted.pop("__email_fragments__/manifest.json"))
            for item in manifest["files"]:
                extracted[item["original_path"]] = b"".join(extracted.pop(name) for name in item["fragments_in_order"])
            self.assertEqual(extracted, {name: data for name, data in originals.items()
                                         if name not in {"site/hotspot/index.html", "site/run.PS1"}})
            self.assertEqual(hashlib.sha256(source.read_bytes()).digest(), before)

    def test_actual_25mb_encoded_message_limit(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "large.zip"
            with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("site/log.txt", os.urandom(20_000_000))
            parts, _ = build_email_archives(source, root / "email",
                                            max_archive_bytes=(25_000_000 - 250_000) * 57 // 78)
            self.assertGreater(len(parts), 1)
            for part in parts:
                encoded = attachment_message("sender@example.org", "recipient@example.org", "Daily [1/2]",
                                             "Summary\n" + "sample " * 1000, part)
                self.assertLessEqual(len(encoded), 25_000_000)

    def test_smtp_submits_the_exact_preflight_bytes_and_enforces_cap(self):
        with TemporaryDirectory() as directory:
            attachment = Path(directory) / "file.zip"
            attachment.write_bytes(os.urandom(1000))
            with patch("netops.emailer.smtplib.SMTP") as smtp:
                send_email_with_attachment("a@example.org", "p", "smtp.example", 587,
                                           ["b@example.org"], "subject", "summary", attachment,
                                           max_message_bytes=5000)
                message = smtp.return_value.__enter__.return_value.sendmail.call_args.args[2]
                self.assertIsInstance(message, bytes)
                self.assertIn(b"\r\n", message)
                self.assertLessEqual(len(message), 5000)
            with patch("netops.emailer.smtplib.SMTP") as smtp:
                with self.assertRaises(ValueError):
                    send_email_with_attachment("a", "p", "smtp.example", 587, ["b"], "s", "b",
                                               attachment, max_message_bytes=100)
                smtp.return_value.__enter__.return_value.sendmail.assert_not_called()


class JunosIncrementalTests(unittest.TestCase):
    def test_rotation_and_gzip_only_emit_new_entries(self):
        first = {"junos-log/edge_audit.1.gz": gzip.compress(b"oldest\n"),
                 "junos-log/edge_audit.0.gz": gzip.compress(b"older\n"),
                 "junos-log/edge_audit": b"latest\n",
                 "junos-log/edge_commit-history.txt": b"commit snapshot"}
        output, state, warnings = incremental_logs(first, {})
        self.assertEqual(output["junos-log/edge_audit_new.log"], b"oldest\nolder\nlatest\n")
        self.assertIn("initial baseline", warnings[0])
        second = {"junos-log/edge_audit.2.gz": gzip.compress(b"oldest\n"),
                  "junos-log/edge_audit.1.gz": gzip.compress(b"older\n"),
                  "junos-log/edge_audit.0.gz": gzip.compress(b"latest\n"),
                  "junos-log/edge_audit": b"new\nnew\n"}
        output, state, warnings = incremental_logs(second, state)
        self.assertEqual(output, {"junos-log/edge_audit_new.log": b"new\nnew\n"})
        self.assertEqual(warnings, [])
        output, unchanged, _ = incremental_logs(second, state)
        self.assertEqual(output, {})
        self.assertEqual(state, unchanged)

    def test_cli_expanded_rotations_match_sftp_cursor(self):
        _, state, _ = incremental_logs({"junos-log/edge_audit": b"one\r\ntwo\r\n"}, {})
        output, _, warnings = incremental_logs({"junos-log/edge_audit.0.txt": b"one\ntwo\n",
                                                "junos-log/edge_audit": b"three\n"}, state)
        self.assertEqual(output, {"junos-log/edge_audit_new.log": b"three\n"})
        self.assertEqual(warnings, [])

    def test_missing_overlap_replays_available_logs_and_warns(self):
        _, state, _ = incremental_logs({"junos-log/edge_audit": b"old\n"}, {})
        output, _, warnings = incremental_logs({"junos-log/edge_audit": b"different\n"}, state)
        self.assertEqual(output["junos-log/edge_audit_new.log"], b"different\n")
        self.assertIn("possible gap", warnings[0])

    def test_configured_base_with_numeric_suffix_is_a_separate_stream(self):
        bases = {"junos-log/edge_audit", "junos-log/edge_audit.1.txt"}
        logs = {"junos-log/edge_audit": b"one\n", "junos-log/edge_audit.1.txt": b"separate\n",
                "junos-log/edge_audit.1.txt.0.gz": gzip.compress(b"separate older\n")}
        output, state, _ = incremental_logs(logs, {}, bases)
        self.assertEqual(output["junos-log/edge_audit_new.log"], b"one\n")
        self.assertEqual(output["junos-log/edge_audit.1.txt_new.log"], b"separate older\nseparate\n")
        self.assertEqual(len(state), 2)

    def test_corrupt_rotation_preserves_raw_files_and_holds_cursor(self):
        logs = {"junos-log/edge_audit.0.gz": b"bad gzip", "junos-log/edge_audit": b"one\n"}
        output, state, warnings = incremental_logs(logs, {})
        self.assertEqual(output, logs)
        self.assertEqual(state, {})
        self.assertIn("unreadable gzip", warnings[0])

    def test_long_stream_keeps_only_32_hashes_and_recovers_missed_runs(self):
        lines = [f"line {number}\n".encode() for number in range(1000)]
        _, state, _ = incremental_logs({"junos-log/edge_audit": b"".join(lines[:500])}, {})
        self.assertEqual(len(state["junos-log/edge_audit"]), 32)
        output, _, _ = incremental_logs({"junos-log/edge_audit": b"".join(lines)}, state)
        self.assertEqual(output["junos-log/edge_audit_new.log"], b"".join(lines[500:]))

    def test_atomic_state_validation_and_process_lock(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            state = {"version": 1, "devices": {}}
            save_state(path, state)
            self.assertEqual(load_state(path), state)
            lock = path.with_suffix(".lock")
            with export_lock(lock):
                with self.assertRaises(RuntimeError):
                    with export_lock(lock):
                        self.fail("lock unexpectedly acquired")
            with export_lock(lock):
                pass
            path.write_text('{"version":1,"devices":{"d":{"log":["invalid"]}}}')
            with self.assertRaises(ValueError):
                load_state(path)


class DailyExportIntegrationTests(unittest.TestCase):
    def run_export(self, root, *, extra=(), upload_error=None, email_error=None,
                   cleanup_error=None, collection_error=None, log_content=b"line one\nline two\n"):
        device = Device("Site", "edge", "192.0.2.1", "Junos", ["backup"], "ssh", 22, "U", "P", True)
        result = ("Site", {}, {}, {"junos-log/edge_audit": log_content,
                                  "hotspot/edge/index.html": b"asset"},
                  {"edge_export.conf": "set system host-name edge"}, collection_error)
        uploaded = []
        sent = []
        def upload(path, *args, **kwargs):
            uploaded.append((path.name, path.read_bytes()))
            if upload_error:
                raise upload_error
            return "/server/" + path.name
        def email(*args, **kwargs):
            sent.append((args[5], args[6], args[7].read_bytes(), kwargs))
            if email_error:
                raise email_error
        cleanup = SimpleNamespace(scanned=5, matched=4, expired=["old"], deleted=["old"],
                                  failed=[], dry_run=False, cutoff_date=date(2026, 9, 17))
        with patch.dict(os.environ, {"NETOPS_FILES_DIR": str(root), "GMAIL_USER": "test@example.org"}), \
             patch("netops.cli.daily_export.load_env"), \
             patch("netops.cli.daily_export.load_inventory_csv", return_value=[device]), \
             patch("netops.cli.daily_export._collect_one", new=AsyncMock(return_value=result)) as collect, \
             patch("netops.cli.daily_export.upload_to_file_server", side_effect=upload), \
             patch("netops.cli.daily_export.cleanup_old_daily_exports", return_value=cleanup,
                   side_effect=cleanup_error) as clean, \
             patch("netops.cli.daily_export.send_email_with_attachment", side_effect=email), \
             patch("netops.cli.daily_export.remove_from_file_server", return_value=True):
            run = CliRunner().invoke(daily_export_cli, ["--no-progress", "--no-hashlog-report",
                                                       "--junos-state", str(root / "state.json"), *extra])
        return run, uploaded, sent, clean, collect

    def test_single_server_archive_separate_safe_email_summary_and_90_day_cleanup(self):
        from io import BytesIO
        with TemporaryDirectory() as directory:
            root = Path(directory)
            run, uploaded, sent, clean, _ = self.run_export(root)
            self.assertEqual(run.exit_code, 0, run.output)
            self.assertEqual(len(uploaded), 1)
            self.assertEqual(len(sent), 1)
            self.assertEqual(clean.call_args.kwargs["retention_days"], 90)
            with zipfile.ZipFile(BytesIO(uploaded[0][1])) as full:
                self.assertTrue(any("/hotspot/" in name for name in full.namelist()))
                self.assertTrue(any(name.endswith("/SUMMARY.txt") for name in full.namelist()))
            with zipfile.ZipFile(BytesIO(sent[0][2])) as email:
                self.assertFalse(any("/hotspot/" in name for name in email.namelist()))
            self.assertIn("Retention: 90 days", sent[0][1])
            self.assertIn("security exclusions: 1", sent[0][1])
            self.assertEqual(sent[0][3]["max_message_bytes"], 25_000_000)
            self.assertTrue((root / "state.json").exists())
            self.assertEqual(list(root.glob("*.zip")), [])
            second, archives, _, _, _ = self.run_export(root)
            self.assertEqual(second.exit_code, 0, second.output)
            self.assertNotEqual(uploaded[0][0], archives[0][0])
            with zipfile.ZipFile(BytesIO(archives[0][1])) as full:
                self.assertFalse(any(name.endswith("_new.log") for name in full.namelist()))

    def test_failed_upload_does_not_advance_cursor_and_retains_local_archive(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            run, _, sent, clean, _ = self.run_export(root, upload_error=OSError("failed upload"))
            self.assertNotEqual(run.exit_code, 0)
            self.assertFalse((root / "state.json").exists())
            self.assertEqual(len(list(root.glob("*.zip"))), 1)
            self.assertEqual(sent, [])
            clean.assert_not_called()

    def test_multiple_email_parts_still_upload_only_one_full_archive(self):
        with TemporaryDirectory() as directory:
            run, uploaded, sent, _, _ = self.run_export(Path(directory), extra=["--email-max-mb", "1"],
                                                        log_content=os.urandom(1_400_000))
            self.assertEqual(run.exit_code, 0, run.output)
            self.assertEqual(len(uploaded), 1)
            self.assertGreater(len(sent), 1)
            self.assertIn(f"[1/{len(sent)}]", sent[0][0])
            self.assertIn(f"[{len(sent)}/{len(sent)}]", sent[-1][0])

    def test_corrupt_state_stops_before_collection(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "state.json").write_text("bad json")
            run, uploaded, sent, clean, collect = self.run_export(root)
            self.assertNotEqual(run.exit_code, 0)
            self.assertEqual(uploaded, [])
            self.assertEqual(sent, [])
            clean.assert_not_called()
            collect.assert_not_called()

    def test_email_failure_retains_archived_data_and_reports_failure(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            run, _, _, _, _ = self.run_export(root, email_error=OSError("SMTP failure"))
            self.assertNotEqual(run.exit_code, 0)
            self.assertIn("Email delivery incomplete", run.output)
            self.assertFalse((root / "state.json").exists())
            self.assertEqual(len(list(root.glob("*.zip"))), 1)

    def test_cleanup_failure_is_visible_in_email_and_exit_code(self):
        with TemporaryDirectory() as directory:
            run, uploaded, sent, _, _ = self.run_export(Path(directory), cleanup_error=OSError("permission denied"))
            self.assertNotEqual(run.exit_code, 0)
            self.assertEqual(len(uploaded), 1)
            self.assertEqual(len(sent), 1)
            self.assertIn("RETENTION FAILED: permission denied", sent[0][1])

    def test_testing_does_not_advance_cursor_or_delete_old_archives(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            run, _, _, clean, collect = self.run_export(root, extra=["--testing"])
            self.assertEqual(run.exit_code, 0, run.output)
            self.assertTrue(clean.call_args.kwargs["dry_run"])
            self.assertFalse((root / "state.json").exists())
            self.assertFalse(collect.call_args.kwargs["delete_remote_logs"])

    def test_test_recipient_only_delivery_holds_full_distribution_cursor(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            run, _, sent, _, _ = self.run_export(root, extra=["--no-email"])
            self.assertEqual(run.exit_code, 0, run.output)
            self.assertFalse((root / "state.json").exists())
            self.assertIn("test-recipient delivery", sent[0][1])

    def test_incomplete_collection_holds_device_cursor(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            run, _, sent, _, _ = self.run_export(root, collection_error="unreadable rotation")
            self.assertEqual(run.exit_code, 0, run.output)
            self.assertEqual(load_state(root / "state.json")["devices"], {})
            self.assertIn("cursor held", sent[0][1])


if __name__ == "__main__":
    unittest.main()
