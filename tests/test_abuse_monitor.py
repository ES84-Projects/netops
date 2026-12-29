"""Offline tests only: every SSH session and Telegram delivery is mocked."""
from __future__ import annotations

from copy import deepcopy
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from click.testing import CliRunner
import paramiko

from netops import abuse_monitor as monitor
from netops.inventory import Device
from netops.junos_incremental import export_lock
from netops.transports.ssh import UnknownHostKeyError, make_ssh_client, ssh_failure_summary

cli = importlib.import_module("netops.cli.abuse_monitor")


def device(site="Colony Village", ip="192.0.2.1", **kwargs):
    values = dict(site=site, device="FW1", mgmt_ip=ip, system="Other", roles=[], access="ssh",
                  port=2222, user_env="ABUSE_TEST_USER", pw_env="ABUSE_TEST_PW", enabled=True)
    values.update(kwargs)
    return Device(**values)


def log(label="FWD", source="192.0.2.10", dst="77.247.67.194", port=443, *, ident="*1", time="12:01:00", source_port=50500):
    chain = "forward" if label == "FWD" else "output"
    return {".id": ident, "time": time, "topics": "firewall,info",
            "message": f"HY261229-{label} {chain}: in:vlan10 out:ether1, src-mac 00:11:22:33:44:55, proto TCP (SYN), {source}:{source_port}->{dst}:{port}, len 60"}


def observation(*logs, verification="OK"):
    return {"identity": "synthetic-router", "verification": verification,
            "rules": list(monitor.rule_specs()), "counters": [], "sources": [], "logs": list(logs)}


class SelectionTests(unittest.TestCase):
    def test_all_seven_enabled_ssh_fw1_without_roles_or_special_case(self):
        rows = [device(s, f"192.0.2.{i}") for i, s in enumerate(monitor.SITES, 1)]
        rows += [device("Austin Woods", enabled=False), device("Austin Woods", access="telnet")]
        self.assertEqual(len(list(monitor.targets(rows, monitor.SITES))), 7)
        self.assertEqual(len(list(monitor.targets([device(device="fw1", access="SSH")], ["colony village"]))), 1)

    def test_missing_disabled_ambiguous_and_duplicate_endpoint_rejected(self):
        for rows in ([], [device(enabled=False)], [device(access="telnet")], [device(device="FW2")],
                     [device(mgmt_ip="")], [device(port=70000)], [device(), device(ip="192.0.2.2")]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                list(monitor.targets(rows, ["Colony Village"]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            list(monitor.targets([device(), device("Norge")], ["Colony Village", "Norge"]))


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(s, **{".id": f"*{i}"}) for i, s in enumerate(monitor.rule_specs(), 1)]

    def test_rules_only_observe_reported_tcp_syn_and_keep_origins_separate(self):
        specs = list(monitor.rule_specs())
        self.assertEqual(len(specs), 4)
        self.assertEqual({s["chain"] for s in specs}, {"forward", "output"})
        self.assertEqual({s["dst-address"] for s in specs}, monitor.DESTINATIONS)
        self.assertEqual({s["action"] for s in specs}, {"log", "add-src-to-address-list"})
        for spec in specs:
            self.assertEqual((spec["protocol"], spec["dst-port"], spec["tcp-flags"], spec["connection-state"]),
                             ("tcp", "80,443", "syn,!ack", "new"))
            self.assertEqual(spec["passthrough"], "yes")
        self.assertEqual({s["address-list"] for s in specs if "address-list" in s}, {monitor.SOURCES})

    def test_semantic_readback_booleans_lists_and_host_prefix(self):
        for row in self.rows:
            row.update({"dynamic": False, "invalid": False, "disabled": False, "log": row["log"] == "yes",
                        "passthrough": True, "dst-address": row["dst-address"] + "/32",
                        "tcp-flags": ["!ack", "syn"], "dst-port": [443, 80], "protocol": "6"})
            if "address-list-timeout" in row:
                row["address-list-timeout"] = "1w"
        monitor.verify_rules([{"dynamic": True, "comment": "fasttrack dummy"}] + self.rows)

    def test_drift_extra_matchers_duplicates_disabled_invalid_and_order_fail(self):
        for change in ({"action": "drop"}, {"dst-address": "192.0.2.5"}, {"src-address": "192.0.2.0/24"},
                       {"disabled": True}, {"invalid": True}, {"passthrough": False}, {"log-prefix": "wrong"}):
            rows = deepcopy(self.rows)
            rows[0].update(change)
            with self.subTest(change=change), self.assertRaises(monitor.MonitorError):
                monitor.verify_rules(rows)
        for rows in (self.rows + self.rows[:1], self.rows[::-1], self.rows[:3],
                     [{"comment": "unrelated"}] + self.rows,
                     self.rows + [{"comment": monitor.TAG + "-unexpected"}]):
            with self.assertRaises(monitor.MonitorError):
                monitor.verify_rules(rows)

    def test_existing_correct_deployment_has_no_remote_writes(self):
        with patch.object(monitor, "preflight", return_value="synthetic"), \
             patch.object(monitor, "read_rows", side_effect=[self.rows, self.rows, [], [], []]), \
             patch.object(monitor, "run") as execute:
            result = monitor.operate(Mock(), "deploy")
        self.assertEqual(result["verification"], "OK")
        execute.assert_not_called()

    def test_new_deploy_adds_missing_then_orders_and_verifies_full_readback(self):
        reversed_rows = self.rows[::-1]
        with patch.object(monitor, "preflight", return_value="synthetic"), \
             patch.object(monitor, "read_rows", side_effect=[[], reversed_rows, self.rows, [], [], []]), \
             patch.object(monitor, "run", return_value="") as execute:
            monitor.operate(Mock(), "deploy")
        self.assertEqual(execute.call_count, 5)
        for call in execute.call_args_list[:4]:
            self.assertIn('find where comment="NETOPS-HY261229-', call.args[1])
            self.assertIn('place-before=[:pick $netopsFirst 0]', call.args[1])
        self.assertIn("move $netopsId destination=$netopsFirst", execute.call_args.args[1])

    def test_partial_deploy_resumes_only_missing_rules(self):
        with patch.object(monitor, "preflight", return_value="synthetic"), \
             patch.object(monitor, "read_rows", side_effect=[self.rows[:2], self.rows, [], [], []]), \
             patch.object(monitor, "run", return_value="") as execute:
            monitor.operate(Mock(), "deploy")
        self.assertEqual(execute.call_count, 2)
        self.assertTrue(all('RTR' in call.args[1] for call in execute.call_args_list))

    def test_all_existing_rules_preflight_before_writes_and_failed_add_not_retried(self):
        bad = deepcopy(self.rows)
        bad[-1]["disabled"] = True
        with patch.object(monitor, "preflight"), patch.object(monitor, "read_rows", return_value=bad), \
             patch.object(monitor, "run") as execute, self.assertRaises(monitor.MonitorError):
            monitor.operate(Mock(), "deploy")
        execute.assert_not_called()
        with patch.object(monitor, "preflight"), patch.object(monitor, "read_rows", return_value=[]), \
             patch.object(monitor, "run", side_effect=TimeoutError) as execute, self.assertRaises(TimeoutError):
            monitor.operate(Mock(), "deploy")
        self.assertEqual(execute.call_count, 1)

    def test_bad_post_write_semantics_fail_verification(self):
        bad = deepcopy(self.rows)
        bad[0]["dst-port"] = "80"
        with patch.object(monitor, "preflight"), patch.object(monitor, "read_rows", side_effect=[[], bad]), \
             patch.object(monitor, "run", return_value=""), self.assertRaises(monitor.MonitorError):
            monitor.operate(Mock(), "deploy")

    def test_remove_exact_comments_and_dedicated_list_including_repeat_removal(self):
        for rows in (self.rows, []):
            with patch.object(monitor, "preflight"), patch.object(monitor, "read_rows", side_effect=[rows, [], []]), \
                 patch.object(monitor, "run", return_value="") as execute:
                self.assertTrue(monitor.operate(Mock(), "remove")["removed"])
            self.assertEqual(execute.call_count, 5)
            commands = [c.args[1] for c in execute.call_args_list]
            for name, text in zip([s["comment"] for s in monitor.rule_specs()], commands):
                self.assertIn(f'comment="{name}"', text)
                self.assertNotIn("comment~", text)
            self.assertEqual(commands[-1], f'/ip firewall address-list remove [find where list="{monitor.SOURCES}"]')

    def test_remove_refuses_duplicates_before_writes_and_checks_absence(self):
        with patch.object(monitor, "preflight"), patch.object(monitor, "read_rows", return_value=self.rows + self.rows[:1]), \
             patch.object(monitor, "run") as execute, self.assertRaises(monitor.MonitorError):
            monitor.operate(Mock(), "remove")
        execute.assert_not_called()
        with patch.object(monitor, "preflight"), patch.object(monitor, "read_rows", side_effect=[self.rows, self.rows]), \
             patch.object(monitor, "run", return_value=""), self.assertRaises(monitor.MonitorError):
            monitor.operate(Mock(), "remove")

    def test_status_and_collect_only_read_even_if_verification_fails(self):
        for mode in ("status", "collect"):
            with patch.object(monitor, "preflight"), patch.object(monitor, "read_rows", side_effect=[[], [], [], [log()]]), \
                 patch.object(monitor, "run") as execute:
                result = monitor.operate(Mock(), mode)
            self.assertNotEqual(result["verification"], "OK")
            self.assertEqual(result["logs"], [log()])
            execute.assert_not_called()

    def test_marker_rc_stderr_and_record_validation_fail_closed(self):
        for output in (("failure: no permission", "", 0), (monitor.MARKER, "", 1),
                       (monitor.MARKER, "error", 0), (monitor.MARKER + "\nextra", "", 0)):
            with patch.object(monitor, "ssh_exec", return_value=output), self.assertRaises(monitor.MonitorError):
                monitor.run(Mock(), ':put "test"')
        with patch.object(monitor, "ssh_exec", return_value=('data\r\n' + monitor.MARKER + '\r\n', '', 0)) as execute:
            self.assertEqual(monitor.run(Mock(), ':put "test"', timeout=9), "data")
            self.assertEqual(execute.call_args.kwargs["timeout"], 9)
        for value in ('not records', 'NETOPS_ROWS\nR\nE', 'NETOPS_ROWS\nR\nF2:a1:b\nE\nNETOPS_ROWS_END'):
            with patch.object(monitor, "run", return_value=value), self.assertRaises(monitor.MonitorError):
                monitor.read_rows(Mock(), "read")
        with patch.object(monitor, "run", return_value="NETOPS_ROWS\nNETOPS_ROWS_END"):
            self.assertEqual(monitor.read_rows(Mock(), "read"), [])

    def test_length_framing_preserves_unicode_spaces_delimiters_and_embedded_newlines(self):
        for newline in ('\n', '\r\n'):
            value = 'røuter|comment;=\r\nsecond line '
            data = newline.join(['NETOPS_ROWS', 'R', f'F7:comment{len(value.encode("utf-8"))}:{value}',
                                 'F3:log4:true', 'E', 'NETOPS_ROWS_END'])
            self.assertEqual(monitor.decode_rows(data), [{"comment": value, "log": "true"}])
        for data in ('NETOPS_ROWS\nR\nF1:a1:b\nF1:a1:c\nE\nNETOPS_ROWS_END',
                     'NETOPS_ROWS\nNETOPS_ROWS_END\nextra', 'NETOPS_ROWS\nR\nF1:a999:short'):
            with self.assertRaises(monitor.MonitorError):
                monitor.decode_rows(data)

    def test_routeros_version_prerequisite(self):
        for version in ("6.48.7", "invalid", "5.26"):
            with patch.object(monitor, "run", return_value=version), self.assertRaises(monitor.MonitorError):
                monitor.preflight(Mock())
        for version in ("6.49.18 (long-term)", "7.1", "7.17.2 (stable)"):
            with patch.object(monitor, "run", side_effect=[version, "synthetic"]):
                self.assertEqual(monitor.preflight(Mock()), "synthetic")


class CollectionStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "state.json"
        self.state = monitor.load_state(self.path)

    def test_parser_separates_origins_and_validates_packet_destination(self):
        self.assertEqual(monitor.parse_match(log())["origin"], "forwarded")
        self.assertEqual(monitor.parse_match(log("RTR"))["origin"], "router")
        good = log()
        good["topics"] = ["firewall", "info"]
        self.assertIsNotNone(monitor.parse_match(good))
        for row in (log(dst="192.0.2.20"), log(port=22), log(source="999.0.0.1"),
                    {**log(), "message": log()["message"].replace("forward:", "output:")},
                    {**log(), "topics": "script,info"}, {**log(), "message": "prefix " + log()["message"]},
                    {**log(), "message": log()["message"].replace("proto TCP", "proto UDP")}):
            self.assertIsNone(monitor.parse_match(row))

    def test_repeat_source_ports_retransmissions_and_origins_dedup_across_reload(self):
        obs = observation(log(), log(ident="*2", source_port=50501), log("RTR", ident="*3"))
        monitor.ingest(self.state, device(), obs, "2026-12-29T12:00:00+00:00")
        self.assertEqual(len(self.state["matches"]), 2)
        monitor.save_state(self.path, self.state)
        state = monitor.load_state(self.path)
        monitor.ingest(state, device(), obs, "2026-12-29T12:01:00+00:00")
        self.assertEqual(sum(i["observations"] for i in state["matches"].values()), 3)
        monitor.ingest(state, device(), observation(log(ident="*4")), "later")
        self.assertEqual(len(state["matches"]), 2)

    def test_identical_records_within_one_poll_are_counted_once(self):
        monitor.ingest(self.state, device(), observation(log(), log()), "now")
        self.assertEqual(next(iter(self.state["matches"].values()))["observations"], 1)

    def test_scope_distinguishes_properties_destinations_and_ports(self):
        for d, row in ((device(), log()), (device("Norge"), log()),
                       (device(), log(dst="77.247.67.196", ident="*2")), (device(), log(port=80, ident="*3"))):
            monitor.ingest(self.state, d, observation(row), "now")
        self.assertEqual(len(self.state["matches"]), 4)

    def test_missing_overlap_and_unparsed_logs_reported_without_losing_raw_records(self):
        monitor.ingest(self.state, device(), observation(log()), "now")
        obs = observation({**log(ident="*2"), "message": "HY261229-FWD unrecognized format"})
        warnings = monitor.ingest(self.state, device(), obs, "later")
        self.assertEqual(len(warnings), 2)
        self.assertIn("unrecognized", obs["logs"][0]["message"])

    def test_corrupt_state_rejected(self):
        for content in ('bad json', '{}', '{"version":2}', json.dumps({**self.state, "matches": {"bad": {}}})):
            self.path.write_text(content, encoding="utf-8")
            with self.assertRaises(ValueError):
                monitor.load_state(self.path)

    def test_shared_os_lock_excludes_overlapping_collectors_and_releases(self):
        lock = self.path.with_suffix(".lock")
        with export_lock(lock, operation="abuse-monitor collection"):
            with self.assertRaisesRegex(RuntimeError, "abuse-monitor collection"):
                with export_lock(lock, operation="abuse-monitor collection"):
                    self.fail("Second collector acquired lock")
        with export_lock(lock, operation="abuse-monitor collection"):
            pass

    def test_os_lock_excludes_another_python_process(self):
        lock = self.path.with_suffix(".lock")
        script = ('from pathlib import Path; import sys; '
                  'from netops.junos_incremental import export_lock; '
                  '\nwith export_lock(Path(sys.argv[1]), operation="abuse-monitor collection"): pass')
        with export_lock(lock, operation="abuse-monitor collection"):
            result = subprocess.run([sys.executable, "-c", script, str(lock)], capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Another abuse-monitor collection holds", result.stderr)
        result = subprocess.run([sys.executable, "-c", script, str(lock)], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)


class CLITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.inventory = self.root / "inventory.csv"
        self.inventory.write_text("Site,Device,MgmtIP,System,Roles,Access,Port,UserEnv,PwEnv,Enabled\n" +
                                  ''.join(f'{site},FW1,192.0.2.{i},Other,,ssh,2222,ABUSE_TEST_USER,ABUSE_TEST_PW,yes\n'
                                          for i, site in enumerate(monitor.SITES, 1)), encoding="utf-8")
        self.state = self.root / "state.json"
        self.output = self.root / "snapshots"
        self.runner = CliRunner()
        self.addCleanup(patch.stopall)
        patch.dict(os.environ, {"ABUSE_TEST_USER": "synthetic", "ABUSE_TEST_PW": "never-log-password"}).start()
        self.connect = patch.object(cli, "make_ssh_client", return_value=Mock()).start()
        self.execute = patch.object(cli, "operate", return_value=observation(log())).start()
        self.send = patch.object(cli, "send_notification").start()

    def invoke(self, *args):
        return self.runner.invoke(cli.abuse_monitor, [*args, "--inventory", str(self.inventory)])

    def collect(self, *args):
        return self.invoke("collect", "--site", "Colony Village", "--state", str(self.state),
                           "--output-dir", str(self.output), *args)

    def test_offline_plan_has_all_seven_no_credentials_connections_or_delivery(self):
        with patch.object(cli, "resolve_env") as resolve, patch.object(cli, "load_env") as load:
            result = self.invoke()
        self.assertEqual(result.exit_code, 0, result.output)
        for site in monitor.SITES:
            self.assertIn(site, result.output)
        resolve.assert_not_called()
        load.assert_not_called()
        self.connect.assert_not_called()
        self.send.assert_not_called()
        self.assertNotIn("allow-austin", result.output)

    def test_mutation_and_selection_guards(self):
        for args in (("deploy", "--reported"), ("remove", "--reported"), ("status",),
                     ("status", "--reported", "--apply"), ("collect", "--reported", "--apply"),
                     ("plan", "--telegram"), ("deploy", "--reported", "--apply", "--dry-run"),
                     ("status", "--reported", "--site", "Norge"), ("plan", "--allow-austin")):
            result = self.invoke(*args)
            self.assertNotEqual(result.exit_code, 0, (args, result.output))
        self.connect.assert_not_called()
        self.send.assert_not_called()

    def test_shared_transport_credentials_host_keys_timeout_and_close(self):
        hosts = self.root / "known_hosts"
        hosts.touch()
        with patch.object(cli, "resolve_env", return_value=("synthetic", "never-log-password")) as resolve:
            result = self.invoke("status", "--site", "Austin Woods", "--known-hosts", str(hosts), "--timeout", "9")
        self.assertEqual(result.exit_code, 0, result.output)
        resolve.assert_called_once_with("ABUSE_TEST_USER", "ABUSE_TEST_PW")
        self.connect.assert_called_once_with("192.0.2.2", 2222, "synthetic", "never-log-password", timeout=9,
                                             strict_host_key=True, known_hosts=str(hosts))
        self.execute.assert_called_once_with(self.connect.return_value, "status", timeout=9)
        self.connect.return_value.close.assert_called_once()
        self.assertNotIn("never-log-password", result.output)

    def test_explicit_relaxed_host_keys(self):
        result = self.invoke("status", "--site", "Norge", "--no-strict-host-key")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertFalse(self.connect.call_args.kwargs["strict_host_key"])

    def test_all_credentials_resolved_before_any_connect(self):
        with patch.object(cli, "resolve_env", side_effect=[("u", "p"), EnvironmentError("Missing environment variables")]):
            result = self.invoke("deploy", "--reported", "--apply")
        self.assertNotEqual(result.exit_code, 0)
        self.connect.assert_not_called()

    def test_remote_failure_closes_and_redacts_then_stops_mutation(self):
        self.execute.side_effect = RuntimeError("never-log-password")
        result = self.invoke("deploy", "--reported", "--apply")
        self.assertNotEqual(result.exit_code, 0)
        self.assertNotIn("never-log-password", result.output)
        self.connect.return_value.close.assert_called_once()
        self.assertEqual(self.execute.call_count, 1)

    def test_status_reports_untrusted_key_and_fingerprint_without_partial_change_warning(self):
        key = Mock()
        key.get_name.return_value = "ssh-rsa"
        key.asbytes.return_value = b"synthetic-public-key"
        self.connect.side_effect = UnknownHostKeyError("192.0.2.1", key)
        result = self.invoke("status", "--site", "Colony Village")
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("host key is not trusted for 192.0.2.1", result.output)
        self.assertIn("SHA256:", result.output)
        self.assertIn("Status is read-only", result.output)
        self.assertNotIn("partial changes", result.output)
        self.execute.assert_not_called()
        self.send.assert_not_called()

    def test_status_distinguishes_authentication_negotiation_and_command_timeout(self):
        for exc, expected in ((paramiko.AuthenticationException("never-log-password"), "authentication failed"),
                              (paramiko.ssh_exception.IncompatiblePeer("never-log-password"), "algorithm negotiation failed"),
                              (TimeoutError("never-log-password"), "connection/handshake timed out")):
            self.connect.side_effect = exc
            result = self.invoke("status", "--site", "Colony Village")
            self.assertNotEqual(result.exit_code, 0)
            self.assertIn(expected, result.output)
            self.assertNotIn("never-log-password", result.output)
        self.connect.side_effect = None
        self.execute.side_effect = TimeoutError("never-log-password")
        result = self.invoke("status", "--site", "Colony Village")
        self.assertIn("SSH command timed out", result.output)
        self.assertNotIn("never-log-password", result.output)

    def test_collect_retains_safe_connection_reason_in_archive(self):
        self.connect.side_effect = paramiko.AuthenticationException("never-log-password")
        result = self.collect()
        self.assertNotEqual(result.exit_code, 0)
        snapshot = json.loads(next(self.output.glob("*.json")).read_text(encoding="utf-8"))
        self.assertIn("SSH authentication failed", snapshot["errors"][0])
        self.assertNotIn("never-log-password", result.output + json.dumps(snapshot))

    def test_collect_persists_raw_evidence_before_notification_and_dedups_replays(self):
        self.send.side_effect = lambda *args: self.assertTrue(self.state.exists() and bool(list(self.output.glob("*.json"))))
        result = self.collect("--telegram")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.send.call_count, 1)
        result = self.collect("--telegram")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.send.call_count, 1)
        self.execute.return_value = observation(log(ident="*2", source_port=60000))
        result = self.collect("--telegram")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.send.call_count, 1)
        self.assertTrue(next(iter(monitor.load_state(self.state)["matches"].values()))["sent"])

    def test_default_collect_accumulates_pending_then_explicit_delivery(self):
        self.assertEqual(self.collect().exit_code, 0)
        self.send.assert_not_called()
        self.assertFalse(next(iter(monitor.load_state(self.state)["matches"].values()))["sent"])
        self.assertEqual(self.collect("--telegram").exit_code, 0)
        self.send.assert_called_once()

    def test_collection_archives_incremental_activity_for_daily_summaries(self):
        self.assertEqual(self.collect().exit_code, 0)
        first = set(self.output.glob("*.json"))
        data = json.loads(next(iter(first)).read_text(encoding="utf-8"))
        self.assertEqual(data["summary_version"], 1)
        self.assertEqual(data["targets"][0]["site"], "Colony Village")
        self.assertEqual(data["devices"][0]["activity"][0]["observations"], 1)
        self.assertTrue(data["devices"][0]["initial_baseline"])
        self.assertEqual(self.collect().exit_code, 0)
        second = set(self.output.glob("*.json")) - first
        data = json.loads(next(iter(second)).read_text(encoding="utf-8"))
        self.assertEqual(data["devices"][0]["activity"], [])
        self.assertFalse(data["devices"][0]["initial_baseline"])
        self.send.assert_not_called()

    def test_failure_retains_pending_and_retries_later_with_no_secret_echo(self):
        self.send.side_effect = RuntimeError("never-log-password")
        result = self.collect("--telegram")
        self.assertNotEqual(result.exit_code, 0)
        self.assertNotIn("never-log-password", result.output)
        self.assertFalse(next(iter(monitor.load_state(self.state)["matches"].values()))["sent"])
        self.send.side_effect = None
        self.assertEqual(self.collect("--telegram").exit_code, 0)
        self.assertEqual(self.send.call_count, 2)

    def test_dry_run_reads_but_does_not_write_state_archive_or_send(self):
        result = self.collect("--dry-run", "--telegram")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.state.with_suffix(".json.lock").exists())
        self.assertFalse(self.output.exists())
        self.send.assert_not_called()
        self.assertIn("forwarded", result.output)

    def test_corrupt_state_and_locked_state_stop_before_polling(self):
        self.state.write_text("bad state", encoding="utf-8")
        self.assertNotEqual(self.collect().exit_code, 0)
        self.connect.assert_not_called()
        self.state.unlink()
        with export_lock(self.state.with_suffix(".json.lock")):
            self.assertNotEqual(self.collect().exit_code, 0)
        self.connect.assert_not_called()

    def test_archive_failure_never_advances_state_or_sends(self):
        with patch.object(cli, "write_exclusive", side_effect=OSError("disk full")):
            result = self.collect("--telegram")
        self.assertNotEqual(result.exit_code, 0)
        self.assertFalse(self.state.exists())
        self.send.assert_not_called()

    def test_pending_checkpoint_failure_suppresses_delivery(self):
        with patch.object(cli, "save_state", side_effect=OSError("state unavailable")):
            result = self.collect("--telegram")
        self.assertNotEqual(result.exit_code, 0)
        self.assertTrue(list(self.output.glob("*.json")))
        self.assertFalse(self.state.exists())
        self.send.assert_not_called()

    def test_ack_checkpoint_failure_leaves_durable_pending_for_recovery(self):
        calls = []

        def save(path, state):
            calls.append(None)
            if len(calls) == 2:
                raise OSError("state unavailable after Telegram accepted")
            monitor.save_state(path, state)

        with patch.object(cli, "save_state", side_effect=save):
            result = self.collect("--telegram")
        self.assertNotEqual(result.exit_code, 0)
        self.send.assert_called_once()
        self.assertFalse(next(iter(monitor.load_state(self.state)["matches"].values()))["sent"])

    def test_selected_site_does_not_send_other_properties_pending_notices(self):
        result = self.invoke("collect", "--reported", "--state", str(self.state), "--output-dir", str(self.output))
        self.assertEqual(result.exit_code, 0, result.output)
        self.send.assert_not_called()
        result = self.collect("--telegram")
        self.assertEqual(result.exit_code, 0, result.output)
        self.send.assert_called_once()
        state = monitor.load_state(self.state)
        self.assertEqual(sum(not item["sent"] for item in state["matches"].values()), 6)

    def test_partial_collection_keeps_other_sites_and_returns_nonzero(self):
        self.execute.side_effect = [TimeoutError("never-log-password")] + [observation(log())] * 6
        result = self.invoke("collect", "--reported", "--state", str(self.state), "--output-dir", str(self.output))
        self.assertNotEqual(result.exit_code, 0)
        self.assertEqual(self.execute.call_count, 7)
        snapshot = json.loads(next(self.output.glob("*.json")).read_text(encoding="utf-8"))
        self.assertEqual(len(snapshot["devices"]), 6)
        self.assertEqual(len(snapshot["errors"]), 1)
        self.assertNotIn("never-log-password", result.output)
        self.assertEqual(len(monitor.load_state(self.state)["matches"]), 6)

    def test_notification_limit_preserves_pending_for_next_run(self):
        self.execute.return_value = observation(log(), log("RTR", ident="*2"))
        self.assertEqual(self.collect("--telegram", "--max-notifications", "1").exit_code, 0)
        self.assertEqual(self.send.call_count, 1)
        self.assertEqual(sum(not i["sent"] for i in monitor.load_state(self.state)["matches"].values()), 1)
        self.assertEqual(self.collect("--telegram", "--max-notifications", "1").exit_code, 0)
        self.assertEqual(self.send.call_count, 2)


class SSHTransportTests(unittest.TestCase):
    def test_unknown_key_rejection_reports_public_fingerprint_without_accepting_or_saving(self):
        client, key = Mock(), Mock()
        key.get_name.return_value = "ssh-rsa"
        key.asbytes.return_value = b"synthetic-public-key"

        def connect(**kwargs):
            policy = client.set_missing_host_key_policy.call_args.args[0]
            policy.missing_host_key(client, kwargs["hostname"], key)

        client.connect.side_effect = connect
        with patch("netops.transports.ssh.paramiko.SSHClient", return_value=client), self.assertRaises(UnknownHostKeyError) as raised:
            make_ssh_client("192.0.2.1", 22, "synthetic", "never-log-password", strict_host_key=True)
        self.assertIn("192.0.2.1", ssh_failure_summary(raised.exception))
        self.assertIn("SHA256:", ssh_failure_summary(raised.exception))
        self.assertNotIn("never-log-password", ssh_failure_summary(raised.exception))
        client.close.assert_called_once()
        client.save_host_keys.assert_not_called()
        client.get_host_keys.assert_not_called()

    def test_safe_error_categories_do_not_echo_raw_error_payloads(self):
        for exc, expected in ((paramiko.BadHostKeyException("host", Mock(), Mock()), "host key mismatch"),
                              (paramiko.ssh_exception.NoValidConnectionsError({("192.0.2.1", 22): ConnectionRefusedError("secret")}), "TCP connection failed"),
                              (PermissionError("secret"), "local file access failed"),
                              (paramiko.hostkeys.InvalidHostKey("secret", ValueError("secret")), "invalid entry"),
                              (paramiko.SSHException("secret"), "handshake/session failed"),
                              (RuntimeError("secret"), "unexpected local error")):
            result = ssh_failure_summary(exc)
            self.assertIn(expected, result)
            self.assertNotIn("secret", result)

    def test_strict_keys_default_for_monitor_known_hosts_and_failed_connection_cleanup(self):
        client = Mock()
        with patch("netops.transports.ssh.paramiko.SSHClient", return_value=client):
            make_ssh_client("192.0.2.1", 2222, "synthetic", "synthetic", strict_host_key=True, known_hosts=Path("trusted_hosts"))
        client.load_system_host_keys.assert_called_once()
        client.load_host_keys.assert_called_once_with("trusted_hosts")
        self.assertIsInstance(client.set_missing_host_key_policy.call_args.args[0], paramiko.RejectPolicy)
        self.assertFalse(client.connect.call_args.kwargs["allow_agent"])
        self.assertFalse(client.connect.call_args.kwargs["look_for_keys"])
        client.connect.side_effect = paramiko.SSHException("untrusted")
        with patch("netops.transports.ssh.paramiko.SSHClient", return_value=client), self.assertRaises(paramiko.SSHException):
            make_ssh_client("192.0.2.1", 2222, "synthetic", "synthetic", strict_host_key=True)
        client.close.assert_called_once()

    def test_explicit_opt_out_and_legacy_callers_still_supported(self):
        client = Mock()
        with patch("netops.transports.ssh.paramiko.SSHClient", return_value=client):
            make_ssh_client("192.0.2.1", 22, "synthetic", "synthetic")
        self.assertIsInstance(client.set_missing_host_key_policy.call_args.args[0], paramiko.AutoAddPolicy)


if __name__ == "__main__":
    unittest.main()
