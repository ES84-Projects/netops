from __future__ import annotations

import stat
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from netops.cli.daily_export import _collect_one_blocking, _unique_files, _junos_command, _collect_junos_logs_cli, _junos_error_detail, _junos_log_names, _is_junos_syslog
from netops.inventory import Device


class DailyExportTests(unittest.TestCase):
    def device(self, roles):
        return Device("Site", "switch", "192.0.2.1", "Juniper", roles,
                      "ssh", 2222, "USER", "PW", True)

    def collect(self, roles):
        ssh = MagicMock()
        ssh.open_sftp.return_value.listdir_attr.return_value = [
            SimpleNamespace(filename="interactive-commands", st_mode=stat.S_IFREG),
            SimpleNamespace(filename="interactive-commands.0.gz", st_mode=stat.S_IFREG),
            SimpleNamespace(filename="link", st_mode=stat.S_IFLNK),
            SimpleNamespace(filename="wtmp", st_mode=stat.S_IFREG),
        ]
        def command(client, cmd, **kwargs):
            if "show version" in cmd:
                return "Hostname: edge-1\n", "", 0
            if "display json" in cmd:
                return '{"configuration": {}}', "", 0
            if "display set" in cmd:
                return "set system host-name edge-1", "", 0
            return 'system { host-name edge-1; encrypted-password "hash"; ## SECRET-DATA\n }', "", 0
        with patch("netops.cli.daily_export.resolve_env", return_value=("u", "p")), \
             patch("netops.cli.daily_export.make_ssh_client", return_value=ssh) as connect, \
             patch("netops.cli.daily_export.ssh_exec", side_effect=command), \
             patch("netops.cli.daily_export._sftp_read_bytes", return_value=b"log"):
            result = _collect_one_blocking(self.device(roles), delete_remote_logs=True)
        connect.assert_called_once_with("192.0.2.1", 2222, "u", "p", timeout=30)
        ssh.close.assert_called_once()
        return result, ssh

    def test_junos_exports_and_backup_logs(self):
        result, ssh = self.collect(["backup"])
        self.assertIsNone(result[5])
        self.assertEqual(set(result[4]), {"edge-1_export.conf", "edge-1_export.json"})
        self.assertEqual(result[4]["edge-1_export.conf"], "set system host-name edge-1")
        self.assertEqual(set(result[3]), {"junos-log/edge-1_interactive-commands", "junos-log/edge-1_interactive-commands.0.gz", "junos-log/edge-1_commit-history.txt"})
        ssh.open_sftp.return_value.remove.assert_not_called()

    def test_export_role_does_not_download_logs(self):
        result, ssh = self.collect(["export"])
        self.assertEqual(result[3], {})
        ssh.open_sftp.assert_not_called()

    def test_cli_syntax_error_does_not_retry_in_wrong_shell(self):
        with patch("netops.cli.daily_export.ssh_exec", return_value=("syntax error", "", 1)) as execute:
            with self.assertRaises(RuntimeError):
                _junos_command(MagicMock(), "show version | no-more")
        self.assertEqual(execute.call_count, 1)

    def test_unix_shell_fallback_uses_double_quotes(self):
        with patch("netops.cli.daily_export.ssh_exec", side_effect=[
                ("", "show: Command not found.", 127), ("Hostname: edge", "", 0)]) as execute:
            self.assertEqual(_junos_command(MagicMock(), "show version | no-more"), "Hostname: edge")
        self.assertEqual(execute.call_args.args[1], 'cli -c "show version | no-more"')

    def test_timeout_identifies_command(self):
        with patch("netops.cli.daily_export.ssh_exec", side_effect=TimeoutError()):
            with self.assertRaisesRegex(TimeoutError, "show version"):
                _junos_command(MagicMock(), "show version | no-more")

    def test_connection_timeout_returns_stage(self):
        with patch("netops.cli.daily_export.resolve_env", return_value=("u", "p")), \
             patch("netops.cli.daily_export.make_ssh_client", side_effect=TimeoutError("timed out")):
            result = _collect_one_blocking(self.device(["export"]), delete_remote_logs=False)
        self.assertIn("SSH connection: TimeoutError", result[5])

    def test_ssh_drains_both_streams_and_closes_channel(self):
        from netops.transports.ssh import ssh_exec
        client = MagicMock()
        channel = MagicMock()
        client.exec_command.return_value = (MagicMock(), SimpleNamespace(channel=channel), MagicMock())
        channel.recv_ready.side_effect = [True, False]
        channel.recv_stderr_ready.side_effect = [True, False]
        channel.recv.return_value = b"configuration"
        channel.recv_stderr.return_value = b"warning"
        channel.exit_status_ready.return_value = True
        channel.recv_exit_status.return_value = 0
        self.assertEqual(ssh_exec(client, "show configuration"), ("configuration", "warning", 0))
        channel.close.assert_called_once()

    def test_ssh_timeout_closes_channel(self):
        from netops.transports.ssh import ssh_exec
        client = MagicMock()
        channel = MagicMock()
        client.exec_command.return_value = (MagicMock(), SimpleNamespace(channel=channel), MagicMock())
        with patch("netops.transports.ssh.time.monotonic", side_effect=[0, 61]):
            with self.assertRaises(TimeoutError):
                ssh_exec(client, "show configuration")
        channel.close.assert_called_once()

    def test_cli_logs_skip_directories_and_expand_rotations(self):
        listing = """<rpc-reply xmlns="http://xml.juniper.net/junos/test"><directory-list>
        <file-information><file-name>interactive-commands</file-name></file-information>
        <file-information><file-name>interactive-commands.0.gz</file-name></file-information>
        <file-information><file-name>wtmp.0.gz</file-name></file-information>
        <file-information><file-name>subdir</file-name><file-directory/></file-information>
        <file-information><file-name>link</file-name><file-symlink-target>messages</file-symlink-target></file-information>
        </directory-list></rpc-reply>"""
        with patch("netops.cli.daily_export._junos_command", side_effect=[listing, "current", "rotated"]) as command:
            logs = _collect_junos_logs_cli(MagicMock(), "edge", MagicMock(), "site/edge")
        self.assertEqual(logs, {"junos-log/edge_interactive-commands": b"current", "junos-log/edge_interactive-commands.0.txt": b"rotated"})
        self.assertEqual(command.call_count, 3)

    def test_sftp_failure_uses_cli_fallback(self):
        ssh = MagicMock()
        ssh.open_sftp.side_effect = RuntimeError("Channel closed.")
        with patch("netops.cli.daily_export.resolve_env", return_value=("u", "p")), \
             patch("netops.cli.daily_export.make_ssh_client", return_value=ssh), \
             patch("netops.cli.daily_export._junos_command", side_effect=["Hostname: edge", "set system host-name edge", '{"configuration": {}}', 'commit by admin']), \
             patch("netops.cli.daily_export._collect_junos_logs_cli", return_value={"junos-log/edge_messages": b"log"}) as fallback:
            result = _collect_one_blocking(self.device(["backup"]), delete_remote_logs=True)
        self.assertIsNone(result[5])
        self.assertEqual(result[3], {"junos-log/edge_messages": b"log", "junos-log/edge_commit-history.txt": b"commit by admin"})
        fallback.assert_called_once()

    def test_historical_log_errors_are_not_command_failures(self):
        self.assertEqual(_junos_error_detail("Oct 19 10:00:00 host daemon: permission denied"), "")
        self.assertEqual(_junos_error_detail("Oct 19 host daemon: cannot open file"), "")
        self.assertEqual(_junos_error_detail("error: could not open file: Permission denied"), "error: could not open file: Permission denied")

    def test_only_configured_and_standard_logs_selected(self):
        names = _junos_log_names('set system syslog file audit change-log info\nset system syslog file disabled interactive-commands none\n')
        self.assertTrue(_is_junos_syslog("audit.2.gz", names))
        self.assertFalse(_is_junos_syslog("messages", names))
        self.assertTrue(_is_junos_syslog("interactive-commands.0.gz", names))
        self.assertFalse(_is_junos_syslog("disabled", names))
        self.assertFalse(_is_junos_syslog("random-daemon.db", names))
        self.assertFalse(_is_junos_syslog("audit-other", names))

    def test_duplicate_names_are_preserved_case_insensitively(self):
        used = set()
        files = dict(_unique_files({"edge_export.conf": "first"}, used))
        files.update(_unique_files({"EDGE_export.conf": "second"}, used))
        files.update(_unique_files({"edge_export.conf": "third"}, used))
        self.assertEqual(len(files), 3)
        self.assertEqual(set(files.values()), {"first", "second", "third"})


if __name__ == "__main__":
    unittest.main()
