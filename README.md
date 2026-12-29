# netops

[![GitHub release (latest SemVer)](https://img.shields.io/github/v/release/cptnkickbutt/netops?sort=semver&display_name=tag)](https://github.com/cptnkickbutt/netops/releases/latest)
![Release date](https://img.shields.io/github/release-date/cptnkickbutt/netops)
![Commits since latest release](https://img.shields.io/github/commits-since/cptnkickbutt/netops/latest)
[![semantic-release: automated](https://img.shields.io/badge/semantic--release-automated-brightgreen.svg)](https://github.com/semantic-release/semantic-release)
![Build status](https://github.com/cptnkickbutt/netops/actions/workflows/semantic-release.yml/badge.svg)
![License](https://img.shields.io/github/license/cptnkickbutt/netops)

`netops` is a modular Python toolkit for network operations automation.

It powers scripted and CLI workflows for tasks like:

- parallel SSH/Telnet polling of routers, DSLAMs, and other network devices
- VLAN and configuration audits
- automated exports, uploads, and reporting, including `daily-export` and `speed-audit`
- integration with FreeRADIUS, Omada SDN, and other management systems

Built for performance and clarity, the async transports allow hundreds of concurrent sessions while the CLI provides single-command access for daily operations.

## Quick Install

```bash
git clone https://github.com/cptnkickbutt/netops.git
cd netops
pip install -e .
```

## Generated Files

Generated reports, zips, snippets, and helper outputs default to the local `files/` directory. Explicit paths still win: if you pass `--output`, `--out`, `--core-peers-file`, or another output option, the command writes to the path you provided.

Set `NETOPS_FILES_DIR` to use a different default generated-files directory.

## Commands

### `netops abuse-monitor`

Monitoring-only RouterOS incident tooling for the seven reported properties.
Selects enabled SSH FW1 devices without a role requirement; uses the shared SSH
transport/credential resolver with strict host-key checking by default. Separates
forwarded traffic from router output to the two reported destinations on TCP
80/443. Includes offline plans, verified deployment/removal, central JSON collection
and opt-in deduplicated Telegram alerts. A separate offline `summary` mode groups
activity across properties for daily reporting, suppressing quiet Telegram reports
by default. The runner example collects every five minutes and reports at 9 AM
Eastern. See [setup, attribution limits, collection
and recovery](docs/abuse-monitor.md). No router deployment or delivery happens by default.

### `netops daily-export`

Collect RouterOS and Junos exports for inventory rows matching the selected roles (default: `firewall,export,backup`).

Use `System=Juniper` or `System=Junos`, `Access=ssh`, and the appropriate SSH `Port`, `UserEnv`, and `PwEnv` for Juniper inventory rows. Existing RouterOS inventory system values continue to work.

All devices remain under their inventory Site folder. RouterOS files are named `{identity}_export.rsc`; Junos files are `{hostname}_export.conf` (display set commands) and `{hostname}_export.json` (display json). Unsafe filename characters are replaced with underscores. Repeated names receive numeric suffixes to prevent duplicate ZIP entries. If hostname detection is unavailable, the inventory Device name is used.

The `backup` role also downloads logs: RouterOS hash/changelog files include the identity, and hotspot files go under `hotspot/{identity}/`. Junos user-change audit files configured with `change-log` or `interactive-commands`, plus the conventional `interactive-commands` file (including rotations, excluding symlinks) go under `junos-log/` with hostname prefixes. A `{hostname}_commit-history.txt` snapshot records available `show system commit` history. CLI activity includes read-only commands and uncommitted edits; commit history identifies commits but does not contain full diffs. If explicit audit logging is absent from the export, a warning explains that historical command details may be unavailable. Device logging settings are not changed. Junos SSH connection timeout is 30 seconds; each export command and SFTP read allows 120 seconds. Configuration formats are attempted independently. Actual permission redactions are saved and flagged in the per-device errors; ordinary `## SECRET-DATA` annotations do not invalidate an export. Errors identify the inventory device, IP, and collection stage. If SFTP is unavailable, log collection falls back to the operational CLI using an XML file listing and `show log`. Missing or unreadable logs produce warnings; Junos logs are never deleted. RouterOS retains its existing remote log deletion behavior unless `--keep-remote-logs` or `--testing` is used. Hashlog reports combine RouterOS logs from all devices at each site.

Each run uploads **one complete, unsanitized ZIP** named `YYYY-MM-DD_HHMMSS_microseconds_Daily_Exports.zip`. The timestamp prevents subsequent runs from overwriting earlier incremental logs. Only the email copies are sanitized (excluding hotspot assets and the existing disallowed extensions) and packed into independent numbered ZIPs. `--email-max-mb 25` caps each **encoded SMTP message** at 25,000,000 bytes, including headers, summary and base64 overhead; ZIP payloads are approximately 18 MB. All messages are measured for every recipient before the first send. An individual file too large for one ZIP is stored as numbered byte fragments, with reconstruction instructions and original paths in `__email_fragments__/manifest.json`; the server copy retains intact files.

The email body starts with archive sizes, the server path, retention results, site status, export counts, hashlog row/parse-error counts and collection notes. `SUMMARY.txt` inside both server/email archives contains the full collection summary. The server path is a filesystem path, not a public download URL; authenticated file links can be added later.

Junos incremental audit archiving is enabled by default. The first run saves all available history as a baseline; subsequent runs expand gzip rotations and save only new audit text as `{hostname}_{log}_new.log`. Commit history remains a full snapshot. A 32-line hashed cursor matches across numeric rotations and missed runs without relying on timestamps. Missing overlap produces a visible possible-gap warning and saves all available history again. Corrupt gzip files are preserved unchanged without advancing that stream; incomplete device collections hold their cursors. The process still downloads available rotations to find overlap, so this reduces archive/storage/email size, not device-to-runner traffic. `--junos-full-logs` preserves the original raw log files and bypasses cursor updates.

Keep the cursor file persistent: default `files/.state/daily_export_junos.json`, relative to `NETOPS_FILES_DIR` when set; use `--junos-state /persistent/path/daily_export_junos.json` to override it. Cursors advance atomically only after the server upload **and all emails** succeed; `--testing` and the existing test-recipient-only `--no-email` mode never advance them. Failed delivery retains the full local archive and returns nonzero. A later run replays undelivered Junos entries, so partially sent batches can produce duplicates. A process lock prevents overlapping exports sharing the same state path. Corrupt state stops the run before collection rather than silently discarding the cursor.

Typical usage:

```bash
netops daily-export
netops daily-export --testing
netops daily-export --single
```

Notes:

- Hashlog reporting is enabled by default, including in `--testing` mode.
- The export zip includes original per-site hashlog files, plus `combined_hashlog.txt` and `hashlog.csv` under each site's `hash-log/` folder when hashlogs are present.
- The export zip also includes a root-level `{date}_Hashlog_Report.xlsx` workbook with a summary, an all-sites sheet, and one sheet per site with parsed hashlog rows.
- Use `--no-hashlog-report` to skip the combined text, CSV, and XLSX hashlog report artifacts.
- Remote daily export cleanup is enabled by default after upload. It keeps **90 days** of dated daily export ZIPs, including legacy `YYYY-MM-DD_Daily_Exports.zip`, legacy `_SAFE.zip` copies, and new timestamped names. It checks the configured upload directory only; unrelated files, directories and symlinks are left alone.
- In `--testing` mode, remote cleanup runs as a dry run and logs what it would delete. Use `--cleanup-days` to change the retention window or `--no-cleanup` to skip it.
- Cleanup scans/matches/expiry/deletions/failures appear in the email summary. Cleanup exceptions or failed deletions return nonzero after email delivery. If old copies remain, check the scheduled command for `--no-cleanup` or an explicit older retention setting, the configured upload directory, matching filenames, deployed version and delete permissions. No live file-server cleanup or scheduling is performed by installing these source changes.

### `netops wireless-info`

Pull Wi-Fi/password/queue information from MikroTik neighbor devices for one `System=ETTP` inventory row.

Typical usage:

```bash
netops wireless-info --list-sites
netops wireless-info --site "525" --format xlsx
netops wireless-info --site "525" --format csv
```

Notes:

- `--site` matches the `Site` column, and also matches an optional `Abbr` column when present.
- Output defaults to XLSX under `files/`. Use `--format csv` for CSV.
- XLSX output includes `Wireless_Info` as the merged/customer-facing sheet and `Raw_Devices` as a troubleshooting sheet with every polled neighbor device.
- CSV output contains only the merged/customer-facing `Wireless_Info` rows.
- The legacy `vlan-id` column is not included by default. Add it only when needed with `--include-vlan-id`.
- Neighbor collection defaults to `getNeighbors2.rsc` when present, with an embedded equivalent as fallback.
- `--interface-filter Modem` is applied by default. This captures both modem/router interfaces and AP modem interfaces. Use `--all-neighbors` for troubleshooting.
- Merging is done after polling: `AP_Modem`-style interfaces supply wireless data, plain `Modem` interfaces supply queue/speed data, and matching is attempted by normalized identity first (`TC_4B_424_AP` and `TC_4B_AP_424` both match `TC_4B_424`) with normalized interface as a fallback.
- hAP-style single-device rows can provide both queue and wireless data when no paired AP is found.
