# NetOps Runner Scripts

This folder contains standalone operational scripts that run via cron
on the netops-runner container. These are **not** part of the packaged
`netops` CLI, but live alongside the repo for versioning and reuse.

Typical use cases:
- File server automation
- Backups / transfers
- SFTP jobs
- One-off operational tooling

If a script becomes broadly useful, it may later be promoted into
`src/netops/` as an official CLI command.

## Daily export delivery and retention

The packaged `netops daily-export` keeps one full ZIP on the file server and splits only sanitized email attachments, enforcing a 25 MB encoded message cap. The default remote retention is 90 days. Update the installed runner package and check the existing scheduled command for `--no-cleanup` or an explicit `--cleanup-days 180` override before expecting the new policy to take effect.

Use a persistent writable `NETOPS_FILES_DIR` or an explicit `--junos-state` path for incremental Junos cursors. Keep this path stable between scheduled and manual runs. The first run establishes a full baseline. `--testing` still uploads a temporary archive and emails only the existing test recipient; it dry-runs retention and leaves cursors unchanged. It is not an offline dry run. Review retention counts/errors and measured email sizes in the log and summary after deployment. These local changes do not deploy code or modify the runner's schedule.

## Abuse monitoring

`netops abuse-monitor collect` is the central one-shot collector; use the existing
netops-runner environment and persistent state when scheduling it. Telegram is
opt-in and uses the shared runner notifier settings. See the
[incident monitoring guide](../docs/abuse-monitor.md) for Windows/Linux examples,
trusted host keys, monitoring deployment/removal, alert deduplication and logging
limitations. This command installs no cron job, Task Scheduler job or router schedule.

Use [abuse-monitor.cron.example](abuse-monitor.cron.example) as a reviewed starting
point: collect silently every five minutes, then run `abuse-monitor summary` at
09:00 in the runner's America/New_York timezone. Only the daily summary receives
`--telegram`; `--only-active` suppresses quiet days while retaining collection
problems. Adjust the example paths to the existing runner environment, copy the
verified public router host keys, and preserve both the collection and summary
state files. No runner installation or schedule change is performed by this example.
