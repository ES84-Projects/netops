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
