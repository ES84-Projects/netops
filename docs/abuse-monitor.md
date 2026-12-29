# Incident monitoring

`netops abuse-monitor` monitors TCP SYNs to **77.247.67.194** and
**77.247.67.196**, destination ports **80 and 443**. It selects exactly one
**enabled SSH device named FW1** at each selected property. Roles and inventory
System labels do not control selection. Disabled or non-SSH FW1 rows are ignored;
multiple eligible FW1 rows, invalid management IPs/ports and repeated endpoints
stop live operations before connecting. The properties are Colony Village,
Austin Woods, Park 216, White Oak, Port 58, Harbour View and Norge. Austin Woods
uses the same selection policy as the other six; `--allow-austin` was removed.

Connections use the inventory management address and SSH port. Site management
addresses and credentials remain in local inventory/environment files.

## Monitoring and attribution

Four static IPv4 mangle rules carry exact comments:

| Comments | Chain | Meaning | Action |
| --- | --- | --- | --- |
| `NETOPS-HY261229-FWD-194`, `NETOPS-HY261229-FWD-196` | `forward` | Traffic routed through FW1 | Log and add source to dedicated seven-day observation list |
| `NETOPS-HY261229-RTR-194`, `NETOPS-HY261229-RTR-196` | `output` | Traffic produced by a router process | Log |

Both chains continue to subsequent rules. The command implements no blocking,
accept overrides, packet/connection marking, route changes, FastTrack changes,
connection removal, router schedules, or logging configuration changes. The
dedicated address list `NETOPS-HY261229-sources` is evidence only; keep it reserved
for this monitor and do not reference it from enforcement rules.

`forward` observes the source before the router's source NAT. Use the logged
source address and `in:`/`out:` interfaces to investigate customer attribution.
Forwarded traffic can also be transit, VPN or infrastructure traffic; this label
alone does not prove which subscriber originated it. `output` identifies router
process traffic, including proxy/tunnel processes, and is not proof of a router
compromise. Mangle forward sees the destination after destination NAT, so unusual
destination rewrites can affect matching.

These are **new tracked TCP SYN attempts**, with `tcp-flags=syn,!ack` and
`connection-state=new`. Retransmitted SYNs can create several logs. Matches do
not prove that a connection completed or that a later filter allowed it. Existing
connections, untracked traffic, FastTrack/FastPath and hardware-offloaded traffic
can be absent. The module does not disable acceleration or connection tracking.
Zero matches means no captured evidence, rather than proof of no traffic.

The syntax and chain choices follow the vendor's [mangle reference](https://manual.mikrotik.com/docs/cli-reference/ip/firewall/mangle/)
and [packet flow documentation](https://manual.mikrotik.com/docs/firewall-and-quality-of-service/packet-flow-in-routeros/).
RouterOS 6.49+ and 7.x scripting primitives are used. Structured SSH reads use
`print as-value` and length-framed fields, avoiding a dependency on newer JSON
serialization commands. Embedded separators, newlines and UTF-8 values are
preserved. Vendor [scripting documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/47579229/Scripting)
describes the underlying array and keyed iteration operations. RouterOS firmware
acceptance must still be validated in a controlled pilot; offline tests do not
execute a RouterOS parser or exercise packet forwarding.

## SSH, credentials and shell compatibility

The module uses `netops.transports.ssh.make_ssh_client` / `ssh_exec` and
`netops.config.load_env` / `resolve_env`. Each inventory row's `UserEnv` and
`PwEnv` name the credential variables. `--env-file` can point at the runner's
existing environment file; otherwise `.env` beside the inventory is loaded.
Existing process environment variables take precedence. All selected device
credentials are resolved before any connection. No literal credential fallback,
SSH agent authentication or key authentication is enabled.

**Host-key checking defaults to strict for this module.** Paramiko loads system
known hosts and optionally `--known-hosts PATH`; unknown or changed keys fail.
For custom SSH ports, trusted host entries must use `[host]:port`. Verify router
fingerprints through a trusted channel before adding them. The explicit
`--no-strict-host-key` opt-out accepts unknown keys; if `--known-hosts` is supplied,
its trusted keys and system known keys are still checked for mismatches. Without
that file, the opt-out follows the helper's legacy automatic-acceptance policy.
This does not change the shared helper's legacy default
for other commands. Connection/authentication/banner and command timeouts use
`--timeout` (default 30 seconds). Sessions close on success and failure.

Commands below work as single lines in Windows PowerShell and Linux shells;
there are no shell-specific continuations, subprocess SSH commands or Bash
dependencies. Quote paths and site names with spaces. Python 3.10+ is required.
From a source checkout or installed environment, `python -m netops.cli` can
replace `netops` when an explicit Python interpreter is preferred.

## Troubleshooting SSH failures

`status` is read-only. Its errors identify untrusted or mismatched host keys,
authentication failures, incompatible SSH algorithms, connection failures and
command timeouts without echoing credentials or arbitrary server error text.
Collection archives retain these same safe failure reasons per router.

An untrusted host-key error reports the router endpoint, key type and SHA256
fingerprint, then rejects the connection without accepting or saving the key.
Verify that fingerprint through an independently trusted management channel before
enrolling its public key in the supplied `known_hosts` file. An IP entry must
match the inventory management IP; a trusted DNS name alone does not cover a
connection by IP. Nonstandard ports use `[host]:port`. A key mismatch requires
investigation; do not delete an existing entry merely to suppress the error.

Working export/log automation does not prove that strict host-key verification
will succeed. `daily-export` currently calls the shared Paramiko helper with its
legacy automatic acceptance of unknown keys. Abuse monitoring deliberately
requests strict checking. Neither policy controls which SSH MAC algorithms can
be negotiated. A Windows OpenSSH `no matching MAC found` message identifies an
algorithm incompatibility in that OpenSSH invocation, before authentication;
Paramiko has independent algorithm preferences and does not automatically inherit
OpenSSH configuration. Resolve the reported stage rather than disabling trust
verification or changing the working automation.

Check which local interpreter is actually running the command when investigating
library/version differences. In PowerShell, `Get-Command netops,python,ssh` shows
the executable paths; `netops.exe` and `python.exe` can belong to different Python
installations. Use the Python executable beside the selected installation's
`Scripts/netops.exe` to inspect that runtime or run its tests. No router
connection is needed for these local checks.

## Plan, deploy, inspect and remove

```text
netops abuse-monitor plan --inventory inventory.csv --reported
netops abuse-monitor status --inventory inventory.csv --site "Colony Village" --known-hosts trusted_hosts
netops abuse-monitor deploy --inventory inventory.csv --site "Colony Village" --known-hosts trusted_hosts --apply
netops abuse-monitor remove --inventory inventory.csv --site "Colony Village" --known-hosts trusted_hosts --apply
```

The default `plan` is offline and does not resolve credentials, connect, create
state or send Telegram. It prints the selected endpoints and proposed commands;
blocked or ambiguous inventory returns nonzero. Live modes require explicit
`--site` (repeatable) or `--reported`, which selects all seven. Only `deploy` and
`remove` accept and require `--apply`. Review the plan and start with one property.

Deploy inspects every existing incident rule before its first write on that
router. Exact comments identify ownership; duplicate comments and unknown
incident-tagged rules fail before mutation. Matching comments alone do not prove
correctness: chain, action, destination, ports, SYN/state matchers, logging,
enabled/valid state, passthrough and list settings are checked. Additional
configured constraints fail verification. Drift is not overwritten: inspect it,
remove the owned rules, then redeploy deliberately.

Missing rules are added before the first static mangle entry, then only incident
rules are moved into a deterministic four-rule block before other static entries.
Dynamic FastTrack dummy entries are not moved. The relative order of all unrelated
rules is preserved. Readback verifies rule semantics and placement. Repeating an
already correct deployment performs reads only and preserves rule IDs/counters.
A partially completed deployment can resume by adding missing correct rules.
Do not edit the incident rules concurrently with deployment: the shared local
collection lock is not a router configuration lock. There is no fleet transaction
or automatic rollback. A failed/uncertain write stops deploy/remove without retry;
inspect `status` before deciding whether to resume.

Removal preflights duplicate ownership, removes only the four exact comments,
verifies their absence, and removes/verifies entries in the **exact dedicated
address list**. It can remove drifted owned rules and is repeatable if already
absent. It never flushes chains, other lists or router logs. Remote logs, local
archives and notification state remain available for investigation. Unknown or
duplicate incident comments require manual review before removal.

## Central collection and Telegram

For routine runner use, collect frequently **without `--telegram`**, and run the
separate `summary` mode at the reporting time. The recommended schedule for this
incident is **collection every five minutes and a combined summary daily at
09:00 Eastern**, sent only when there are matches or collection problems. See
[scheduled runner summaries](#scheduled-runner-summaries) below. The individual
notification option remains available for deliberate interactive use.

Run collection from the existing netops-runner or another authorized collector:

```text
netops abuse-monitor collect --inventory inventory.csv --reported --known-hosts trusted_hosts --env-file .env --dry-run
netops abuse-monitor collect --inventory inventory.csv --reported --known-hosts trusted_hosts --env-file .env
netops abuse-monitor collect --inventory inventory.csv --reported --known-hosts trusted_hosts --env-file .env --telegram
```

`collect` polls once over SSH; scheduling is external. It reads incident rule
definitions, counters, the dedicated address list and matching router log records.
It does not install a remote syslog action or alter the router's log buffer.
Default collection saves a timestamped JSON snapshot under `files/abuse_monitor/`
and deduplication/pending state at `files/.state/abuse_monitor.json`. Override with
`--output-dir` and `--state`; `NETOPS_FILES_DIR` controls default paths. Keep the
same persistent state path across runs, and use a local filesystem supporting OS
file locks and atomic replacement. Archives contain internal addresses and
interface context; restrict access and manage retention deliberately. No automatic
retention cleanup is installed.

The snapshot records collection UTC time, site, inventory endpoint, router identity,
verification status, raw router times/messages/topics, counters and warnings.
Rule verification errors and unreachable routers make the run nonzero while
available evidence from other routers is retained. Raw unparsed incident records
remain in the snapshot with a warning; they are not converted into alerts. Possible
buffer rotation/reboot gaps are flagged when the current records no longer
overlap the last successfully collected set. Partial overlap cannot establish
complete delivery. Router memory logs can wrap or disappear between polls, and
missing firewall logging configuration can hide events entirely. See the vendor's
[logging documentation](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/).
This poller is not a lossless remote syslog service. Poll often enough for the
actual buffer/traffic volume. SYN counters and unique captured observations are
not counts of successful connections. Router log timestamps are preserved as
reported; `first_seen`/`last_seen` describe collection times, not incident start time.

Telegram uses the existing `netops.telegram.send_notification` helper and the
runner's `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` and optional
`TELEGRAM_MESSAGE_THREAD_ID`. Nothing is sent without **`--telegram`**. Existing
buffered matches are eligible on the first collection. `--dry-run` reads routers
and previews evidence/pending messages without creating archives, lock files or
state, and suppresses delivery even with `--telegram`.

One Telegram notice is queued per **property + router endpoint + origin + source
IP + destination IP + destination port** for this incident. Source ports, SYN
retries and repeated polls do not produce repeat notices. Forwarded and router
output matches remain separate. Once a notice is acknowledged, later matches of
that identity update local evidence only; there is no timed alert reset. Retain
the state to retain deduplication. Deleting/resetting state or changing the router
endpoint makes buffered matches eligible again.

Archives are written before pending state, and pending state is saved before
delivery. A failed send stays pending for a later explicit `--telegram` run.
Successful notices are checkpointed one by one. Default delivery is capped at
20 distinct notices per run (`--max-notifications`); remaining items stay pending.
Only selected properties' pending notices are delivered, including previously
saved matches if that router is temporarily unreachable. A nonzero partial run
can therefore still deliver known pending evidence when Telegram was requested.
If Telegram accepts a message but its response or the local acknowledgment write
is lost, a subsequent run can duplicate it. This is an at-least-once delivery
boundary; exactly-once delivery is not promised.

Concurrent collectors sharing the state path are excluded using the existing
Windows/Linux OS lock helper. Locks release after a crash; the `.lock` file can
remain. Corrupt state stops collection before SSH or delivery rather than silently
discarding deduplication. Never run independent state files for the same alert
stream unless duplicate notices are intentional.

## Scheduled runner summaries

| Job | Schedule | Telegram behavior |
| --- | --- | --- |
| `collect --reported` | Every five minutes | Silent; archives evidence and incremental activity |
| `summary --reported --telegram --only-active` | Daily at 09:00 America/New_York | One combined message when matches or collection problems exist |

The collection interval is a starting point, not a guarantee against log loss.
Watch gap warnings and adjust it for the routers' actual log volume and buffers.
The daily summary reports captured observations by property, unique source counts,
forwarded versus router-originated matches, top source/destination/port matches,
and collection health. It flags failed reads, rule verification problems, missing
or stale collections and log-gap/parse warnings. A recovered outage remains in
that period's saved report. The latest collection is considered stale after
15 minutes by default (`--stale-minutes`). Quiet means no captured matches and
no detected collection problem; it does not prove there was no traffic.

The router rules are already installed independently of the collector. Moving
collection to the runner requires no second router deployment. Update the package
in the runner's **existing Python environment**, retain the inventory and its
credential environment, and place the seven verified public host-key entries in
a runner-side `known_hosts` file. Windows host-key enrollment is not automatically
available to the Linux account. Keep strict host-key checking enabled.

Use persistent, separate paths for collection state and summary acknowledgments.
Carry over collection state if the Windows machine was already collecting and
continuity is desired. Choose one scheduled collector for this stream. Collection
snapshots contain incremental activity after log deduplication; repeated polls of
an unchanged buffer contribute zero new observations. Recurring activity from an
already-known source is still included in later daily summaries. Initial buffered
history is labeled as a baseline; its original events may precede the reporting
window. Counts refer to captured log observations, including SYN retries, rather
than completed connections. Resetting collection state can replay buffered evidence.

Unlike `collect`, **`summary` reads local archives only**. It does not read router
credentials, open SSH sessions or require the inventory file to exist. Without
`--telegram` it saves local JSON/text reports and leaves Telegram progress alone.
With `--dry-run` it prints the proposed digest and writes/sends nothing. The
report files are under the collection directory's `summaries/` subdirectory.
Detailed source rows remain in the JSON; Telegram contains a bounded top-five
list so one summary remains one message.

Example preview and scheduled operation, after replacing every illustrative
`/opt/netops` path with the runner's real checkout/environment path:

```bash
/opt/netops/.venv/bin/netops abuse-monitor collect --inventory /opt/netops/inventory.csv --reported --known-hosts /opt/netops/known_hosts --env-file /opt/netops/.env --state /opt/netops/files/.state/abuse_monitor.json --output-dir /opt/netops/files/abuse_monitor
/opt/netops/.venv/bin/netops abuse-monitor summary --reported --output-dir /opt/netops/files/abuse_monitor --summary-state /opt/netops/files/.state/abuse_monitor_summary.json --dry-run
/opt/netops/.venv/bin/netops abuse-monitor summary --reported --output-dir /opt/netops/files/abuse_monitor --summary-state /opt/netops/files/.state/abuse_monitor_summary.json --env-file /opt/netops/.env --telegram --only-active
```

The first command contacts routers read-only. The second previews archives
without contacting routers or Telegram. The third can send a real notification;
do not use it as an offline test. `--include-quiet` can deliberately enable
all-clear messages, but `--only-active` is the default and the selected policy.
Do not add `--telegram` to the frequent collector when using daily summaries:
that flag sends the separate individual-notice stream.

The first summary considers the previous 24 hours (`--lookback-hours` changes
that initial window). Later acknowledged summaries consume previously unreported
archives since that initial start, including files written late by an overlapping
collection. Immutable archive fingerprints prevent the same collection being
reported twice in the same selected-site scope. Keep the scheduled `--reported`
scope and summary state path stable; separate site selections have independent
acknowledgments. Older archives without incremental activity are flagged as
incomplete rather than counted as zero clean activity.

Quiet scheduled summaries still save a report and checkpoint progress so old
activity is not replayed later. Active summaries are saved and queued before
Telegram delivery; acknowledgments advance only after success. Failed delivery
retains the exact message for retry on the next explicit or scheduled summary
invocation, before newer activity is reported. If recovery is urgent, rerun that
same summary command. Loss of a successful Telegram response or local acknowledgment
can duplicate a digest; exactly-once delivery is not promised. Local previews and
dry runs do not consume pending messages. Summary errors return nonzero while
available reports remain saved; a delivered summary describing collection problems
also returns nonzero so monitoring can detect incomplete collection.

The reviewable [cron example](../scripts/abuse-monitor.cron.example) separates the
five-minute collection from daily reporting. It installs nothing automatically.
Create the output directory and check the scheduled account's write access first.
Verify the runner/cron timezone with `date` or `timedatectl`; `0 9 * * *` means
09:00 in the cron daemon's timezone. The intended timezone is **America/New_York**,
so reporting follows EST in winter and EDT in summer. Do not assume that setting
a shell `TZ` variable changes the cron daemon's schedule. The commands use Python
OS locks on Windows/Linux to prevent overlapping instances sharing their state.
The collection and summary locks are independent; an overlapping completed
snapshot is handled on a subsequent summary rather than silently discarded.

Keep recent collection archives available for the summary's latest-health checks
and any unacknowledged reporting backlog. No archive retention job is installed:
frequent full evidence snapshots can use significant disk space. Rotate scheduler
stdout logs and manage archive retention separately, after reviewing disk usage
and ensuring outstanding report data is retained. Preserve both state files.

## Offline verification

```text
python -m unittest discover -s tests -p 'test_abuse_monitor*.py' -v
python -m unittest discover -s tests -v
```

The tests mock SSH and Telegram, use synthetic management/source addresses and
exercise both origins, enabled FW1 selection without roles, strict/relaxed host
keys, rule drift/order/idempotency/removal, framed output parsing, failures,
pending-state replay and cross-process lock exclusion. CI runs the offline suite
on Windows and Ubuntu. No test deployment, live collection or notification is
required.

Summary tests also cover combined daily activity, quiet-period suppression,
recurring sources on later days, stale/recovered collection failures, late-written
archives, independent reporting scopes, bounded Telegram text, queued-message
retries and acknowledgment failures. Telegram and SSH are mocked in all tests.
