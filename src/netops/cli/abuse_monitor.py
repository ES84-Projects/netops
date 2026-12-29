"""Inventory-driven incident monitoring; plan is offline and delivery is opt-in."""
from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import uuid4

import click

from ..abuse_monitor import (MonitorError, SITES, TAG, command, endpoint_key, ingest, load_state,
                             notification, operate, ordering_command, rules, save_state,
                             targets, utc_now)
from ..config import load_env, resolve_env
from ..fileio import write_exclusive
from ..inventory import load_inventory_csv
from ..junos_incremental import export_lock
from ..paths import generated_file_path
from ..reports.abuse_monitor import summarize
from ..telegram import send_notification
from ..transports.ssh import make_ssh_client, ssh_failure_summary


@click.command("abuse-monitor")
@click.argument("mode", type=click.Choice(["plan", "deploy", "status", "collect", "summary", "remove"]), default="plan")
@click.option("--inventory", type=click.Path(dir_okay=False), default="inventory.csv", show_default=True)
@click.option("--site", multiple=True, type=click.Choice(list(SITES)), help="Repeat for specific incident properties.")
@click.option("--reported", is_flag=True, help="Select all seven reported properties.")
@click.option("--apply", is_flag=True, help="Required with deploy/remove; changes incident monitoring only.")
@click.option("--env-file", type=click.Path(exists=True, dir_okay=False), help="Defaults to .env beside inventory; process environment wins.")
@click.option("--known-hosts", type=click.Path(exists=True, dir_okay=False), help="Additional trusted SSH host keys.")
@click.option("--strict-host-key/--no-strict-host-key", default=True, show_default=True,
              help="Reject unknown SSH keys by default. Explicit opt-out accepts unknown keys.")
@click.option("--timeout", type=click.IntRange(1, 300), default=30, show_default=True, help="SSH connection/command timeout in seconds.")
@click.option("--state", type=click.Path(dir_okay=False), help="Persistent collection/dedup state; default files/.state/abuse_monitor.json.")
@click.option("--output-dir", type=click.Path(file_okay=False), help="Collection snapshots / summary input; default files/abuse_monitor.")
@click.option("--telegram", "telegram_report", is_flag=True, help="Collect: individual match notices. Summary: one combined digest.")
@click.option("--max-notifications", type=click.IntRange(1, 1000), default=20, show_default=True, help="Maximum pending Telegram matches sent per collection.")
@click.option("--dry-run", is_flag=True, help="Collect/summary preview: no local writes or Telegram delivery. Summary uses archives only.")
@click.option("--summary-state", type=click.Path(dir_okay=False), help="Summary acknowledgment state; default files/.state/abuse_monitor_summary.json.")
@click.option("--lookback-hours", type=click.FloatRange(0.1, 8760), default=24, show_default=True, help="Summary: initial history window; later runs include unreported collections.")
@click.option("--stale-minutes", type=click.IntRange(1, 10080), default=15, show_default=True, help="Summary: report a collection problem if a site's latest capture is older than this.")
@click.option("--only-active/--include-quiet", default=True, show_default=True, help="Summary: suppress Telegram when there are no matches or collection problems.")
def abuse_monitor(mode, inventory, site, reported, apply, env_file, known_hosts,
                  strict_host_key, timeout, state, output_dir, telegram_report,
                  max_notifications, dry_run, summary_state, lookback_hours, stale_minutes, only_active):
    """Observe incident TCP SYN traffic; never block traffic. Default PLAN is offline."""
    if (reported and site) or (mode != "plan" and not (site or reported)):
        raise click.UsageError("Use --site or --reported for this operation (not both).")
    if apply != (mode in ("deploy", "remove")):
        raise click.UsageError("Use --apply only and always with deploy or remove.")
    if mode not in {"collect", "summary"} and (telegram_report or dry_run or output_dir):
        raise click.UsageError("--telegram, --dry-run and --output-dir require collect or summary.")
    if state and mode != "collect":
        raise click.UsageError("--state requires collect; use --summary-state for summary acknowledgments.")
    if mode != "summary" and (summary_state or lookback_hours != 24 or stale_minutes != 15 or not only_active):
        raise click.UsageError("Summary options require summary mode.")
    sites = site or tuple(SITES)
    try:
        if mode == "summary":
            if telegram_report and not dry_run:
                load_env(env_file or Path(inventory).resolve().parent / ".env")
            result = summarize(Path(output_dir) if output_dir else generated_file_path("abuse_monitor"),
                               Path(summary_state) if summary_state else generated_file_path(".state/abuse_monitor_summary.json"),
                               sites, telegram=telegram_report, dry_run=dry_run, only_active=only_active,
                               lookback_hours=lookback_hours, stale_minutes=stale_minutes, sender=send_notification)
            click.echo(result["message"])
            if result["path"]:
                click.echo(f'Summary saved: {result["path"]}')
            if dry_run:
                click.echo("Dry run: local archives only; no writes or Telegram delivery.")
            elif result["sent"]:
                click.echo("Telegram summary sent.")
            elif telegram_report and result["quiet"]:
                click.echo("Quiet period: Telegram suppressed; summary progress saved.")
            else:
                click.echo("Local summary only; Telegram progress unchanged.")
            if result["has_problems"]:
                raise click.ClickException("Summary includes collection problems; inspect the saved report or preview.")
            return
        rows = load_inventory_csv(inventory)
        if mode == "plan":
            blocked = False
            for name in sites:
                click.echo(f"{name} | enabled SSH FW1")
                try:
                    dev = list(targets(rows, [name]))[0]
                    click.echo(f"  {dev.mgmt_ip}:{dev.port} | credentials: {dev.user_env}/{dev.pw_env}")
                except ValueError as exc:
                    blocked = True
                    click.echo(f"  BLOCKED: {exc}")
            if not blocked:
                list(targets(rows, sites))
            click.echo("RouterOS 6.49+ / 7.x. Forwarded and router output SYN matches; no blocking.")
            for name, args in rules():
                click.echo(command("deploy", name, args))
            click.echo(ordering_command())
            if blocked:
                raise click.ClickException("Plan has blocked targets; correct inventory before live operations.")
            return
        devices = list(targets(rows, sites))
        load_env(env_file or Path(inventory).resolve().parent / ".env")
        credentials = {endpoint_key(dev): resolve_env(dev.user_env, dev.pw_env) for dev in devices}
        if not strict_host_key:
            click.echo("SSH host-key verification relaxed: unknown keys will be accepted.", err=True)
        if mode == "collect":
            collect(devices, credentials, state_path=Path(state) if state else generated_file_path(".state/abuse_monitor.json"),
                    output_dir=Path(output_dir) if output_dir else generated_file_path("abuse_monitor"),
                    telegram_report=telegram_report, max_notifications=max_notifications, dry_run=dry_run,
                    strict_host_key=strict_host_key, known_hosts=known_hosts, timeout=timeout)
            return
        for dev in devices:
            click.echo(f"{dev.site} / {dev.device} / {mode}")
            outcome = ("Status is read-only; no router changes were requested." if mode == "status" else
                       "Stopped; inspect status for partial changes. No automatic retry.")
            try:
                result = poll(dev, credentials[endpoint_key(dev)], mode, strict_host_key, known_hosts, timeout)
            except MonitorError as exc:
                raise click.ClickException(f"{dev.site}: {exc}. {outcome}") from None
            except Exception:
                raise click.ClickException(f"{dev.site}: SSH/RouterOS operation failed. {outcome}") from None
            click.echo(json.dumps(result, ensure_ascii=True, indent=2))
            if result.get("verification", "OK") != "OK":
                raise click.ClickException(f"{dev.site}: monitoring verification failed; see status above.")
    except click.ClickException:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from None


def poll(dev, credentials, mode, strict_host_key, known_hosts, timeout):
    user, password = credentials
    try:
        client = make_ssh_client(dev.mgmt_ip, dev.port, user, password, timeout=timeout,
                                 strict_host_key=strict_host_key, known_hosts=known_hosts)
    except Exception as exc:
        raise MonitorError(ssh_failure_summary(exc, stage="connect")) from None
    try:
        return operate(client, mode, timeout=timeout)
    except MonitorError:
        raise
    except Exception as exc:
        raise MonitorError(ssh_failure_summary(exc, stage="command")) from None
    finally:
        client.close()


def collect(devices, credentials, *, state_path, output_dir, telegram_report, max_notifications,
            dry_run, strict_host_key, known_hosts, timeout):
    lock = nullcontext() if dry_run else export_lock(state_path.with_suffix(state_path.suffix + ".lock"), operation="abuse-monitor collection")
    with lock:
        state = load_state(state_path)
        captured = {"version": 1, "summary_version": 1, "incident": TAG, "collected_at": utc_now(),
                    "targets": [{"site": d.site, "ip": d.mgmt_ip, "port": d.port} for d in devices],
                    "devices": [], "errors": []}
        for dev in devices:
            click.echo(f"{dev.site} / {dev.device} / collect")
            try:
                observation = poll(dev, credentials[endpoint_key(dev)], "collect", strict_host_key, known_hosts, timeout)
            except MonitorError as exc:
                captured["errors"].append(f"{dev.site}: {exc}")
                continue
            except Exception:
                captured["errors"].append(f"{dev.site}: SSH/RouterOS collection failed (check reachability, credentials, trusted host keys and RouterOS version)")
                continue
            initial_baseline = endpoint_key(dev) not in state["devices"]
            before = {key: item["observations"] for key, item in state["matches"].items()}
            warnings = ingest(state, dev, observation, captured["collected_at"])
            activity = [{"origin": item["origin"], "source": item["source"],
                         "destination": item["destination"], "port": item["port"],
                         "observations": item["observations"] - before.get(key, 0)}
                        for key, item in state["matches"].items()
                        if item["endpoint"] == endpoint_key(dev) and item["observations"] > before.get(key, 0)]
            captured["devices"].append({"site": dev.site, "device": dev.device, "ip": dev.mgmt_ip,
                                         "port": dev.port, **observation, "warnings": warnings,
                                         "initial_baseline": initial_baseline, "activity": activity})
            for warning in warnings:
                click.echo(f"  WARNING: {warning}", err=True)
            if observation["verification"] != "OK":
                captured["errors"].append(f'{dev.site}: {observation["verification"]}')
        selected = {endpoint_key(dev) for dev in devices}
        pending = [(key, item) for key, item in state["matches"].items()
                   if not item["sent"] and item["endpoint"] in selected]
        pending.sort(key=lambda entry: (entry[1]["first_seen"], entry[0]))
        click.echo(f'{len(captured["devices"])} routers collected; {len(pending)} pending distinct matches.')
        if dry_run:
            click.echo(json.dumps(captured, indent=2, ensure_ascii=True))
            for _, item in pending[:max_notifications]:
                click.echo(notification(item))
            click.echo("Dry run: no local writes or Telegram delivery.")
        else:
            name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "_" + uuid4().hex + ".json"
            snapshot = output_dir / name
            write_exclusive(snapshot, (json.dumps(captured, indent=2, ensure_ascii=True) + '\n').encode())
            save_state(state_path, state)
            click.echo(f"Collection saved: {snapshot}")
            if telegram_report:
                sent = 0
                for key, item in pending[:max_notifications]:
                    try:
                        send_notification("NetOps abuse monitoring", notification(item))
                    except Exception:
                        captured["errors"].append("Telegram failed; pending matches retained for a later --telegram run")
                        break
                    state["matches"][key]["sent"] = True
                    state["matches"][key]["sent_at"] = utc_now()
                    save_state(state_path, state)
                    sent += 1
                click.echo(f"Telegram: {sent} sent; {len(pending) - sent} pending.")
        if captured["errors"]:
            for error in captured["errors"]:
                click.echo(error, err=True)
            raise click.ClickException("Monitoring collection incomplete; available evidence retained.")
