"""Offline incident digests from immutable collection archives.

Collection state and summary acknowledgments are independent. No router access.
"""
from __future__ import annotations

from collections import defaultdict
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re
from uuid import uuid4

from ..abuse_monitor import DESTINATIONS, SITES, TAG, fingerprint
from ..fileio import atomic_write_text, read_text, write_exclusive
from ..junos_incremental import export_lock

TITLE = "NetOps abuse monitoring summary"


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Invalid summary timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("Summary timestamps require a timezone")
    return parsed.astimezone(timezone.utc)


def load_summary_state(path):
    if not path.exists():
        return {"version": 1, "incident": TAG, "scopes": {}}
    state = json.loads(read_text(path))
    if (not isinstance(state, dict) or state.get("version") != 1 or state.get("incident") != TAG
            or not isinstance(state.get("scopes"), dict)):
        raise ValueError("Invalid abuse-monitor summary state; preserve it for recovery")
    for key, scope in state["scopes"].items():
        if (not re.fullmatch(r"[a-f0-9]{64}", key) or not isinstance(scope, dict)
                or not isinstance(scope.get("seen"), list)
                or any(not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for v in scope["seen"])):
            raise ValueError("Invalid abuse-monitor summary cursor")
        timestamp(scope.get("start"))
        if scope.get("through") is not None:
            timestamp(scope["through"])
        pending = scope.get("pending")
        if pending is not None:
            if (not isinstance(pending, dict) or not isinstance(pending.get("message"), str)
                    or not 1 <= len(pending["message"].encode("utf-16-le")) // 2 <= 3600
                    or not isinstance(pending.get("seen"), list)
                    or any(not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for v in pending["seen"])
                    or type(pending.get("has_problems")) is not bool):
                raise ValueError("Invalid pending abuse-monitor summary")
            timestamp(pending.get("through"))
    return state


def save_summary_state(path, state):
    atomic_write_text(path, json.dumps(state, indent=2, sort_keys=True, ensure_ascii=True) + "\n")


def canonical_site(value):
    if isinstance(value, str):
        return next((site for site in SITES if site.casefold() == value.casefold()), None)
    return None


def validate_activity(rows):
    if not isinstance(rows, list):
        raise ValueError("Missing incremental activity")
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("origin"), str)
                or row["origin"] not in {"forwarded", "router"}
                or not isinstance(row.get("destination"), str) or row["destination"] not in DESTINATIONS
                or type(row.get("port")) is not int or row["port"] not in {80, 443}
                or type(row.get("observations")) is not int or row["observations"] < 1
                or not isinstance(row.get("source"), str)):
            raise ValueError("Invalid incremental activity")
        ipaddress.IPv4Address(row["source"])


def build_summary(directory, sites, scope, *, now, stale_minutes=15):
    start = timestamp(scope["start"])
    period_start = timestamp(scope.get("through") or scope["start"])
    seen = set(scope["seen"])
    consumed = set()
    details = defaultdict(int)
    latest = {}
    problems = []
    polls = defaultdict(int)
    warnings = defaultdict(int)
    baselines = set()
    late = 0
    names = set(sites)
    files = []
    if not directory.is_dir():
        problems.append("Collection archive directory is missing")
    for path in sorted(directory.glob("*.json")):
        try:
            snapshot = json.loads(read_text(path))
            if not isinstance(snapshot, dict) or snapshot.get("incident") != TAG:
                continue
            collected = timestamp(snapshot.get("collected_at"))
            if collected > now:
                problems.append(f"Future collection timestamp: {path.name}")
                continue
            devices = snapshot.get("devices")
            targets = snapshot.get("targets", devices)
            errors = snapshot.get("errors", [])
            if (not isinstance(devices, list) or not isinstance(targets, list)
                    or not all(isinstance(row, dict) for row in devices + targets)
                    or not isinstance(errors, list) or not all(isinstance(e, str) for e in errors)):
                raise ValueError("Invalid collection records")
            selected = {canonical_site(row.get("site")) for row in targets} & names
            if not selected:
                continue
            records = {}
            for row in devices:
                site = canonical_site(row.get("site"))
                if site in selected:
                    if site in records or not isinstance(row.get("verification"), str):
                        raise ValueError("Invalid or duplicate site record")
                    records[site] = row
            incremental = snapshot.get("summary_version") == 1
            if incremental:
                for row in records.values():
                    validate_activity(row.get("activity"))
                    if (not isinstance(row.get("warnings"), list)
                            or not all(isinstance(w, str) for w in row["warnings"])):
                        raise ValueError("Invalid collection warnings")
            for site in selected:
                row = records.get(site)
                status = "collection failed" if row is None else row["verification"]
                if site not in latest or collected > latest[site]["time"]:
                    latest[site] = {"time": collected, "status": status}
            identity = fingerprint(snapshot)
            if collected < start or identity in seen or identity in consumed:
                continue
            consumed.add(identity)
            files.append(path.name)
            if collected < period_start:
                late += 1
            if not incremental:
                problems.append(f"Archive predates incremental summaries: {path.name}")
                continue
            for site in selected:
                polls[site] += 1
                row = records.get(site)
                if row is None or row["verification"] != "OK":
                    problems.append(f"{site}: collection/verification problem")
                if row is None:
                    continue
                warnings[site] += len(row["warnings"])
                for warning in row["warnings"]:
                    problems.append(f"{site}: {warning}")
                if row.get("initial_baseline"):
                    baselines.add(site)
                for match in row["activity"]:
                    details[(site, match["origin"], match["source"], match["destination"], match["port"])] += match["observations"]
            for error in errors:
                if any(error.casefold().startswith(site.casefold() + ":") for site in selected):
                    problems.append(error)
        except (OSError, ValueError, TypeError, KeyError):
            problems.append(f"Unreadable or invalid collection archive: {path.name}")
    site_rows = []
    for site in sites:
        current = latest.get(site)
        health = "missing collection"
        if current:
            health = current["status"]
            if now - current["time"] > timedelta(minutes=stale_minutes):
                health = "stale collection"
        if health != "OK":
            problems.append(f"{site}: {health}")
        item = {"site": site, "polls": polls[site], "warnings": warnings[site], "health": health,
                "latest_collected": current["time"].isoformat() if current else None}
        for origin in ("forwarded", "router"):
            rows = [(key, count) for key, count in details.items() if key[:2] == (site, origin)]
            item[origin] = sum(count for _, count in rows)
            item[origin + "_sources"] = len({key[2] for key, _ in rows})
        site_rows.append(item)
    activity = [{"site": key[0], "origin": key[1], "source": key[2], "destination": key[3],
                 "port": key[4], "observations": count}
                for key, count in sorted(details.items(), key=lambda pair: (-pair[1], pair[0]))]
    report = {"version": 1, "incident": TAG, "from": period_start.isoformat(), "through": now.isoformat(),
              "sites": site_rows, "activity": activity, "problems": sorted(set(problems)),
              "baseline_sites": sorted(baselines), "late_collections": late, "archives": files,
              "observations": sum(details.values())}
    return report, sorted(consumed)


def render_summary(report):
    start = timestamp(report["from"]).strftime("%Y-%m-%d %H:%M")
    end = timestamp(report["through"]).strftime("%Y-%m-%d %H:%M")
    rows = report["sites"]
    lines = [f"{start} to {end} UTC", f'{report["observations"]} captured log observations; '
             f'{sum(row["health"] == "OK" for row in rows)}/{len(rows)} sites currently healthy.',
             "FWD = forwarded; RTR = router-originated."]
    for row in rows:
        lines.append(f'{row["site"]}: FWD {row["forwarded"]} ({row["forwarded_sources"]} sources), '
                     f'RTR {row["router"]} ({row["router_sources"]} sources)')
    lines.append(f'{sum(row["polls"] for row in rows)} site checks in this batch.')
    if report["problems"]:
        lines.append('Collection problems recorded; see saved report.')
        for row in rows:
            if row["health"] != "OK":
                lines.append(f'{row["site"]}: {row["health"][:100]}')
    else:
        lines.append("No collection problems recorded.")
    if report["baseline_sites"]:
        lines.append(f'Includes initial buffered baseline from {len(report["baseline_sites"])} sites.')
    if report["late_collections"]:
        lines.append(f'Includes {report["late_collections"]} late-written collections from an earlier period.')
    if report["activity"]:
        lines.append("Top captured matches:")
        for item in report["activity"][:5]:
            label = "FWD" if item["origin"] == "forwarded" else "RTR"
            lines.append(f'{item["site"]} {label}: {item["source"]} -> '
                         f'{item["destination"]}:{item["port"]} ({item["observations"]})')
    lines.append("Monitoring only. Observations are not successful connections.")
    message = "\n".join(lines)
    if len(message.encode("utf-16-le")) // 2 > 3600:
        raise ValueError("Summary exceeds its bounded Telegram message budget")
    return message


def summarize(directory: Path, state_path: Path, sites, *, telegram=False, dry_run=False,
              only_active=True, lookback_hours=24, stale_minutes=15, sender=None, now=None):
    """Archive before delivery; advance only after acknowledgment or quiet skip."""
    now = now or datetime.now(timezone.utc)
    sites = tuple(sorted(set(sites)))
    scope_key = fingerprint(sites)
    lock = nullcontext() if dry_run else export_lock(state_path.with_suffix(state_path.suffix + ".lock"), operation="abuse-monitor summary")
    with lock:
        state = load_summary_state(state_path)
        scope = state["scopes"].setdefault(scope_key, {"start": (now - timedelta(hours=lookback_hours)).isoformat(),
                                                       "through": None, "seen": [], "pending": None})
        pending = scope.get("pending")
        if pending:
            message = pending["message"]
            report = {"problems": ["Previously queued summary has collection problems"] if pending["has_problems"] else []}
            path = pending.get("path")
            consumed = pending["seen"]
            through = pending["through"]
            quiet = False
        else:
            report, consumed = build_summary(directory, sites, scope, now=now, stale_minutes=stale_minutes)
            message = render_summary(report)
            path = None
            through = now.isoformat()
            quiet = only_active and report["observations"] == 0 and not report["problems"]
        outcome = {"message": message, "path": path, "sent": False, "quiet": quiet,
                   "has_problems": bool(report["problems"]), "pending_retry": bool(pending)}
        if dry_run:
            return outcome
        if not pending:
            name = now.strftime("summary_%Y%m%dT%H%M%S_") + uuid4().hex
            path = directory / "summaries" / (name + ".json")
            write_exclusive(path, (json.dumps(report, indent=2, ensure_ascii=True) + "\n").encode())
            write_exclusive(path.with_suffix(".txt"), (TITLE + "\n" + message + "\n").encode())
            outcome["path"] = str(path)
        if not telegram:
            return outcome  # previews/local reports do not consume Telegram backlog
        if not quiet:
            if sender is None:
                raise ValueError("A Telegram sender is required")
            if not pending:
                scope["pending"] = {"message": message, "seen": consumed, "through": through,
                                    "path": str(path), "has_problems": bool(report["problems"])}
                save_summary_state(state_path, state)
            try:
                sender(TITLE, message)
            except Exception:
                raise RuntimeError("Telegram summary failed; the exact summary remains pending for retry") from None
            outcome["sent"] = True
        scope.update({"through": through, "seen": sorted(set(scope["seen"]) | set(consumed)), "pending": None})
        save_summary_state(state_path, state)
        return outcome
