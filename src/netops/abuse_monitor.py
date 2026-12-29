"""Incident-specific RouterOS observation rules and durable collection state.

No filter rules, blocking actions, scheduler entries or remote log cleanup.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from io import BytesIO
import ipaddress
import json
from pathlib import Path
import re

from .fileio import atomic_write_text, read_text
from .transports.ssh import ssh_exec

SITES = ("Colony Village", "Austin Woods", "Park 216", "White Oak",
         "Port 58", "Harbour View", "Norge")
DESTINATIONS = {"77.247.67.194", "77.247.67.196"}
MENU = "/ip firewall mangle"
TAG = "NETOPS-HY261229"
SOURCES = TAG + "-sources"
MARKER = "NETOPS_HY_DONE"


class MonitorError(RuntimeError):
    """Safe local diagnostics without credentials or remote response bodies."""


def rule_specs():
    for chain, label in (("forward", "FWD"), ("output", "RTR")):
        for last in (194, 196):
            spec = {"chain": chain, "protocol": "tcp", "dst-address": f"77.247.67.{last}",
                    "dst-port": "80,443", "tcp-flags": "syn,!ack", "connection-state": "new",
                    "action": "add-src-to-address-list" if chain == "forward" else "log",
                    "log": "yes" if chain == "forward" else "no", "passthrough": "yes", "disabled": "no",
                    "log-prefix": f"HY261229-{label} ", "comment": f"{TAG}-{label}-{last}"}
            if chain == "forward":
                spec.update({"address-list": SOURCES, "address-list-timeout": "7d"})
            yield spec


def quote(value):
    """RouterOS string quoting, never shell quoting."""
    return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$') + '"'


def rules():
    for spec in rule_specs():
        yield spec["comment"], " ".join(f"{key}={quote(value)}" for key, value in spec.items())


def command(mode, name, args):
    if name not in {s["comment"] for s in rule_specs()} or mode not in {"deploy", "remove"}:
        raise ValueError("Unknown incident rule or operation")
    lookup = f'[{MENU} find where comment={quote(name)}]'
    guard = f':local netopsIds {lookup}; :if ([:len $netopsIds] > 1) do={{:error "duplicate incident comment"}}; '
    if mode == "remove":
        return guard + f':if ([:len $netopsIds] = 1) do={{ {MENU} remove $netopsIds }}'
    # Insert before the first static rule; dynamic FastTrack dummy rows stay put.
    add = f"{MENU} add {args}"
    return (guard + ':if ([:len $netopsIds] = 0) do={'
            f':local netopsFirst [{MENU} find where dynamic=no]; '
            f':if ([:len $netopsFirst] = 0) do={{ {add} }} else={{ {add} place-before=[:pick $netopsFirst 0] }}'
            '}')


def ordering_command():
    parts = []
    for name, _ in reversed(list(rules())):
        parts.append(
            '{' + f':local netopsId [{MENU} find where comment={quote(name)}]; '
            ':if ([:len $netopsId] != 1) do={:error "missing/duplicate incident rule"}; '
            f':local netopsFirst [:pick [{MENU} find where dynamic=no] 0]; '
            f':if ([:pick $netopsId 0] != $netopsFirst) do={{ {MENU} move $netopsId destination=$netopsFirst }}' + '}')
    return '; '.join(parts)


def run(client, script, timeout=30):
    out, err, rc = ssh_exec(client, '{' + script + f'; :put "{MARKER}"' + '}', timeout=timeout)
    payload, separator, last = out.rstrip('\r\n').rpartition('\n')
    if rc != 0 or err.strip() or last != MARKER:
        # RouterOS errors often arrive on stdout with rc=0. Never expose banners.
        raise MonitorError("RouterOS command failed or completion marker missing")
    return payload.removesuffix('\r') if separator else ""


def read_rows(client, expression, timeout=30):
    # Use only v6-era scripting primitives. Length framing preserves spaces,
    # separators and embedded newlines without requiring v7 :serialize support.
    script = (':put "NETOPS_ROWS"; '
              f':foreach netopsRow in=[{expression}] do={{ :put "R"; '
              ':foreach netopsKey,netopsValue in=$netopsRow do={ '
              ':local netopsText [:tostr $netopsValue]; '
              ':put ("F" . [:len $netopsKey] . ":" . $netopsKey . [:len $netopsText] . ":" . $netopsText) }; '
              ':put "E" }; :put "NETOPS_ROWS_END"')
    return decode_rows(run(client, script, timeout))


def decode_rows(raw):
    stream = BytesIO(raw.encode("utf-8"))

    def sized_text():
        digits = bytearray()
        while True:
            char = stream.read(1)
            if char == b':':
                break
            if char not in b"0123456789" or not char or len(digits) > 9:
                raise ValueError("Invalid field length")
            digits.extend(char)
        size = int(digits)
        value = stream.read(size)
        if len(value) != size:
            raise ValueError("Truncated field")
        return value.decode("utf-8")

    try:
        if stream.readline().rstrip(b'\r\n') != b"NETOPS_ROWS":
            raise ValueError("Missing row header")
        rows = []
        while True:
            line = stream.readline().rstrip(b'\r\n')
            if line == b"NETOPS_ROWS_END":
                if stream.read():
                    raise ValueError("Unexpected trailing data")
                return rows
            if line != b"R":
                raise ValueError("Missing row start")
            row = {}
            while True:
                token = stream.read(1)
                if token == b"E":
                    if stream.readline() not in (b'\n', b'\r\n'):
                        raise ValueError("Missing row end")
                    break
                if token != b"F":
                    raise ValueError("Missing field")
                key, value = sized_text(), sized_text()
                if not key or key in row or stream.readline() not in (b'\n', b'\r\n'):
                    raise ValueError("Duplicate/malformed field")
                row[key] = value
            rows.append(row)
    except (ValueError, UnicodeError):
        raise MonitorError("Invalid or truncated RouterOS record response") from None


def preflight(client, timeout=30):
    version = run(client, ':put [/system resource get version]', timeout)
    match = re.match(r"^(\d+)\.(\d+)(?:\D|$)", version)
    if not match or tuple(map(int, match.groups())) < (6, 49):
        raise MonitorError("RouterOS 6.49+ or 7.x is required; no changes made")
    return run(client, ':put [/system identity get name]', timeout)


def normalized(key, value):
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        value = ','.join(map(str, value))
    value = str(value)
    if key in {"disabled", "dynamic", "invalid", "log", "passthrough"}:
        value = {"true": "yes", "false": "no"}.get(value, value)
    if key in {"dst-port", "tcp-flags", "connection-state"}:
        return ','.join(sorted(value.replace(';', ',').split(',')))
    if key == "protocol" and value == "6":
        return "tcp"
    if key == "dst-address":
        return value.removesuffix("/32")
    if key == "address-list-timeout" and value in {"1w", "1w0d", "7d00:00:00", "1w0d00:00:00"}:
        return "7d"
    return value


def owned_rows(rows):
    names = {s["comment"] for s in rule_specs()}
    owned = {}
    for row in rows:
        name = row.get("comment", "")
        if str(name).startswith(TAG + "-"):
            if name not in names or name in owned:
                raise MonitorError("Unknown or duplicate incident comment; inspect before changing rules")
            if normalized("dynamic", row.get("dynamic", False)) != "no":
                raise MonitorError("Incident comment belongs to a dynamic rule")
            owned[name] = row
    return owned


def verify_rules(rows, *, require_all=True, require_order=True):
    owned = owned_rows(rows)
    for spec in rule_specs():
        row = owned.get(spec["comment"])
        if row is None:
            if require_all:
                raise MonitorError(f'Missing rule: {spec["comment"]}')
            continue
        for key, expected in spec.items():
            # Some print variants omit default flags.
            actual = row.get(key, {"disabled": "no", "passthrough": "yes", "log": "no"}.get(key, ""))
            if normalized(key, actual) != normalized(key, expected):
                raise MonitorError(f'Rule drift: {spec["comment"]} / {key}; inspect, remove and redeploy')
        # Reject additional constraints/actions instead of accepting a rule that
        # looks correct but silently excludes some sources or interfaces.
        for key, value in row.items():
            if key in spec or key in {".id", "dynamic", "invalid", "bytes", "packets"}:
                continue
            if value not in ("", None, [], False):
                raise MonitorError(f'Unexpected configured field: {spec["comment"]} / {key}')
        if normalized("invalid", row.get("invalid", False)) != "no":
            raise MonitorError(f'Invalid rule: {spec["comment"]}')
    if require_order:
        static_names = [row.get("comment") for row in rows
                        if normalized("dynamic", row.get("dynamic", False)) == "no"]
        if static_names[:4] != [s["comment"] for s in rule_specs()]:
            raise MonitorError("Incident rules must precede other static mangle rules")


def operate(client, mode, timeout=30):
    def execute(script):
        return run(client, script, timeout)

    def query(expression):
        return read_rows(client, expression, timeout)

    identity = preflight(client, timeout)
    rows = query(f"{MENU} print as-value")
    if mode == "deploy":
        # Inspect the complete existing set before the first write. Drift and
        # duplicate tags require review, rather than destructive replacement.
        verify_rules(rows, require_all=False, require_order=False)
        for name, args in rules():
            if name not in owned_rows(rows):
                if execute(command(mode, name, args)):
                    raise MonitorError("Unexpected output while adding incident rule")
        rows = query(f"{MENU} print as-value")
        static_names = [r.get("comment") for r in rows if normalized("dynamic", r.get("dynamic", False)) == "no"]
        if static_names[:4] != [s["comment"] for s in rule_specs()]:
            if execute(ordering_command()):
                raise MonitorError("Unexpected output while ordering incident rules")
            rows = query(f"{MENU} print as-value")
        verify_rules(rows)
    elif mode == "remove":
        owned_rows(rows)  # all duplicate checks precede any removal
        for name, args in rules():
            if execute(command(mode, name, args)):
                raise MonitorError("Unexpected output while removing incident rule")
        if owned_rows(query(f"{MENU} print as-value")):
            raise MonitorError("Incident rule removal verification failed")
        # Exact dedicated incident list only. Never flush any table or logs.
        if execute(f'/ip firewall address-list remove [find where list={quote(SOURCES)}]'):
            raise MonitorError("Unexpected output while removing incident address list")
        if query(f'/ip firewall address-list print as-value where list={quote(SOURCES)}'):
            raise MonitorError("Incident address-list removal verification failed")
        return {"identity": identity, "removed": True}
    elif mode not in {"status", "collect"}:
        raise ValueError("Unknown operation")
    # Collection retains evidence even if deployment is incomplete or drifted.
    verification = "OK"
    try:
        verify_rules(rows)
    except MonitorError as exc:
        verification = str(exc)
    return {"identity": identity, "verification": verification,
            "rules": [r for r in rows if str(r.get("comment", "")).startswith(TAG + "-")],
            "counters": query(f'{MENU} print stats as-value where comment~"^{TAG}-"'),
            "sources": query(f'/ip firewall address-list print as-value where list={quote(SOURCES)}'),
            "logs": query('/log print as-value where message~"^HY261229-(FWD|RTR) "')}


def targets(rows, sites):
    seen = set()
    for site in sites:
        matches = [d for d in rows if d.site.casefold() == site.casefold()
                   and d.device.casefold() == "fw1" and d.enabled and d.access.casefold() == "ssh"]
        if len(matches) != 1:
            raise ValueError(f"{site}: expected exactly one enabled SSH FW1 (found {len(matches)})")
        dev = matches[0]
        try:
            endpoint = (str(ipaddress.ip_address(dev.mgmt_ip)), dev.port)
        except ValueError:
            raise ValueError(f"{site}: FW1 requires a valid management IP") from None
        if not 1 <= dev.port <= 65535 or endpoint in seen:
            raise ValueError(f"{site}: invalid port or duplicate FW1 endpoint")
        seen.add(endpoint)
        yield dev


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def endpoint_key(dev):
    return fingerprint([dev.site.casefold(), str(ipaddress.ip_address(dev.mgmt_ip)), dev.port])


def parse_match(row):
    message = row.get("message", "")
    topics = row.get("topics", [])
    if isinstance(topics, str):
        topics = topics.replace(';', ',').split(',')
    if not isinstance(message, str) or not isinstance(topics, list) or "firewall" not in topics:
        return None
    match = re.match(r'^HY261229-(FWD|RTR) (forward|output):.*?\bproto TCP\b.*?'
                     r'(\d+\.\d+\.\d+\.\d+):(\d+)->(\d+\.\d+\.\d+\.\d+):(\d+)(?:[,\s]|$)', message)
    if not match or (match[1], match[2]) not in {("FWD", "forward"), ("RTR", "output")}:
        return None
    try:
        source, destination = str(ipaddress.IPv4Address(match[3])), str(ipaddress.IPv4Address(match[5]))
    except ValueError:
        return None
    if destination not in DESTINATIONS or int(match[6]) not in {80, 443} or not 1 <= int(match[4]) <= 65535:
        return None
    return {"origin": "forwarded" if match[1] == "FWD" else "router",
            "source": source, "source_port": int(match[4]), "destination": destination, "port": int(match[6])}


def load_state(path: Path):
    if not path.exists():
        return {"version": 1, "incident": TAG, "devices": {}, "matches": {}}
    state = json.loads(read_text(path))
    if (not isinstance(state, dict) or state.get("version") != 1 or state.get("incident") != TAG
            or not isinstance(state.get("devices"), dict) or not isinstance(state.get("matches"), dict)):
        raise ValueError("Invalid abuse-monitor state; preserve it for recovery")
    for key, seen in state["devices"].items():
        if not re.fullmatch(r"[a-f0-9]{64}", key) or not isinstance(seen, list) or any(
                not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for v in seen):
            raise ValueError("Invalid abuse-monitor device state")
    required = {"endpoint", "site", "device", "origin", "source", "destination", "port", "sent", "first_seen", "last_seen", "observations"}
    for key, item in state["matches"].items():
        if (not re.fullmatch(r"[a-f0-9]{64}", key) or not isinstance(item, dict) or not required <= item.keys()
                or type(item["sent"]) is not bool or type(item["observations"]) is not int
                or item["observations"] < 1 or not isinstance(item["origin"], str)
                or item["origin"] not in {"forwarded", "router"} or not isinstance(item["destination"], str)
                or item["destination"] not in DESTINATIONS or type(item["port"]) is not int or item["port"] not in {80, 443}
                or not all(isinstance(item[k], str) for k in ("endpoint", "site", "device", "source", "first_seen", "last_seen"))):
            raise ValueError("Invalid abuse-monitor notification state")
        ipaddress.IPv4Address(item["source"])
        if (not re.fullmatch(r"[a-f0-9]{64}", item["endpoint"]) or key != fingerprint(
                [item["endpoint"], item["origin"], item["source"], item["destination"], item["port"]])):
            raise ValueError("Invalid abuse-monitor notification key")
    return state


def save_state(path: Path, state):
    atomic_write_text(path, json.dumps(state, indent=2, sort_keys=True, ensure_ascii=True) + '\n')


def ingest(state, dev, observation, collected_at):
    endpoint = endpoint_key(dev)
    previous = set(state["devices"].get(endpoint, []))
    current = set()
    warnings = []
    for row in observation["logs"]:
        event = fingerprint(row)
        if event in current:
            continue
        current.add(event)
        match = parse_match(row)
        if match is None:
            warnings.append("Unparsed incident log record; raw evidence retained")
            continue
        if event in previous:
            continue
        key = fingerprint([endpoint, match["origin"], match["source"], match["destination"], match["port"]])
        if key not in state["matches"]:
            state["matches"][key] = {"endpoint": endpoint, "site": dev.site, "device": dev.device,
                                     **match, "sent": False, "first_seen": collected_at, "observations": 0}
        item = state["matches"][key]
        item.update({"last_seen": collected_at, "router_time": row.get("time", ""),
                     "observations": item["observations"] + 1})
    if previous and not previous.intersection(current):
        warnings.append("Previous logs no longer overlap: possible reboot, rotation or collection gap")
    state["devices"][endpoint] = sorted(current)
    return sorted(set(warnings))


def notification(item):
    return (f'{item["site"]} / {item["device"]} | {item["origin"]}\n'
            f'{item["source"]} -> {item["destination"]}:{item["port"]} TCP\n'
            f'First collected (UTC): {item["first_seen"]}\nMonitoring match; attribution requires investigation.')


def utc_now():
    return datetime.now(timezone.utc).isoformat()
