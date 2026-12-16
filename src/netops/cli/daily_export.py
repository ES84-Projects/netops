from __future__ import annotations

import os
import json
import stat
import re
import zipfile
import xml.etree.ElementTree as ET
import hashlib
from tempfile import TemporaryDirectory
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import click
import asyncio

from ..inventory import load_inventory_csv, select, Device
from ..config import load_env, resolve_env, FileSvrCfg
from ..logging import setup_logging, get_logger
from ..uploader import cleanup_old_daily_exports, upload_to_file_server, remove_from_file_server
from ..emailer import send_email_with_attachment, attachment_message
from ..export_delivery import build_email_archives
from ..junos_incremental import export_lock, load_state, save_state, incremental_logs
from ..paths import generated_file_path
from ..reports.hashlog import SiteHashlogReport, build_hashlog_workbook_bytes, build_site_hashlog_report
from ..transports.ssh import make_ssh_client, ssh_exec


# --------- blocking helpers (run in threads) ---------

def _sftp_read_bytes(sftp, remote_path: str) -> bytes:
    with sftp.open(remote_path, "rb") as f:
        return f.read()


def _try_remove_ros_file(ssh, sftp, name: str) -> None:
    """
    Best-effort remove of a RouterOS file by name.
    Prefer SFTP remove; fallback to RouterOS /file remove.
    """
    try:
        sftp.remove(name)
        return
    except Exception:
        pass
    try:
        ssh_exec(ssh, f'/file remove [ find name="{name}" ]')
    except Exception:
        pass


def _find_hotspot_base(sftp) -> Optional[str]:
    try:
        sftp.listdir("hotspot")
        return "hotspot"
    except Exception:
        pass
    try:
        sftp.listdir("/flash/hotspot")
        return "/flash/hotspot"
    except Exception:
        return None


def _sftp_walk_read_all_files(sftp, base: str) -> Dict[str, bytes]:
    """
    Recursively read all files under `base` into memory.
    Returns paths relative to `base`, prefixed with hotspot/.
    """
    collected: Dict[str, bytes] = {}

    def _join(a: str, b: str) -> str:
        if a.endswith("/"):
            return a + b
        return a + "/" + b

    def _walk(dir_path: str) -> None:
        try:
            entries = sftp.listdir_attr(dir_path)
        except Exception:
            return

        for ent in entries:
            name = ent.filename
            full = _join(dir_path, name)

            is_dir = False
            try:
                is_dir = bool(ent.st_mode & 0o040000)
            except Exception:
                try:
                    sftp.listdir(full)
                    is_dir = True
                except Exception:
                    is_dir = False

            if is_dir:
                _walk(full)
            else:
                try:
                    collected[full] = _sftp_read_bytes(sftp, full)
                except Exception:
                    pass

    _walk(base)

    normalized: Dict[str, bytes] = {}
    base_norm = base.rstrip("/")
    for full, data in collected.items():
        rel = full
        if rel.startswith(base_norm + "/"):
            rel = rel[len(base_norm) + 1 :]
        normalized[f"hotspot/{rel}"] = data
    return normalized


def _parse_ros_major(version_text: str) -> Optional[int]:
    """
    Parse major RouterOS version from strings like:
      6.49.10
      7.18.2
      7.19rc1
      7.20beta3
    Returns the major version integer, or None if not parseable.
    """
    if not version_text:
        return None

    m = re.search(r"(\d+)", version_text.strip())
    if not m:
        return None

    try:
        return int(m.group(1))
    except Exception:
        return None


def _get_ros_version(ssh) -> Tuple[Optional[str], Optional[int]]:
    try:
        out = ssh_exec(ssh, "/system resource print")

        # --- FIX: normalize ssh_exec return ---
        if isinstance(out, tuple):
            out = out[0]  # assume stdout is first element

        if not isinstance(out, str):
            return None, None

    except Exception:
        return None, None

    version_text: Optional[str] = None
    for line in out.splitlines():
        line = line.strip()
        if line.lower().startswith("version:"):
            version_text = line.split(":", 1)[1].strip()
            break

    if not version_text:
        return None, None

    return version_text, _parse_ros_major(version_text)


def _build_export_command(ssh, prop: str) -> str:
    """
    Use show-sensitive on RouterOS v7+ only.
    Fall back to plain export on v6 or if version detection fails.
    """
    log = get_logger()
    version_text, major = _get_ros_version(ssh)

    if major is not None:
        log.debug(f"{prop}: detected RouterOS version={version_text} major={major}")
    else:
        log.warning(f"{prop}: could not determine RouterOS version; falling back to plain export")

    if major is not None and major >= 7:
        return r'/export show-sensitive file="__netops_export__"'

    return r'/export file="__netops_export__"'


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("._") or "device"


def _command_text(ssh, command: str) -> str:
    result = ssh_exec(ssh, command)
    if isinstance(result, tuple):
        out, err, rc = result
        if rc or re.search(r"(?im)^\s*(?:error:|syntax error|unknown command)", out + err):
            raise RuntimeError(f"Command failed: {command}: {err or out}")
        return out
    return result


def _junos_error_detail(text: str) -> str:
    # Match command diagnostics at the start, never historical messages inside logs.
    lines = text.strip().splitlines()
    for line in lines[:3]:
        if re.match(r"(?i)^(?:error:|syntax error|unknown command|permission denied|(?:show|cli):.*(?:not found|denied)|(?:could not|cannot|unable to) open|[A-Za-z0-9_/.-]+: (?:no such file or directory|permission denied)$)", line.strip()):
            return line.strip()[:250]
    return ""


def _junos_log_names(configuration: str) -> set[str]:
    # The conventional command audit file may exist from earlier configuration.
    names = {"interactive-commands"}
    for name, severity in re.findall(
            r'(?m)^set system syslog file "?([A-Za-z0-9_][A-Za-z0-9_.-]*)"?\s+(?:interactive-commands|change-log)\s+(\S+)', configuration):
        if severity != "none":
            names.add(name)
    return names


def _is_junos_syslog(name: str, bases: set[str]) -> bool:
    return any(name == base or re.fullmatch(re.escape(base) + r"\.\d+(?:\.gz)?", name) for base in bases)


def _junos_command(ssh, command: str) -> str:
    # Use native CLI commands first. Only a Unix shell's command-not-found
    # response warrants cli -c; Junos syntax/permission errors do not.
    def run(text):
        out, err, rc = ssh_exec(ssh, text, timeout=120)
        failed = rc or re.search(r"(?im)^\s*(?:error:|syntax error|unknown command)", out + err)
        return out, err, failed

    try:
        out, err, failed = run(command)
        if failed and re.search(r"(?i)(command not found|not found|unknown command: show)", out + err):
            # Double quotes are understood by both Junos and Unix login shells.
            if re.search(r'["`$\\\r\n]', command):
                raise ValueError("Unsupported character in Junos command")
            out, err, failed = run(f'cli -c "{command}"')
        if failed:
            # Do not include configuration output, which may contain secrets.
            detail = _junos_error_detail(err) or _junos_error_detail(out) or "nonzero exit status; no recognized diagnostic"
            raise RuntimeError(f"Junos command failed: {command}: {detail}")
        return out
    except TimeoutError as exc:
        raise TimeoutError(f"Junos command timed out after 120s: {command}") from exc


def _collect_junos_logs_cli(ssh, hostname: str, log, label: str, configuration: str = "", failures=None) -> Dict[str, bytes]:
    """Read logs through operational CLI when the SFTP subsystem is unavailable."""
    listing = _junos_command(ssh, "file list /var/log/ detail | display xml | no-more")
    root = ET.fromstring(listing)
    # Junos RPC replies use versioned XML namespaces.
    for element in root.iter():
        element.tag = element.tag.rsplit("}", 1)[-1]
    if root.find(".//rpc-error") is not None:
        raise RuntimeError("CLI log listing failed; check file access permissions")
    logs = {}
    bases = _junos_log_names(configuration)
    for entry in root.iter("file-information"):
        name = entry.findtext("file-name", "").strip()
        if (entry.find("file-directory") is not None or entry.find("file-symlink-target") is not None
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name)
                or re.fullmatch(r"(?:wtmp|utmp|lastlog)(?:\..*)?", name)):
            continue
        if not _is_junos_syslog(name, bases):
            continue
        try:
            text = _junos_command(ssh, f"show log {name} | no-more")
            diagnostic = _junos_error_detail(text)
            if diagnostic:
                raise RuntimeError(diagnostic)
            # show log expands compressed rotations; label the saved contents as text.
            saved_name = name[:-3] + ".txt" if name.endswith(".gz") else name
            logs[f"junos-log/{hostname}_{saved_name}"] = text.encode("utf-8")
        except Exception as exc:
            log.warning(f"{label}: cannot read {name} through CLI: {exc}")
            if failures is not None:
                failures.append(f"log download: cannot read {name} through CLI: {exc}")
    if not logs:
        log.warning(f"{label}: no readable user-change log files found through CLI")
    return logs


def _collect_junos(dev: Device):
    log = get_logger()
    ssh = None
    stage = "credentials"
    errors = []
    exports = {}
    logs = {}
    sftp = None
    try:
        user, pw = resolve_env(dev.user_env, dev.pw_env)
        stage = "SSH connection"
        ssh = make_ssh_client(dev.mgmt_ip, dev.port, user, pw, timeout=30)
        stage = "hostname lookup"
        version = _junos_command(ssh, "show version | no-more")
        match = re.search(r"(?im)^Hostname:\s*(\S+)", version)
        hostname = _safe_name(match.group(1) if match else dev.device or dev.mgmt_ip)
        for extension, pipe in (("conf", " | display set"), ("json", " | display json")):
            stage = f"{extension} export"
            try:
                output = _junos_command(ssh, f"show configuration{pipe} | no-more")
                if not output.strip():
                    raise RuntimeError("Empty configuration output")
                if extension == "json":
                    json.loads(output)
                exports[f"{hostname}_export.{extension}"] = output
                # SECRET-DATA is also a normal inline annotation on visible secrets.
                # Preserve the export; do not reject every annotated configuration.
                if "ACCESS-DENIED" in output or re.search(r"/\*\s*SECRET-DATA\s*\*/", output):
                    errors.append(f"{extension}: configuration contains permission redactions; saved partial export")
            except Exception as exc:
                errors.append(f"{stage}: {type(exc).__name__}: {exc}")
        if dev.has_role("backup"):
            configuration = exports.get(f"{hostname}_export.conf", "")
            if not re.search(r"(?m)^set system syslog file .+ (?:interactive-commands|change-log) (?!none\b)\S+", configuration):
                log.warning(f"{dev.site}/{hostname}: no explicit user-change logging found in exported configuration; collecting commit history and any existing interactive-commands logs")
            try:
                history = _junos_command(ssh, "show system commit | no-more")
                logs[f"junos-log/{hostname}_commit-history.txt"] = history.encode("utf-8")
            except Exception as exc:
                log.warning(f"{dev.site}/{hostname}: cannot collect commit history: {exc}")
                errors.append(f"commit history: {exc}")
            try:
                bases = _junos_log_names(exports.get(f"{hostname}_export.conf", ""))
                # Collect regular syslog files, including rotations, but exclude directories,
                # symlinks and binary login accounting files. Never delete Junos logs.
                stage = "log download"
                sftp = ssh.open_sftp()
                sftp.get_channel().settimeout(120)
                for entry in sftp.listdir_attr("/var/log"):
                    name = entry.filename
                    if (not stat.S_ISREG(entry.st_mode or 0) or name in {"wtmp", "utmp", "lastlog"}
                            or name != Path(name).name or "/" in name or "\\" in name):
                        continue
                    if not _is_junos_syslog(name, bases):
                        continue
                    try:
                        logs[f"junos-log/{hostname}_{_safe_name(name)}"] = _sftp_read_bytes(sftp, f"/var/log/{name}")
                    except Exception as exc:
                        log.warning(f"{dev.site}/{hostname}: cannot download {name}: {exc}")
                        errors.append(f"log download: cannot read {name}: {exc}")
            except Exception as exc:
                log.info(f"{dev.site}/{hostname}: SFTP unavailable ({exc}); trying CLI log collection")
                try:
                    logs.update(_collect_junos_logs_cli(ssh, hostname, log, f"{dev.site}/{hostname}", exports.get(f"{hostname}_export.conf", ""), failures=errors))
                except Exception as fallback_exc:
                    log.warning(f"{dev.site}/{hostname}: Junos logs unavailable through SFTP ({exc}) and CLI ({fallback_exc})")
                    errors.append(f"log download: SFTP and CLI unavailable: {fallback_exc}")
        return dev.site, {}, {}, logs, exports, "; ".join(errors) or None
    except Exception as exc:
        return dev.site, {}, {}, logs, exports, f"{stage}: {type(exc).__name__}: {exc}"
    finally:
        if sftp is not None:
            sftp.close()
        if ssh is not None:
            ssh.close()


def _unique_files(files, used):
    """Allocate archive names once so duplicate identities never overwrite files."""
    for name, data in files.items():
        candidate = name
        path = Path(name)
        number = 2
        while candidate.casefold() in used:
            candidate = str(path.with_name(f"{path.stem}_{number}{path.suffix}")).replace("\\", "/")
            number += 1
        used.add(candidate.casefold())
        yield candidate, data


def _collect_one_blocking(dev: Device, *, delete_remote_logs: bool) -> Tuple[str, Dict[str, bytes], Dict[str, bytes], Dict[str, bytes], Dict[str, str], Optional[str]]:
    """
    Single-connection collector:
    Returns (site_name, hash_logs_dict, changelog_logs_dict, hotspot_dict, export_text, error_str|None)

    - Always exports
    - Logs + hotspot only if 'backup' role present
    """
    if dev.system.strip().lower() in {"juniper", "junos"}:
        return _collect_junos(dev)
    log = get_logger()
    prop, ip = dev.site, dev.mgmt_ip

    # creds
    try:
        user, pw = resolve_env(dev.user_env, dev.pw_env)
    except Exception as e:
        msg = f"Env resolve failed: {e}"
        log.error(f"{prop}: {msg}")
        return prop, {}, {}, {}, {}, msg

    ssh = make_ssh_client(ip, dev.port, user, pw)
    sftp = None
    try:
        try:
            ssh_exec(ssh, "setline 0")
        except Exception:
            pass

        try:
            identity = _command_text(ssh, ":put [/system identity get name]").strip()
        except Exception:
            identity = dev.device or dev.mgmt_ip
        identity = _safe_name(identity)

        # --- EXPORT ---
        try:
            export_cmd = _build_export_command(ssh, prop)
            log.debug(f"{prop}: running export command: {export_cmd}")
            ssh_exec(ssh, export_cmd)
        except Exception as e:
            msg = f"Export failed: {e}"
            log.error(f"{prop}: {msg}")
            return prop, {}, {}, {}, {}, msg

        try:
            sftp = ssh.open_sftp()
            export_bytes = _sftp_read_bytes(sftp, "__netops_export__.rsc")
            export_text = export_bytes.decode("utf-8", "ignore")
        except Exception as e:
            msg = f"Export download failed: {e}"
            log.error(f"{prop}: {msg}")
            return prop, {}, {}, {}, {}, msg
        finally:
            if sftp is not None:
                _try_remove_ros_file(ssh, sftp, "__netops_export__.rsc")

        hash_logs: Dict[str, bytes] = {}
        changelog_logs: Dict[str, bytes] = {}
        hotspot: Dict[str, bytes] = {}

        # --- LOGS / HOTSPOT (backup role only) ---
        if dev.has_role("backup"):
            # Ensure SFTP is open
            try:
                if sftp is None:
                    sftp = ssh.open_sftp()
            except Exception as e:
                log.warning(f"{prop}: SFTP open failed for backup pulls: {e}")
                return prop, {}, {}, {}, {f"{identity}_export.rsc": export_text}, None

            try:
                names = set(sftp.listdir("."))
            except Exception:
                names = set()

            present_for_delete: List[str] = []

            # Hash logs: log.N.txt + Hashlog.N.txt
            for i in range(0, 100):
                for prefix in ("log", "Hashlog"):
                    fname = f"{prefix}.{i}.txt"
                    if fname not in names:
                        continue
                    try:
                        hash_logs[fname] = _sftp_read_bytes(sftp, fname)
                        present_for_delete.append(fname)
                    except Exception:
                        pass

            # Changelog logs: Changelog.N.txt
            for i in range(0, 100):
                fname = f"Changelog.{i}.txt"
                if fname not in names:
                    continue
                try:
                    changelog_logs[fname] = _sftp_read_bytes(sftp, fname)
                    present_for_delete.append(fname)
                except Exception:
                    pass

            if delete_remote_logs:
                for fname in present_for_delete:
                    _try_remove_ros_file(ssh, sftp, fname)

            # Hotspot: never delete remote; read recursively if present
            try:
                base = _find_hotspot_base(sftp)
                if base:
                    hotspot = _sftp_walk_read_all_files(sftp, base)
            except Exception as e:
                log.warning(f"{prop}: hotspot pull failed: {e}")

        log.debug(
            f"{prop}: export + {len(hash_logs)} hash log(s) + {len(changelog_logs)} changelog file(s) + {len(hotspot)} hotspot file(s)"
        )
        hash_logs = {f"{identity}_{name}": data for name, data in hash_logs.items()}
        changelog_logs = {f"{identity}_{name}": data for name, data in changelog_logs.items()}
        hotspot = {name.replace("hotspot/", f"hotspot/{identity}/", 1): data for name, data in hotspot.items()}
        return prop, hash_logs, changelog_logs, hotspot, {f"{identity}_export.rsc": export_text}, None

    finally:
        try:
            if sftp is not None:
                sftp.close()
        except Exception:
            pass
        try:
            ssh.close()
        except Exception:
            pass


# --------- worker (async wrapper; uses threads for paramiko) ---------

async def _collect_one(dev: Device, *, delete_remote_logs: bool):
    log = get_logger()
    try:
        return await asyncio.to_thread(_collect_one_blocking, dev, delete_remote_logs=delete_remote_logs)
    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        log.error(f"{dev.site}/{dev.device} ({dev.mgmt_ip}:{dev.port}): {msg}")
        return dev.site, {}, {}, {}, {}, msg


# --------- CLI ---------

def _summary_lines(day, results, reports, notes, incremental):
    bad = sum(bool(result[5]) for result in results)
    lines = [f"Daily export summary for {day}",
             f"Sites: {len(results)}; complete: {len(results) - bad}; incomplete: {bad}",
             f"Configuration exports: {sum(len(result[4]) for result in results)}",
             f"Hashlog rows: {sum(len(report.rows) for report in reports)}; "
             f"parse errors: {sum(int(report.summary['Parse Errors']) for report in reports)}",
             f"Junos audit logs: {'new entries since last completed upload/email run (initial/gap baselines included)' if incremental else 'full available history'}",
             "Commit history is a full snapshot. Junos device logs are never deleted.", "", "Sites:"]
    for site, hashes, changes, assets, exports, error in sorted(results, key=lambda row: row[0].lower()):
        lines.append(f"{site}: {'INCOMPLETE' if error else 'OK'}; exports={len(exports)}, "
                     f"hashlogs={len(hashes)}, changelogs={len(changes)}, assets/audit files={len(assets)}")
        if error:
            lines.append(f"  {error}")
    if notes:
        lines.extend(["", "Collection notes:", *sorted(notes)])
    return lines

@click.command("daily-export")
@click.option("-I", "--inventory", "inventory_path", default="inventory.csv",
              help="Unified inventory CSV (Site,Device,MgmtIP,System,Roles,Access,Port,UserEnv,PwEnv,Enabled,Notes).")
@click.option("-s", "--single", is_flag=True, help="Interactively select properties.")
@click.option("--roles", default="firewall,export,backup",
              help="Comma list of roles to include (default: firewall,export,backup).")
@click.option("--no-email", is_flag=True, help="Email only Eric instead of full distro.")
@click.option("--keep", is_flag=True, help="Keep local zip(s) after upload.")
@click.option("--keep-remote-logs", is_flag=True,
              help="Do NOT delete remote log.N.txt / Changelog.N.txt after download (debug/test).")
@click.option("--testing", is_flag=True,
              help="Testing mode: implies --no-email + --keep-remote-logs + --no-progress + --log-level DEBUG; "
                   "uploads and then deletes remote zip to validate connectivity; hashlog reports stay on by default.")
@click.option("--hashlog-report/--no-hashlog-report", default=True, show_default=True,
              help="Include combined per-site hashlog text, per-site CSVs, and a summary XLSX in the export zip.")
@click.option("--cleanup/--no-cleanup", "remote_cleanup", default=True, show_default=True,
              help="Clean old daily export zips from the file server after upload.")
@click.option("--cleanup-days", default=90, show_default=True, type=click.IntRange(1, 3650),
              help="Keep remote daily export zips for this many days.")
@click.option("--email-max-mb", default=25, show_default=True, type=click.IntRange(1, 50),
              help="Maximum encoded email size in decimal MB, including attachment encoding.")
@click.option("--junos-incremental/--junos-full-logs", default=True, show_default=True,
              help="Collect only Junos audit entries after the last successfully uploaded and emailed cursor.")
@click.option("--junos-state", default=None, type=click.Path(path_type=Path),
              help="Persistent Junos cursor file; default: files/.state/daily_export_junos.json.")
@click.option("--progress/--no-progress", default=True, show_default=True,
              help="Show overall progress bar.")
@click.option("--concurrency", default=6, show_default=True, type=click.IntRange(1, 64),
              help="Number of properties to collect in parallel.")
@click.option("--log-file", default=None)
@click.option("--log-level", default="INFO",
              type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]))
def daily_export_cli(
    inventory_path,
    single,
    roles,
    no_email,
    keep,
    keep_remote_logs,
    testing,
    hashlog_report,
    remote_cleanup,
    cleanup_days,
    email_max_mb,
    junos_incremental,
    junos_state,
    progress,
    concurrency,
    log_file,
    log_level,
):
    """
    Daily exports with unified inventory + tags:
      - Exports run for devices matching --roles (default: firewall,export,backup)
      - Logs + hotspot only when device has the 'backup' role
    """
    # testing overrides
    if testing:
        no_email = True
        keep_remote_logs = True
        progress = False
        log_level = "DEBUG"

    setup_logging(level=log_level, log_file=log_file)
    log = get_logger()
    load_env()

    state_path = junos_state or generated_file_path(".state/daily_export_junos.json")
    try:
        with export_lock(state_path.with_suffix(".lock")):
            _execute_daily_export(inventory_path, single, roles, no_email, keep,
                                  keep_remote_logs, testing, hashlog_report, remote_cleanup,
                                  cleanup_days, progress, concurrency, email_max_mb,
                                  junos_incremental, state_path)
    except (RuntimeError, ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc


def _execute_daily_export(inventory_path, single, roles, no_email, keep,
                          keep_remote_logs, testing, hashlog_report, remote_cleanup,
                          cleanup_days, progress, concurrency, email_max_mb,
                          junos_incremental, state_path):
    log = get_logger()
    state = load_state(state_path) if junos_incremental else {"version": 1, "devices": {}}
    notes: list[str] = []
    if junos_incremental and no_email:
        notes.append("Junos cursors will be held: test-recipient delivery does not advance full-distribution cursors")

    # load inventory and select targets
    devs = load_inventory_csv(inventory_path)
    role_list = [r.strip().lower() for r in roles.split(",") if r.strip()]
    targets = select(devs, roles_any=role_list, enabled_only=True)

    # optional interactive filter by Site
    if single:
        sites = sorted({d.site for d in targets}, key=str.lower)
        click.echo("\nSelect sites (comma and ranges allowed):\n")
        for i, n in enumerate(sites, 1):
            click.echo(f"  {i:2d}. {n}")
        sel = (click.prompt("\nEnter numbers (blank cancels)", default="", show_default=False) or "").strip()
        if not sel:
            click.echo("No selection; exiting.")
            return

        def expand(tok, n):
            tok = tok.strip()
            if "-" in tok:
                a, b = tok.split("-", 1)
                if a.isdigit() and b.isdigit():
                    a, b = sorted([int(a), int(b)])
                    return [i for i in range(max(1, a), min(n, b) + 1)]
                return []
            return [int(tok)] if tok.isdigit() and 1 <= int(tok) <= n else []

        idxs = sorted({i for t in sel.replace(",", " ").split() for i in expand(t, len(sites))})
        chosen = {sites[i - 1].lower() for i in idxs}
        targets = [d for d in targets if d.site.lower() in chosen]

    day = datetime.now().strftime("%Y-%m-%d")
    # Incremental runs must never overwrite a previous run's only copy of new logs.
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S_%f")
    zip_path = generated_file_path(f"{stamp}_Daily_Exports.zip")
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    day_root = f"{day}_Daily_Exports"

    async def _run() -> Tuple[
        List[Tuple[str, Dict[str, bytes], Dict[str, bytes], Dict[str, bytes], Dict[str, str], Optional[str]]],
        List[SiteHashlogReport],
    ]:
        sem = asyncio.Semaphore(concurrency)

        async def _run_one(dev: Device):
            async with sem:
                result = await _collect_one(dev, delete_remote_logs=not keep_remote_logs)
                if junos_incremental and dev.system.strip().lower() in {"juniper", "junos"} and dev.has_role("backup"):
                    key = hashlib.sha256(f"{dev.site}\0{dev.mgmt_ip}\0{dev.port}".encode()).hexdigest()
                    bases = set()
                    for filename, configuration in result[4].items():
                        if filename.endswith("_export.conf"):
                            hostname = filename.removesuffix("_export.conf")
                            bases.update(f"junos-log/{hostname}_{name}" for name in _junos_log_names(configuration))
                    assets, pending, warnings = await asyncio.to_thread(
                        incremental_logs, result[3], state["devices"].get(key, {}), bases)
                    for warning in warnings:
                        notes.append(f"{dev.site}/{dev.device}: {warning}")
                    if not result[5]:
                        state["devices"][key] = pending
                    else:
                        notes.append(f"{dev.site}/{dev.device}: cursor held because collection was incomplete")
                    result = (*result[:3], assets, *result[4:])
                return result

        tasks = [asyncio.create_task(_run_one(d)) for d in targets]
        task_order = {}
        async def indexed(index, task):
            result = await task
            task_order[id(result)] = index
            return result
        tasks = [asyncio.create_task(indexed(i, task)) for i, task in enumerate(tasks)]
        results: List[Tuple[str, Dict[str, bytes], Dict[str, bytes], Dict[str, bytes], Dict[str, str], Optional[str]]] = []

        if progress:
            with click.progressbar(length=len(tasks), label="Collecting", show_pos=True) as bar:
                for fut in asyncio.as_completed(tasks):
                    results.append(await fut)
                    bar.update(1)
        else:
            for fut in asyncio.as_completed(tasks):
                results.append(await fut)

        results.sort(key=lambda result: task_order[id(result)])
        for result, dev in zip(results, targets):
            if result[5]:
                detail = f"{dev.device} ({dev.mgmt_ip}:{dev.port}): {result[5]}"
                log.error(f"{dev.site}/{detail}")
        results = [(*result[:5], f"{dev.device} ({dev.mgmt_ip}:{dev.port}): {result[5]}" if result[5] else None)
                   for result, dev in zip(results, targets)]
        # Merge devices before reporting, retaining every artifact and one report per site.
        sites = {}
        used_by_site = {}
        for prop, hashes, changes, assets, exports, error in results:
            group = sites.setdefault(prop, [prop, {}, {}, {}, {}, []])
            used = used_by_site.setdefault(prop, [set(), set(), set(), set()])
            for index, files in enumerate((hashes, changes, assets, exports if isinstance(exports, dict) else {}), 1):
                group[index].update(_unique_files(files, used[index - 1]))
            if error:
                group[5].append(error)
        results = [tuple(group[:5] + ["; ".join(group[5]) or None]) for group in sites.values()]

        hashlog_reports: List[SiteHashlogReport] = []
        hashlog_reports_by_site: Dict[str, SiteHashlogReport] = {}
        hashlog_workbook: bytes | None = None
        hashlog_reports_ready = False

        if hashlog_report:
            try:
                sorted_results = sorted(results, key=lambda x: x[0].lower())
                hashlog_reports = [
                    build_site_hashlog_report(prop, hash_logs)
                    for prop, hash_logs, _changelog_logs, _hotspot, _export_text, _err in sorted_results
                ]
                hashlog_reports_by_site = {report.site: report for report in hashlog_reports}
                hashlog_reports_ready = True
            except Exception as e:
                log.warning(f"hashlog report generation failed: {e}")
                notes.append(f"Hashlog report generation failed: {e}")
                hashlog_reports = []
                hashlog_reports_by_site = {}

            if hashlog_reports_ready:
                try:
                    hashlog_workbook = build_hashlog_workbook_bytes(hashlog_reports, day=day)
                except Exception as e:
                    log.warning(f"hashlog workbook generation failed: {e}")
                    notes.append(f"Hashlog workbook generation failed: {e}")
                    hashlog_workbook = None

        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for prop, hash_logs, changelog_logs, hotspot, export_text, err in sorted(results, key=lambda x: x[0].lower()):
                root = f"{day_root}/{prop}"
                for name, text in export_text.items():
                    zf.writestr(f"{root}/{name}", text)
                for name, data in hash_logs.items():
                    zf.writestr(f"{root}/hash-log/{name}", data)
                report = hashlog_reports_by_site.get(prop)
                if report and hash_logs:
                    if report.combined_text:
                        zf.writestr(f"{root}/hash-log/combined_hashlog.txt", report.combined_text)
                    zf.writestr(f"{root}/hash-log/hashlog.csv", report.csv_bytes)
                for name, data in changelog_logs.items():
                    zf.writestr(f"{root}/change-log/{name}", data)
                for rel, data in hotspot.items():
                    zf.writestr(f"{root}/{rel}", data)

            if hashlog_workbook is not None:
                zf.writestr(f"{day_root}/{day}_Hashlog_Report.xlsx", hashlog_workbook)

            summary = _summary_lines(day, results, hashlog_reports, notes, junos_incremental)
            zf.writestr(f"{day_root}/SUMMARY.txt", "\n".join(summary) + "\n")

        return results, hashlog_reports

    results, hashlog_reports = asyncio.run(_run())
    log.info(f"created {zip_path}")

    # ----- summary -----
    ok = [r for r in results if not r[5]]
    bad = [r for r in results if r[5]]

    log.info("----- Daily Export Summary -----")
    
    for prop, hash_logs, changelog_logs, hotspot, export_text, err in sorted(results, key=lambda x: x[0].lower()):
        if err:
            log.error(f"{prop}: FAILED - {err}")
        else:
            log.info(
                f"{prop}: OK  "
                f"hash_logs={len(hash_logs)}  "
                f"changelog={len(changelog_logs)}  "
                f"hotspot_files={len(hotspot)}"
            )
    log.info(f"Sites total: {len(results)}  OK: {len(ok)}  Failed: {len(bad)}")
    if hashlog_report:
        total_hashlog_rows = sum(len(report.rows) for report in hashlog_reports)
        total_parse_errors = sum(int(report.summary["Parse Errors"]) for report in hashlog_reports)
        log.info(
            f"Hashlog report: sites={len(hashlog_reports)}  "
            f"rows={total_hashlog_rows}  "
            f"parse_errors={total_parse_errors}"
        )
    
    # upload
    cfg = FileSvrCfg.from_env()
    daily_subdir = os.getenv("FILESERV_DAILY_EXPORTS_SUBDIR", "Daily_Exports_and_Hash_Logs")

    remote_path = upload_to_file_server(zip_path, cfg, subdir=daily_subdir)
    log.info(f"uploaded to {remote_path}")

    cleanup_result = None
    cleanup_error = None
    if remote_cleanup:
        try:
            cleanup_result = cleanup_old_daily_exports(
                cfg,
                subdir=daily_subdir,
                retention_days=cleanup_days,
                dry_run=testing,
            )
            action = "would delete" if cleanup_result.dry_run else "deleted"
            cleaned_count = len(cleanup_result.expired) if cleanup_result.dry_run else len(cleanup_result.deleted)
            log.info(
                f"remote cleanup: scanned={cleanup_result.scanned}  "
                f"matched={cleanup_result.matched}  "
                f"expired={len(cleanup_result.expired)}  "
                f"{action}={cleaned_count}  "
                f"failed={len(cleanup_result.failed)}  "
                f"cutoff={cleanup_result.cutoff_date:%Y-%m-%d}"
            )
            if cleanup_result.dry_run and cleanup_result.expired:
                for remote_file in cleanup_result.expired[:20]:
                    log.info(f"testing cleanup dry-run: would delete {remote_file}")
                if len(cleanup_result.expired) > 20:
                    log.info(f"testing cleanup dry-run: ...and {len(cleanup_result.expired) - 20} more")
            for remote_file in cleanup_result.failed[:20]:
                log.warning(f"remote cleanup failed to delete {remote_file}")
        except Exception as e:
            log.warning(f"remote cleanup failed: {e}")
            cleanup_error = str(e)
    else:
        log.info("remote cleanup skipped per --no-cleanup")

    # testing: remove remote zip immediately
    if testing:
        if remove_from_file_server(cfg, remote_path):
            log.info("testing: removed remote zip after upload")
        else:
            log.warning("testing: remote zip removal failed (left remote copy in place)")

    # File server keeps the single, unsanitized archive. Only these email copies split.
    sender = os.getenv("GMAIL_USER", "")
    app_pw = os.getenv("GMAIL_APP_PASSWORD", "")
    recipients = ["eshortt@telcomsys.net"] if no_email else [
        "eshortt@telcomsys.net", "jedwards@ripheat.com", "rkammerman@telcomsys.net",
    ]
    max_message_bytes = email_max_mb * 1_000_000
    with zipfile.ZipFile(zip_path) as archive:
        uncompressed_bytes = sum(info.file_size for info in archive.infolist())
    summary = _summary_lines(day, results, hashlog_reports, notes, junos_incremental)
    cleanup_failed = bool(cleanup_error or (cleanup_result and cleanup_result.failed))
    delivery = [
        f"Full archive on file server: {remote_path}",
        f"Archive: {zip_path.stat().st_size:,} bytes compressed; {uncompressed_bytes:,} bytes uncompressed.",
    ]
    if testing:
        delivery.append("TESTING: uploaded archive removed; Junos cursors unchanged; cleanup is dry-run.")
    if cleanup_error:
        delivery.append(f"RETENTION FAILED: {cleanup_error}")
    elif cleanup_result is not None:
        delivery.append(
            f"Retention: {cleanup_days} days; cutoff={cleanup_result.cutoff_date}; "
            f"scanned={cleanup_result.scanned}, matched={cleanup_result.matched}, "
            f"expired={len(cleanup_result.expired)}, deleted={len(cleanup_result.deleted)}, "
            f"failed={len(cleanup_result.failed)}; dry-run={cleanup_result.dry_run}."
        )
    else:
        delivery.append("Retention SKIPPED by --no-cleanup.")
    # Bound the email body; full per-site details and warnings are in SUMMARY.txt.
    brief = "\n".join(summary)
    if len(brief) > 12_000:
        brief = brief[:12_000] + "\n[Summary shortened here; complete SUMMARY.txt is inside the archive.]"
    body_base = "\n".join(delivery) + "\n\n" + brief
    try:
        with TemporaryDirectory(prefix="netops-email-", dir=zip_path.parent) as directory:
            # Base64 expands data by about 37% with MIME line endings. Reserve
            # another 250 kB for headers and the bounded summary, then verify
            # the actual serialized messages for every recipient before sending.
            archive_budget = (max_message_bytes - 250_000) * 57 // 78
            parts, omitted = build_email_archives(zip_path, Path(directory), max_archive_bytes=archive_budget)
            part_list = "\n".join(f"  {part.name}: {part.stat().st_size:,} bytes" for part in parts)
            body = (body_base + f"\n\nEmail ZIPs: {len(parts)}; security exclusions: {omitted} files "
                    "(preserved on file server).\nEach ZIP opens independently. "
                    "If __email_fragments__/manifest.json is present, it describes reconstruction "
                    "of individual oversized files.\n" + part_list)
            # A pathological number of parts must not make the manifest email too big.
            if len(body) > 32_000:
                body = body_base + f"\n\nEmail ZIPs: {len(parts)}; security exclusions: {omitted}. " + \
                    "Each ZIP opens independently; see __email_fragments__/manifest.json for oversized files."
            plan = []
            for number, part in enumerate(parts, 1):
                subject = f"{day} Daily Exports [{number}/{len(parts)}]"
                sizes = [len(attachment_message(sender, recipient, subject, body, part)) for recipient in recipients]
                if max(sizes) > max_message_bytes:
                    raise ValueError(f"Encoded email exceeds {email_max_mb} MB: {part.name}")
                plan.append((part, subject))
                log.info(f"email preflight: {part.name}: archive={part.stat().st_size} bytes; "
                         f"largest encoded message={max(sizes)} bytes; cap={max_message_bytes}")
            for part, subject in plan:
                send_email_with_attachment(
                    sender, app_pw, os.getenv("SMTP_HOST", "smtp.gmail.com"),
                    int(os.getenv("SMTP_PORT", "587")), recipients, subject, body, part,
                    max_message_bytes=max_message_bytes,
                )
            log.info(f"sent {len(parts)} email(s) per recipient to {', '.join(recipients)}")
    except Exception as exc:
        log.error(f"Email delivery incomplete; full local archive retained at {zip_path}: {exc}")
        raise click.ClickException(f"Email delivery incomplete (do not blindly retry partially sent batches): {exc}; "
                                   f"archive retained at {zip_path}") from exc

    # Advance only after both delivery channels succeeded. A failed/partial
    # email batch replays on the next run, favoring duplicates over omissions.
    if junos_incremental and not testing and not no_email:
        save_state(state_path, state)
    if not keep:
        zip_path.unlink(missing_ok=True)
        log.info("cleaned local archive after successful upload and email")
    else:
        log.info("kept local archive per --keep")
    if cleanup_failed:
        raise click.ClickException("File-server retention failed; see summary/log. Archive uploaded and email sent.")
