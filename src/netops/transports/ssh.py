from __future__ import annotations
import base64
import hashlib
import socket
from typing import Tuple
from pathlib import Path
import paramiko
import time

__all__ = ["make_ssh_client", "ssh_exec", "UnknownHostKeyError", "ssh_failure_summary"]

DEFAULT_TIMEOUT = 10


class UnknownHostKeyError(paramiko.SSHException):
    """An untrusted public host key, reported without accepting or saving it."""

    def __init__(self, hostname, key):
        self.hostname = hostname
        self.key_type = key.get_name()
        digest = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")
        self.fingerprint = "SHA256:" + digest
        super().__init__("SSH host key is not trusted")


class _RejectUnknownHostKey(paramiko.RejectPolicy):
    def missing_host_key(self, client, hostname, key):
        raise UnknownHostKeyError(hostname, key)


def ssh_failure_summary(exc, *, stage="connect"):
    """Allowlisted diagnostics; never echo arbitrary transport/auth error text."""
    if isinstance(exc, UnknownHostKeyError):
        return (f"SSH host key is not trusted for {exc.hostname} ({exc.key_type}, {exc.fingerprint}). "
                "Verify this fingerprint through a trusted management channel before enrolling the host key")
    if isinstance(exc, paramiko.BadHostKeyException):
        return "SSH host key mismatch; verify the router identity and trusted key before changing known_hosts"
    if isinstance(exc, paramiko.AuthenticationException):
        return "SSH authentication failed; check the inventory UserEnv/PwEnv credentials and router account permissions"
    if isinstance(exc, paramiko.ssh_exception.IncompatiblePeer):
        return "SSH algorithm negotiation failed; client and router have no compatible algorithm set"
    if isinstance(exc, paramiko.ssh_exception.NoValidConnectionsError):
        return "SSH TCP connection failed; check the inventory address/port, routing and router SSH service"
    if isinstance(exc, (PermissionError, FileNotFoundError)) and stage == "connect":
        return "SSH local file access failed; check the known_hosts path and file permissions"
    if isinstance(exc, paramiko.hostkeys.InvalidHostKey):
        return "SSH known_hosts contains an invalid entry; inspect the supplied trusted-key file"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "SSH connection/handshake timed out" if stage == "connect" else "SSH command timed out"
    if isinstance(exc, (ConnectionError, OSError, EOFError)):
        return "SSH connection was unavailable or closed" if stage == "connect" else "SSH command connection was closed or interrupted"
    if isinstance(exc, paramiko.SSHException):
        return "SSH handshake/session failed" if stage == "connect" else "SSH command/session failed"
    return "SSH connection failed (unexpected local error)" if stage == "connect" else "RouterOS/SSH operation failed (unexpected local error)"

def make_ssh_client(
    host: str,
    port: int,
    username: str,
    password: str,
    timeout: int = DEFAULT_TIMEOUT,
    *,
    strict_host_key: bool = False,
    known_hosts: str | Path | None = None,
) -> paramiko.SSHClient:
    """
    Create and return a connected Paramiko SSHClient.

    - strict_host_key=False (default): accept unknown keys (AutoAddPolicy) ✅
    - strict_host_key=True: require known keys (RejectPolicy)
    - known_hosts: additional trusted host-key file (including [host]:port).

    We also disable key/agent auth to avoid surprises and set explicit timeouts.
    """
    client = paramiko.SSHClient()
    try:
        if strict_host_key or known_hosts is not None:
            client.load_system_host_keys()
        if known_hosts is not None:
            client.load_host_keys(str(known_hosts))
        client.set_missing_host_key_policy(
            _RejectUnknownHostKey() if strict_host_key else paramiko.AutoAddPolicy())
        client.connect(
            hostname=host,
            port=port,
            username=username,
            password=password,
            look_for_keys=False,
            allow_agent=False,
            timeout=timeout,
            banner_timeout=timeout,
            auth_timeout=timeout,
        )
    except BaseException:
        client.close()
        raise
    return client


def ssh_exec(client: paramiko.SSHClient, cmd: str, timeout: int = 60) -> Tuple[str, str, int]:
    """
    Execute a command over SSH and return (stdout, stderr, exit_code).
    """
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    channel = stdout.channel
    out, err = bytearray(), bytearray()
    deadline = time.monotonic() + timeout
    try:
        # Drain both streams together: sequential read() can block when the
        # other stream fills the SSH receive window on a large export.
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"SSH command exceeded {timeout}s")
            received = False
            if channel.recv_ready():
                out.extend(channel.recv(65536))
                received = True
            if channel.recv_stderr_ready():
                err.extend(channel.recv_stderr(65536))
                received = True
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if not received:
                time.sleep(0.01)
        rc = channel.recv_exit_status()
        return out.decode("utf-8", errors="ignore"), err.decode("utf-8", errors="ignore"), rc
    finally:
        channel.close()
