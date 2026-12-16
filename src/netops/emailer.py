from __future__ import annotations
import smtplib
from pathlib import Path
from typing import Iterable
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
from email import policy

__all__ = ["send_email_with_attachment", "send_plain"]


def attachment_message(sender_email: str, recipient: str, subject: str, body: str,
                       file_path: Path) -> bytes:
    """Serialize exactly the message bytes submitted to SMTP, including base64."""
    msg = MIMEMultipart()
    msg["From"] = sender_email
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))
    part = MIMEApplication(Path(file_path).read_bytes(), Name=Path(file_path).name)
    part.add_header("Content-Disposition", "attachment", filename=Path(file_path).name)
    msg.attach(part)
    return msg.as_bytes(policy=policy.SMTP)

def send_plain(sender_email: str, sender_password: str, host: str, port: int,
               recipients: Iterable[str], subject: str, body: str) -> None:
    """Send a plain text email to a list of recipients."""
    recipients = list(recipients)
    if not recipients:
        return
    with smtplib.SMTP(host, port) as server:
        server.starttls()
        server.login(sender_email, sender_password)
        for rcpt in recipients:
            msg = MIMEText(body, "plain")
            msg["From"] = sender_email
            msg["To"] = rcpt
            msg["Subject"] = subject
            server.sendmail(sender_email, rcpt, msg.as_string())

def send_email_with_attachment(sender_email: str, sender_password: str, host: str, port: int,
                               recipients: Iterable[str], subject: str, body: str,
                               file_path: Path, *, max_message_bytes: int | None = None) -> None:
    """
    Send a plaintext message with a single attachment.

    NOTE: 'From' must be the sender email (not the password). This fixes a common bug.
    """
    recipients = list(recipients)
    if not recipients:
        return

    file_path = Path(file_path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Attachment missing: {file_path}")

    with smtplib.SMTP(host, port) as server:
        server.starttls()
        server.login(sender_email, sender_password)
        for rcpt in recipients:
            message = attachment_message(sender_email, rcpt, subject, body, file_path)
            if max_message_bytes is not None and len(message) > max_message_bytes:
                raise ValueError(f"Encoded email exceeds {max_message_bytes} bytes: {len(message)}")
            server.sendmail(sender_email, rcpt, message)
