"""Small Telegram sender; credentials and remote response bodies stay out of errors."""
from __future__ import annotations

import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    """Do not forward a bot token to another origin through a redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send_telegram(token, chat_id, text, *, thread_id=None):
    if not re.fullmatch(r"\d+:[A-Za-z0-9_-]+", token or "") or not chat_id:
        raise ValueError("Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID")
    if not text or len(text.encode("utf-16-le")) // 2 > 4096:
        raise ValueError("Telegram message must contain 1-4096 UTF-16 units")
    body = {"chat_id": chat_id, "text": text}
    if thread_id:
        body["message_thread_id"] = int(thread_id)
    request = Request(f"https://api.telegram.org/bot{token}/sendMessage",
                      data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with build_opener(NoRedirect()).open(request, timeout=30) as response:
            result = json.load(response)
        if not isinstance(result, dict) or not result.get("ok"):
            raise RuntimeError("Telegram rejected the message; check bot/chat access")
    except HTTPError as exc:
        raise RuntimeError(f"Telegram delivery failed: HTTP {exc.code}") from None
    except (URLError, OSError, ValueError):
        raise RuntimeError("Telegram delivery failed: connection/TLS or response error") from None


def send_notification(title: str, message: str) -> None:
    """Compatible interface/env names with the existing netops-runner notifier."""
    text = f"{title}\n{message}".strip()
    if len(text.encode("utf-16-le")) // 2 > 4000:
        text = text.encode("utf-16-le")[:7800].decode("utf-16-le", errors="ignore").rstrip() + "\n[Message shortened]"
    send_telegram(os.getenv("TELEGRAM_BOT_TOKEN", "").strip(), os.getenv("TELEGRAM_CHAT_ID", "").strip(),
                  text, thread_id=os.getenv("TELEGRAM_MESSAGE_THREAD_ID") or None)
