"""Standalone notifier tests; no HTTP requests are made."""
from __future__ import annotations

import io
import json
import os
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from netops.telegram import NoRedirect, send_notification, send_telegram


class TelegramTests(unittest.TestCase):
    def test_plain_text_payload_and_topic_use_existing_environment_contract(self):
        response = MagicMock()
        response.__enter__.return_value = io.BytesIO(b'{"ok":true}')
        with patch("netops.telegram.build_opener") as opener:
            opener.return_value.open.return_value = response
            send_telegram("123:synthetic", "456", "incident summary", thread_id="789")
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(json.loads(request.data), {"chat_id": "456", "text": "incident summary", "message_thread_id": 789})
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(opener.return_value.open.call_args.kwargs["timeout"], 30)

    def test_http_failure_does_not_echo_token_or_remote_error_body(self):
        error = HTTPError("https://api.telegram.org/bot123:synthetic/sendMessage", 403, "private response", None, None)
        try:
            with patch("netops.telegram.build_opener") as opener:
                opener.return_value.open.side_effect = error
                with self.assertRaises(RuntimeError) as raised:
                    send_telegram("123:synthetic", "456", "summary")
            self.assertIn("HTTP 403", str(raised.exception))
            self.assertNotIn("synthetic", str(raised.exception))
            self.assertNotIn("private response", str(raised.exception))
        finally:
            error.close()

    def test_unicode_limit_is_checked_before_network_and_redirects_are_refused(self):
        with patch("netops.telegram.build_opener") as opener, self.assertRaises(ValueError):
            send_telegram("123:synthetic", "456", "\U0001f600" * 2049)
        opener.assert_not_called()
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "redirect", {}, "https://example.invalid"))

    def test_runner_notification_wrapper_bounds_messages_and_uses_shared_env_names(self):
        with patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "123:synthetic", "TELEGRAM_CHAT_ID": "456", "TELEGRAM_MESSAGE_THREAD_ID": "789"}), \
             patch("netops.telegram.send_telegram") as send:
            send_notification("Summary", "\U0001f600" * 3000)
        self.assertEqual(send.call_args.args[:2], ("123:synthetic", "456"))
        self.assertLessEqual(len(send.call_args.args[2].encode("utf-16-le")) // 2, 4000)
        self.assertEqual(send.call_args.kwargs["thread_id"], "789")


if __name__ == "__main__":
    unittest.main()
