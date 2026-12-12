import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import httpx

from dlut_login import Client, LoginError, Stage

CAS = "https://sso.dlut.edu.cn/cas/login"
PORTAL = "https://portal.dlut.edu.cn/"


class CacheTests(TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "cookies.json"
        self.headers = []

        def handle(request):
            return httpx.Response(200, headers=self.headers)

        self.transport = httpx.MockTransport(handle)

    def client(self):
        return Client(self.path, transport=self.transport)

    def test_scope_expiry_and_session_cookies_survive_save(self):
        with self.client() as client:
            self.headers = [
                ("Set-Cookie", "session=host; Path=/; HttpOnly"),
                ("Set-Cookie", "session=shared; Domain=.dlut.edu.cn; Path=/"),
                ("Set-Cookie", "session=secure; Path=/cas; Secure; Max-Age=600"),
                ("Set-Cookie", "old=expired; Max-Age=0"),
                ("Set-Cookie", "other=invalid; Domain=other.example"),
                ("Set-Cookie", "suffix=invalid; Domain=edu.cn"),
            ]
            client.http_client.get(CAS + "?ticket=ST-private")
            client.save()
        cache = self.path.read_text(encoding="utf-8")
        for private in ("ticket", "ST-private", "expired", "invalid"):
            self.assertNotIn(private, cache)
        self.headers = []
        with self.client() as client:
            for url, expected in (
                (CAS, "session=secure; session=host; session=shared"),
                (CAS.replace("https:", "http:"), "session=host; session=shared"),
                ("https://sso.dlut.edu.cn/other", "session=host; session=shared"),
                ("https://sub.sso.dlut.edu.cn/cas/login", "session=shared"),
                (PORTAL, "session=shared"),
                ("https://unrelated.edu.cn/", ""),
            ):
                with self.subTest(url=url):
                    request = client.http_client.get(url).request
                    self.assertEqual(request.headers.get("cookie", ""), expected)
            secure = next(c for c in client.http_client.cookies.jar if c.secure)
            self.assertIsNotNone(secure.expires)
            secure.expires = 1
            client.save()
        self.assertNotIn("secure", self.path.read_text(encoding="utf-8"))

    def test_overwrite_and_delete_across_subdomains(self):
        with self.client() as client:
            self.headers = [
                ("Set-Cookie", "sid=initial; Domain=.dlut.edu.cn; Path=/"),
                ("Set-Cookie", "sid=keep; Path=/cas"),
            ]
            client.http_client.get(CAS)
            self.headers = [("Set-Cookie", "sid=rotated; Domain=dlut.edu.cn; Path=/")]
            client.http_client.get(PORTAL)
            client.save()
        cache = self.path.read_text(encoding="utf-8")
        self.assertNotIn("initial", cache)
        self.assertIn("rotated", cache)
        with self.client() as client:
            self.headers = [
                ("Set-Cookie", "sid=gone; Domain=.dlut.edu.cn; Path=/; Max-Age=0")
            ]
            client.http_client.get(PORTAL)
            client.save()
        self.assertNotIn("rotated", self.path.read_text(encoding="utf-8"))
        with self.client() as client:
            self.assertEqual(dict(client.http_client.cookies), {"sid": "keep"})

    def test_go_legacy_cache_and_pending_verification(self):
        updates = [
            {"url": CAS, "cookies": [{"Name": "old", "Value": "removed"}]},
            {
                "url": CAS,
                "cookies": [
                    {"Name": "old", "Value": "", "MaxAge": -1},
                    {
                        "Name": "session",
                        "Value": "valid",
                        "Expires": "0001-01-01T00:00:00Z",
                    },
                ],
            },
        ]
        self.path.write_text(json.dumps(updates), encoding="utf-8")
        pending = Path(f"{self.path}.pending.json")
        state = {
            "stage": "sms",
            "action": CAS,
            "service": PORTAL,
            "captcha_url": "https://sso.dlut.edu.cn/cas/code",
            "fields": {"RelayState": ["r"], "execution": ["e"], "_eventId": ["submit"]},
            "sms_sent_at": (datetime.now(UTC) - timedelta(minutes=2)).isoformat(),
        }
        pending.write_text(json.dumps(state), encoding="utf-8")
        with self.client() as client:
            self.assertEqual(client.start(PORTAL), Stage.SMS)
            self.assertEqual(dict(client.http_client.cookies), {"session": "valid"})
            self.headers = [("Set-Cookie", "recheck_mobile_error_info=success")]
            client.request_sms("code")
        self.assertNotIn("removed", self.path.read_text(encoding="utf-8"))
        saved = json.loads(pending.read_text(encoding="utf-8"))
        self.assertEqual(saved["fields"], state["fields"])
        self.assertNotEqual(saved["sms_sent_at"], state["sms_sent_at"])

    def test_corrupt_cache_is_rejected(self):
        for data in (
            "invalid",
            "{}",
            '[{"url":"bad","cookies":[]}]',
            '[{"url":"https://example.org","cookies":[null]}]',
        ):
            with self.subTest(data=data):
                self.path.write_text(data, encoding="utf-8")
                with self.assertRaises(LoginError):
                    self.client()

    def test_invalid_pending_state_is_rejected(self):
        pending = Path(f"{self.path}.pending.json")
        state = {
            "stage": "sms",
            "action": CAS,
            "service": PORTAL,
            "captcha_url": CAS,
            "fields": {"RelayState": ["r"], "execution": ["e"], "_eventId": ["submit"]},
        }
        for change in (
            {"stage": "authenticated"},
            {"action": PORTAL},
            {"captcha_url": PORTAL},
            {"fields": {}},
            {"service": "invalid"},
            {"sms_sent_at": "yesterday"},
        ):
            with self.subTest(change=change):
                pending.write_text(json.dumps(state | change), encoding="utf-8")
                with self.assertRaises(LoginError):
                    self.client()
