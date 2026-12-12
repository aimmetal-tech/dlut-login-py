from collections import deque
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx

from dlut_login import Client, LoginError, Stage
from dlut_login.__main__ import PORTAL, login

LOGIN = "https://sso.dlut.edu.cn/cas/login"
SERVICE = "https://service.example/callback?app=1"
PASSWORD = """
<form id="loginForm" action="/cas/login">
  <input type="hidden" name="lt" value="LT-1">
  <input type="hidden" name="execution" value="e1">
  <input type="hidden" name="_eventId" value="submit">
</form>"""
SMS = """
<form id="loginForm" action="/cas/login">
  <img id="codeImage_mobile" src="code">
  <input name="PM1">
  <input type="hidden" name="RelayState" value="r">
  <input type="hidden" name="execution" value="e2">
  <input type="hidden" name="_eventId" value="submit">
</form>"""
DEVICE = """
<form id="loginForm" action="/cas/login">
  <input name="check_user_device">
  <input type="hidden" name="RelayState" value="r">
  <input type="hidden" name="execution" value="e3">
  <input type="hidden" name="_eventId" value="submit">
</form>"""


class ClientTests(TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "cookies.json"
        self.pending = Path(f"{self.path}.pending.json")

    def client(self, *responses):
        replies = deque(responses)

        def handle(request):
            self.assertTrue(replies, f"意外请求 {request.method} {request.url}")
            self.request = request
            return replies.popleft()

        return Client(self.path, transport=httpx.MockTransport(handle))

    def last_form(self):
        self.assertEqual(self.request.method, "POST")
        self.assertEqual(str(self.request.url), LOGIN)
        return parse_qs(self.request.content.decode())

    def test_authentication_and_resume(self):
        with self.client(
            httpx.Response(
                200, text=PASSWORD, headers={"Set-Cookie": "session=abc; Path=/"}
            ),
            httpx.Response(200, text=SMS),
        ) as client:
            self.assertIsNone(client.stage)
            self.assertEqual(client.start(SERVICE), Stage.CREDENTIALS)
            self.assertEqual(self.request.url.params["service"], SERVICE)
            self.assertEqual(client.submit_credentials(" A🙂 ", " secret "), Stage.SMS)
            self.assertIn("session=abc", self.request.headers["cookie"])
            form = self.last_form()
            self.assertEqual(form["ul"], ["3"])
            self.assertEqual(form["pl"], ["6"])
            self.assertEqual(form["sl"], ["0"])
            # Go strEnc("A🙂secretLT-1", "1", "2", "3")
            self.assertEqual(
                form["rsa"],
                ["BDF452F992D6163687A24CF2CB2AAF6DBCCAFDEB708D3B15FF175F03E46ADFCE"],
            )
            self.assertNotIn(b"secret", self.request.content)
            state = self.pending.read_text(encoding="utf-8")
            self.assertNotIn("rsa", state)
            self.assertNotIn(form["rsa"][0], state)
            self.assertNotIn("secret", state)

        image = b"\xff\xd8\xff\xd9"
        with self.client(
            httpx.Response(200, content=image),
            httpx.Response(
                200, headers={"Set-Cookie": "recheck_mobile_error_info=success"}
            ),
        ) as client:
            self.assertEqual(client.start(SERVICE), Stage.SMS)
            self.assertEqual(client.captcha(), image)
            self.assertEqual(self.request.url.path, "/cas/code")
            self.assertIn("session=abc", self.request.headers["cookie"])
            client.request_sms("image-code")
            self.assertEqual(self.request.url.path, "/cas/recheckcode")
            self.assertEqual(self.request.url.params["code"], "image-code")
            with self.assertRaises(LoginError):
                client.request_sms("image-code")

        with self.client(
            httpx.Response(200, text=SMS.replace("e2", "e2-new"))
        ) as client:
            with self.assertRaises(LoginError):
                client.request_sms("image-code")
            with self.assertRaises(LoginError):
                client.submit_sms("wrong")
            self.assertEqual(client.stage, Stage.SMS)
            self.assertEqual(self.last_form()["PM1"], ["wrong"])
            self.assertNotIn("wrong", self.pending.read_text(encoding="utf-8"))

        with self.client(httpx.Response(200, text=DEVICE)) as client:
            self.assertEqual(client.submit_sms("123456"), Stage.DEVICE)
            form = self.last_form()
            self.assertEqual(form["execution"], ["e2-new"])
            self.assertEqual(form["PM1"], ["123456"])

        callback = SERVICE + "&ticket=ST-test"
        with self.client(
            httpx.Response(
                302,
                headers={"Location": callback, "Set-Cookie": "CASTGC=saved; Path=/"},
            )
        ) as client:
            self.assertEqual(client.start(SERVICE), Stage.DEVICE)
            self.assertEqual(client.confirm_device(False), Stage.AUTHENTICATED)
            self.assertEqual(self.last_form()["check_user_device"], ["false"])
            self.assertEqual(client.callback_url, callback)
            self.assertFalse(self.pending.exists())

        with self.client(httpx.Response(302, headers={"Location": callback})) as client:
            self.assertEqual(client.start(SERVICE), Stage.AUTHENTICATED)
            self.assertEqual(self.request.method, "GET")
            self.assertIn("CASTGC=saved", self.request.headers["cookie"])

    def test_rejects_unknown_page_and_foreign_form(self):
        for body in (
            "<p>unknown</p>",
            PASSWORD.replace("/cas/login", "//other.example/login"),
            PASSWORD.replace("/cas/login", "https://user@sso.dlut.edu.cn/login"),
            PASSWORD.replace('name="lt"', 'name="other"'),
            SMS.replace('src="code"', 'src="//other.example/code"'),
            SMS.replace('src="code"', ""),
            DEVICE.replace("RelayState", "ignored"),
        ):
            with (
                self.subTest(body=body),
                self.client(httpx.Response(200, text=body)) as client,
            ):
                with self.assertRaises(LoginError):
                    client.start(SERVICE)
                self.assertIsNone(client.stage)

    def test_rejects_wrong_service_or_missing_ticket(self):
        for location in (
            "https://other.example/callback?app=1&ticket=ST",
            "https://service.example/callback?app=2&ticket=ST",
            SERVICE,
        ):
            with (
                self.subTest(location=location),
                self.client(
                    httpx.Response(302, headers={"Location": location})
                ) as client,
            ):
                with self.assertRaises(LoginError):
                    client.start(SERVICE)
                self.assertEqual(client.callback_url, "")

    def test_same_origin_callback_is_only_visited_explicitly(self):
        service = "https://sso.dlut.edu.cn/callback?app=1"
        with self.client(
            httpx.Response(302, headers={"Location": "/cas/step"}),
            httpx.Response(302, headers={"Location": "/callback?app=1&ticket=ST-once"}),
            httpx.Response(200, text="business response"),
        ) as client:
            self.assertEqual(client.start(service), Stage.AUTHENTICATED)
            self.assertEqual(self.request.url.path, "/cas/step")
            self.assertEqual(client.callback_url, service + "&ticket=ST-once")
            response = client.http_client.get(client.callback_url)
            self.assertEqual(response.text, "business response")
            client.reset()
            self.assertIsNone(client.stage)
            self.assertEqual(client.callback_url, "")

    def test_resumed_sms_keeps_same_origin_callback(self):
        service = "https://sso.dlut.edu.cn/callback"
        with self.client(httpx.Response(200, text=SMS)) as client:
            self.assertEqual(client.start(service), Stage.SMS)
        with self.client(
            httpx.Response(302, headers={"Location": "/callback?ticket=ST"})
        ) as client:
            self.assertEqual(client.submit_sms("123456"), Stage.AUTHENTICATED)
            self.assertEqual(client.callback_url, service + "?ticket=ST")

    def test_reset_discards_pending_authentication_and_preserves_cookies(self):
        other = "https://next.example/callback"
        with self.client(
            httpx.Response(
                200, text=SMS, headers={"Set-Cookie": "session=abc; Path=/"}
            ),
            httpx.Response(410),
        ) as client:
            self.assertEqual(client.start(SERVICE), Stage.SMS)
            with self.assertRaises(LoginError):
                client.submit_sms("123456")
            self.assertEqual(client.stage, Stage.SMS)
        with self.client() as client:
            with self.assertRaises(LoginError):
                client.start(other)
            client.reset()
            self.assertIsNone(client.stage)
            self.assertFalse(self.pending.exists())
        with self.client(httpx.Response(200, text=PASSWORD)) as client:
            self.assertEqual(client.start(other), Stage.CREDENTIALS)
            self.assertIn("session=abc", self.request.headers["cookie"])

    def test_reset_keeps_state_if_pending_file_cannot_be_removed(self):
        with self.client(httpx.Response(200, text=SMS)) as client:
            client.start(SERVICE)
            self.pending.unlink()
            self.pending.mkdir()
            with self.assertRaises(OSError):
                client.reset()
            self.assertEqual(client.stage, Stage.SMS)

    def test_rejects_invalid_service_and_out_of_order_steps_without_requests(self):
        with self.client() as client:
            for service in ("relative", "ftp://example.org", SERVICE + "&ticket=old"):
                with self.assertRaises(LoginError):
                    client.start(service)
            for method, args in (
                (client.submit_credentials, ("user", "pass")),
                (client.captcha, ()),
                (client.request_sms, ("code",)),
                (client.submit_sms, ("123456",)),
                (client.confirm_device, (True,)),
            ):
                with self.assertRaises(LoginError):
                    method(*args)

    def test_renewed_form_after_failed_password_and_expired_sms(self):
        with self.client(
            httpx.Response(200, text=PASSWORD),
            httpx.Response(200, text=PASSWORD.replace("e1", "fresh")),
            httpx.Response(200, text=SMS),
            httpx.Response(200, text=PASSWORD),
        ) as client:
            client.start(SERVICE)
            with self.assertRaises(LoginError):
                client.submit_credentials("user", " ")
            with self.assertRaisesRegex(LoginError, "认证未通过"):
                client.submit_credentials("user", "bad")
            self.assertEqual(client.submit_credentials("user", "pass"), Stage.SMS)
            self.assertEqual(self.last_form()["execution"], ["fresh"])
            with self.assertRaisesRegex(LoginError, "失效"):
                client.submit_sms("123456")
            self.assertEqual(client.stage, Stage.CREDENTIALS)
            self.assertFalse(self.pending.exists())

    def test_captcha_and_sms_errors(self):
        errors = {
            "img_code_error": "图形验证码错误",
            "error1": "频繁",
            "error2": "上限",
            "user_not_exist": "未绑定",
            "unknown": "未知",
        }
        with self.client(
            httpx.Response(200, text=SMS),
            httpx.Response(200, content=b"html"),
            httpx.Response(200, content=b"\xff\xd8\xff" + bytes(2 << 20)),
            *(
                httpx.Response(
                    200, headers={"Set-Cookie": f"recheck_mobile_error_info={code}"}
                )
                for code in errors
            ),
        ) as client:
            client.start(SERVICE)
            with self.assertRaisesRegex(LoginError, "JPEG"):
                client.captcha()
            with self.assertRaisesRegex(LoginError, "2 MiB"):
                client.captcha()
            for method in (client.request_sms, client.submit_sms):
                with self.assertRaisesRegex(LoginError, "不能为空"):
                    method(" ")
            for message in errors.values():
                with self.assertRaisesRegex(LoginError, message):
                    client.request_sms("code")

    def test_memory_session_and_callback_query_parameters(self):
        service = SERVICE + "&app=2&blank="
        locations = iter(
            (
                service.replace("app=2", "app=3") + "&ticket=ST",
                service + "&ticket=ST",
            )
        )
        transport = httpx.MockTransport(
            lambda request: httpx.Response(302, headers={"Location": next(locations)})
        )
        with Client(transport=transport) as client:
            with self.assertRaises(LoginError):
                client.start(service)
            self.assertEqual(client.start(service), Stage.AUTHENTICATED)
            client.save()
            client.reset()
            self.assertIsNone(client.stage)

    def test_portal_command_uses_one_callback_and_saves_business_cookie(self):
        with (
            self.client(
                httpx.Response(200, text=PASSWORD),
                httpx.Response(200, text=SMS),
                httpx.Response(200, content=b"\xff\xd8\xff\xd9"),
                httpx.Response(
                    200, headers={"Set-Cookie": "recheck_mobile_error_info=success"}
                ),
                httpx.Response(200, text=DEVICE),
                httpx.Response(302, headers={"Location": PORTAL + "?ticket=ST"}),
                httpx.Response(200, headers={"Set-Cookie": "portal=ok; Path=/"}),
            ) as client,
            patch("builtins.input", side_effect=["user", "", "image-code", "123456"]),
            patch("dlut_login.__main__.getpass", return_value="pass"),
            patch("builtins.print"),
        ):
            login(client)
            self.assertEqual(self.request.url, PORTAL + "?ticket=ST")
        with self.client() as restored:
            self.assertEqual(restored.http_client.cookies["portal"], "ok")
