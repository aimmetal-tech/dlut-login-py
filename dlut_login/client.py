from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from ._cache import load_cookies, read_json, save_cookies, write_json
from ._des import str_enc
from ._flow import (
    LOGIN_URL,
    Flow,
    LoginError,
    LoginForm,
    Stage,
    authenticated,
    is_cas,
    service_url,
)

_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"
)
_SMS_ERRORS = {
    "img_code_error": "图形验证码错误",
    "error1": "短信获取过于频繁",
    "error2": "已达到当日短信发送上限",
    "user_not_exist": "账号未绑定手机号",
}


class Client:
    """一个顺序调用的 CAS 会话。业务请求通过 http_client 共享 Cookie。"""

    def __init__(
        self,
        cookie_file: str | Path | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ):
        self._cookie_file = Path(cookie_file) if cookie_file else None
        self._pending = Path(f"{cookie_file}.pending.json") if cookie_file else None
        self._flow = None
        if self._pending and self._pending.exists():
            self._flow = Flow.restore(read_json(self._pending))
        self.http_client = httpx.Client(
            cookies=load_cookies(self._cookie_file),
            timeout=15,
            follow_redirects=True,
            max_redirects=10,
            transport=transport,
            event_hooks={"request": [self._apply_cookie_policy]},
        )

    def _apply_cookie_policy(self, request: httpx.Request) -> None:
        # HTTPX 构造请求时会复制 Cookie，但不会复制 Jar 的 host-only 策略。
        if "cookie" in request.headers:
            del request.headers["cookie"]
            self.http_client.cookies.set_cookie_header(request)

    def __enter__(self):
        self.http_client.__enter__()
        return self

    def __exit__(self, *exc):
        self.http_client.__exit__(*exc)

    def close(self) -> None:
        self.http_client.close()

    @property
    def stage(self) -> Stage | None:
        return self._flow.stage if self._flow else None

    @property
    def callback_url(self) -> str:
        return self._flow.callback_url if self._flow else ""

    def save(self) -> None:
        """访问业务系统后，显式保存它新设置的 Cookie。"""
        if self._cookie_file:
            save_cookies(self._cookie_file, self.http_client.cookies.jar)
            self._save_pending()

    def _save_pending(self) -> None:
        if self._pending:
            if self.stage in (Stage.SMS, Stage.DEVICE):
                write_json(self._pending, self._flow.pending_data())
            else:
                self._pending.unlink(missing_ok=True)

    def reset(self) -> None:
        """放弃当前认证，保留已有 Cookie。"""
        if self._pending:
            self._pending.unlink(missing_ok=True)
        self._flow = None

    def _require(self, stage: Stage) -> Flow:
        if self.stage != stage:
            raise LoginError(f"当前不处于 {stage.value} 阶段")
        return self._flow

    @contextmanager
    def _request(
        self,
        url: httpx.URL,
        *,
        fields: dict[str, str] | None = None,
        referer: httpx.URL | None = None,
    ) -> Iterator[httpx.Response]:
        headers = {"User-Agent": _USER_AGENT}
        if referer:
            headers["Referer"] = str(referer)
        request = self.http_client.build_request(
            "POST" if fields is not None else "GET", url, data=fields, headers=headers
        )
        for _ in range(10):
            response = self.http_client.send(
                request, follow_redirects=False, stream=True
            )
            try:
                follow = response.next_request
                # 同源的业务系统也可能是回跳目标，票据必须留给调用方。
                if follow and is_cas(follow.url) and "ticket" not in follow.url.params:
                    request = follow
                    continue
                if self._cookie_file:
                    save_cookies(self._cookie_file, self.http_client.cookies.jar)
                yield response
                return
            finally:
                response.close()
        raise LoginError("认证重定向次数过多")

    def _accept(self, response: httpx.Response, service: str) -> Stage:
        if response.is_redirect:
            flow = authenticated(response, service)
        elif response.is_success:
            response.read()
            flow = LoginForm().parse(response, service)
            if self._flow and flow.stage in (Stage.SMS, Stage.DEVICE):
                flow.sms_sent_at = self._flow.sms_sent_at
        else:
            raise LoginError(f"认证请求失败，HTTP {response.status_code}")
        self._flow = flow
        self._save_pending()
        return flow.stage

    def start(self, service: str) -> Stage:
        """使用已保存的会话开始登录，或继续相同 service 的二次认证。"""
        if self.stage in (Stage.SMS, Stage.DEVICE):
            if self._flow.service != service:
                raise LoginError("未完成的认证属于其他 service")
            return self.stage
        service_url(service)
        with self._request(LOGIN_URL.copy_set_param("service", service)) as response:
            return self._accept(response, service)

    def _submit(self, flow: Flow, **values: str) -> Stage:
        with self._request(
            flow.action, fields=flow.fields | values, referer=flow.action
        ) as response:
            return self._accept(response, flow.service)

    def submit_credentials(self, username: str, password: str) -> Stage:
        flow = self._require(Stage.CREDENTIALS)
        username, password = username.strip(), password.strip()
        if not username or not password:
            raise LoginError("账号和密码不能为空")
        stage = self._submit(
            flow,
            rsa=str_enc(username + password + flow.fields["lt"], "1", "2", "3"),
            ul=str(len(username.encode("utf-16-be")) // 2),
            pl=str(len(password.encode("utf-16-be")) // 2),
            sl="0",
        )
        if stage == Stage.CREDENTIALS:
            raise LoginError("账号密码认证未通过")
        return stage

    def captcha(self) -> bytes:
        """获取供用户识别的图形验证码 JPEG。"""
        flow = self._require(Stage.SMS)
        with self._request(flow.captcha_url, referer=flow.action) as response:
            if response.status_code != 200:
                raise LoginError(f"获取图形验证码失败，HTTP {response.status_code}")
            data = bytearray()
            for chunk in response.iter_bytes():
                if len(data) + len(chunk) > 2 << 20:
                    raise LoginError("图形验证码超过 2 MiB")
                data.extend(chunk)
        if not data.startswith(b"\xff\xd8\xff"):
            raise LoginError("图形验证码不是 JPEG 图片")
        return bytes(data)

    def request_sms(self, code: str) -> None:
        flow = self._require(Stage.SMS)
        if flow.sms_sent_at and datetime.now(UTC) - flow.sms_sent_at < timedelta(
            minutes=1
        ):
            raise LoginError("短信已发送，请稍候再试")
        if not code.strip():
            raise LoginError("图形验证码不能为空")
        url = flow.action.join("recheckcode").copy_set_param("code", code.strip())
        with self._request(url, referer=flow.action) as response:
            if response.status_code != 200:
                raise LoginError(f"发送短信失败，HTTP {response.status_code}")
            status = response.cookies.get("recheck_mobile_error_info")
        if status != "success":
            raise LoginError(_SMS_ERRORS.get(status, "发送短信失败，未知状态"))
        flow.sms_sent_at = datetime.now(UTC)
        self._save_pending()

    def submit_sms(self, code: str) -> Stage:
        flow = self._require(Stage.SMS)
        if not code.strip():
            raise LoginError("短信验证码不能为空")
        stage = self._submit(flow, PM1=code.strip())
        if stage == Stage.SMS:
            raise LoginError("短信验证码未通过")
        if stage == Stage.CREDENTIALS:
            raise LoginError("认证会话已失效，请重新登录")
        return stage

    def confirm_device(self, trust: bool = False) -> Stage:
        flow = self._require(Stage.DEVICE)
        stage = self._submit(flow, check_user_device="true" if trust else "false")
        if stage != Stage.AUTHENTICATED:
            raise LoginError("设备确认后仍需完成认证")
        return stage
