from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from html.parser import HTMLParser

import httpx

LOGIN_URL = httpx.URL("https://sso.dlut.edu.cn/cas/login")
_VERIFICATION_FIELDS = ("RelayState", "execution", "_eventId")


class LoginError(Exception):
    """认证阶段、CAS 响应或本地会话无效。"""


class Stage(StrEnum):
    CREDENTIALS = "credentials"
    SMS = "sms"
    DEVICE = "device"
    AUTHENTICATED = "authenticated"


def service_url(raw: str) -> httpx.URL:
    try:
        url = httpx.URL(raw)
    except httpx.InvalidURL as exc:
        raise LoginError("无效的 service 地址") from exc
    if url.scheme not in ("http", "https") or not url.host or url.userinfo:
        raise LoginError("无效的 service 地址")
    if "ticket" in url.params:
        raise LoginError("service 不应包含 ticket")
    return url


def is_cas(url: httpx.URL) -> bool:
    return (
        url.scheme == LOGIN_URL.scheme
        and url.netloc == LOGIN_URL.netloc
        and not url.userinfo
    )


def _cas_url(raw: str, base: httpx.URL | None = None) -> httpx.URL:
    try:
        url = base.join(raw) if base else httpx.URL(raw)
    except httpx.InvalidURL as exc:
        raise LoginError("无效的认证地址") from exc
    if not is_cas(url):
        raise LoginError("认证地址不属于 CAS 服务器")
    return url


def _required(fields: dict, keys: tuple[str, ...]) -> dict[str, str]:
    for key in keys:
        if not isinstance(fields.get(key), str) or not fields[key]:
            raise LoginError(f"认证表单缺少 {key}")
    return {key: fields[key] for key in keys}


@dataclass
class Flow:
    stage: Stage
    service: str
    action: httpx.URL = LOGIN_URL
    fields: dict[str, str] = field(default_factory=dict)
    captcha_url: httpx.URL | None = None
    sms_sent_at: datetime | None = None
    callback_url: str = ""

    def pending_data(self) -> dict:
        data = {
            "stage": self.stage,
            "service": self.service,
            "action": str(self.action),
            "fields": {key: [value] for key, value in self.fields.items()},
        }
        if self.captcha_url:
            data["captcha_url"] = str(self.captcha_url)
        if self.sms_sent_at:
            data["sms_sent_at"] = self.sms_sent_at.isoformat()
        return data

    @classmethod
    def restore(cls, data: dict) -> "Flow":
        try:
            stage = Stage(data["stage"])
            if stage not in (Stage.SMS, Stage.DEVICE):
                raise LoginError("认证状态阶段无效")
            service_url(data["service"])
            fields = {
                key: values[0]
                for key, values in data["fields"].items()
                if isinstance(values, list) and values
            }
            flow = cls(
                stage,
                data["service"],
                _cas_url(data["action"]),
                _required(fields, _VERIFICATION_FIELDS),
            )
            if stage == Stage.SMS:
                flow.captcha_url = _cas_url(data["captcha_url"])
            if data.get("sms_sent_at"):
                sent = datetime.fromisoformat(data["sms_sent_at"])
                if sent.tzinfo is None:
                    raise LoginError("短信发送时间缺少时区")
                if sent.year > 1:  # Go 的 time.Time 零值表示尚未发送。
                    flow.sms_sent_at = sent.astimezone(UTC)
            return flow
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise LoginError("认证状态格式无效") from exc


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None
        self.in_form = False
        self.inputs = set()
        self.hidden = {}
        self.captcha = ""

    def handle_starttag(self, tag, attrs):
        attrs = {name: value or "" for name, value in attrs}
        if tag == "form" and attrs.get("id") == "loginForm":
            self.in_form = True
            self.action = attrs.get("action", "")
        elif tag == "img" and attrs.get("id") == "codeImage_mobile":
            self.captcha = attrs.get("src", "")
        elif self.in_form and tag == "input" and (name := attrs.get("name")):
            self.inputs.add(name)
            if attrs.get("type", "").lower() == "hidden":
                self.hidden[name] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.in_form = False

    def parse(self, response: httpx.Response, service: str) -> Flow:
        self.feed(response.text)
        self.close()
        if self.action is None:
            raise LoginError("未识别的认证页面")
        action = _cas_url(self.action, response.url)
        if "check_user_device" in self.inputs or "PM1" in self.inputs:
            fields = _required(self.hidden, _VERIFICATION_FIELDS)
            if "check_user_device" in self.inputs:
                return Flow(Stage.DEVICE, service, action, fields)
            if not self.captcha:
                raise LoginError("二次认证页面缺少图形验证码")
            image = _cas_url(self.captcha, response.url)
            return Flow(Stage.SMS, service, action, fields, image)
        _required(self.hidden, ("lt", "execution", "_eventId"))
        return Flow(Stage.CREDENTIALS, service, action, self.hidden)


def authenticated(response: httpx.Response, service: str) -> Flow:
    if response.next_request is None:
        raise LoginError("认证跳转地址无效")
    url = response.next_request.url
    expected = service_url(service)
    if (
        url.scheme != expected.scheme
        or url.netloc != expected.netloc
        or url.userinfo
        or url.path != expected.path
        or not url.params.get("ticket")
    ):
        raise LoginError("认证跳转不匹配指定 service 或缺少票据")
    for key in expected.params:
        if url.params.get_list(key) != expected.params.get_list(key):
            raise LoginError("认证回跳参数不匹配")
    return Flow(Stage.AUTHENTICATED, service, callback_url=str(url))
