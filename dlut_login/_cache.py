import json
from datetime import UTC, datetime
from http.cookiejar import Cookie, CookieJar, DefaultCookiePolicy
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import time
from urllib.parse import urlsplit
from urllib.request import Request

from publicsuffixlist import PublicSuffixList

from ._flow import LoginError

_SUFFIXES = PublicSuffixList()
_SAME_SITE = {2: "Lax", 3: "Strict", 4: "None"}


class _CookiePolicy(DefaultCookiePolicy):
    def set_ok_domain(self, cookie, request):
        if cookie.domain_specified and _SUFFIXES.is_public(cookie.domain.lstrip(".")):
            return False
        return super().set_ok_domain(cookie, request)


def read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise LoginError(f"无法解析缓存文件 {path.name}") from exc


def write_json(path: Path, data) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".dlut-login-",
            delete=False,
        ) as file:
            temporary = Path(file.name)
            json.dump(data, file, ensure_ascii=False)
        temporary.replace(path)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def _restore_cookie(raw: dict, origin: str) -> Cookie:
    url = urlsplit(origin)
    if url.scheme not in ("https", "http") or not url.hostname:
        raise LoginError("Cookie 缓存包含无效地址")
    domain = raw.get("Domain", "")
    path = raw.get("Path", "")
    expires = None
    if age := raw.get("MaxAge"):
        expires = int(time()) + age if age > 0 else 0
    elif raw.get("Expires"):
        date = datetime.fromisoformat(raw["Expires"])
        if date.year > 1:
            expires = int(date.timestamp())
    rest = {}
    if raw.get("HttpOnly"):
        rest["HttpOnly"] = None
    if raw.get("SameSite") in _SAME_SITE:
        rest["SameSite"] = _SAME_SITE[raw["SameSite"]]
    name, value = raw["Name"], raw["Value"]
    if not name or not isinstance(name, str) or not isinstance(value, str):
        raise LoginError("Cookie 缓存包含无效条目")
    return Cookie(
        version=0,
        name=name,
        value=f'"{value}"' if raw.get("Quoted") else value,
        port=None,
        port_specified=False,
        domain="." + domain.lstrip(".") if domain else url.hostname,
        domain_specified=bool(domain),
        domain_initial_dot=domain.startswith("."),
        path=path if path.startswith("/") else url.path.rpartition("/")[0] or "/",
        path_specified=path.startswith("/"),
        secure=raw.get("Secure", False),
        expires=expires,
        discard=expires is None,
        comment=None,
        comment_url=None,
        rest=rest,
    )


def load_cookies(path: Path | None) -> CookieJar:
    policy = _CookiePolicy(strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain)
    jar = CookieJar(policy)
    if path is None or not path.exists():
        return jar
    updates = read_json(path)
    if updates is None:  # Go 会把空的 nil 切片编码为 null。
        return jar
    if not isinstance(updates, list):
        raise LoginError("Cookie 缓存格式无效")
    try:
        for update in updates:
            origin = update["url"]
            request = Request(origin)
            for raw in update["cookies"]:
                jar.set_cookie_if_ok(_restore_cookie(raw, origin), request)
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as exc:
        raise LoginError("Cookie 缓存格式无效") from exc
    jar.clear_expired_cookies()
    return jar


def save_cookies(path: Path, jar: CookieJar) -> None:
    jar.clear_expired_cookies()
    updates = []
    for cookie in jar:
        host = cookie.domain.lstrip(".")
        if not host:
            raise LoginError("无法持久化未指定域名的 Cookie")
        value = cookie.value or ""
        quoted = len(value) >= 2 and value.startswith('"') and value.endswith('"')
        raw = {
            "Name": cookie.name,
            "Value": value[1:-1] if quoted else value,
            "Quoted": quoted,
            "Domain": cookie.domain if cookie.domain_specified else "",
            "Path": cookie.path,
            "Secure": cookie.secure,
            "HttpOnly": cookie.has_nonstandard_attr("HttpOnly"),
        }
        if cookie.expires is not None:
            raw["Expires"] = datetime.fromtimestamp(cookie.expires, UTC).isoformat()
        same_site = cookie.get_nonstandard_attr("SameSite")
        if same_site:
            raw["SameSite"] = next(
                (k for k, v in _SAME_SITE.items() if v.lower() == same_site.lower()), 1
            )
        # 显式保存作用域，避免缓存业务回跳 URL 中的票据。
        updates.append({"url": f"https://{host}/", "cookies": [raw]})
    write_json(path, updates)
