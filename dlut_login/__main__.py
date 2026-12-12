import sys
from getpass import getpass
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from . import Client, LoginError, Stage

PORTAL = "https://portal.dlut.edu.cn/tp/index.html"


def login(client: Client) -> None:
    if client.stage in (Stage.SMS, Stage.DEVICE) and (
        input("存在未完成的认证，输入 r 重置，回车继续：").strip().lower() == "r"
    ):
        client.reset()
    stage = client.start(PORTAL)
    while stage != Stage.AUTHENTICATED:
        if stage == Stage.CREDENTIALS:
            stage = client.submit_credentials(input("账号："), getpass("密码："))
        elif stage == Stage.SMS:
            if input("已有短信验证码？输入 y 跳过发送：").strip().lower() != "y":
                with TemporaryDirectory(prefix="dlut-captcha-") as directory:
                    path = Path(directory) / "captcha.jpg"
                    path.write_bytes(client.captcha())
                    print(f"请打开图形验证码图片 {path}")
                    code = input("图形验证码：")
                client.request_sms(code)
                print("短信发送请求成功。")
            stage = client.submit_sms(input("短信验证码："))
        elif stage == Stage.DEVICE:
            print("确认本次登录，不信任设备。")
            stage = client.confirm_device(False)

    print("CAS 已返回票据，正在访问门户回跳地址。")
    response = client.http_client.get(client.callback_url)
    client.save()
    print(f"门户响应 HTTP {response.status_code}，仍需确认门户业务会话是否已登录。")


def main() -> int:
    try:
        with Client(".session_cookies.json") as client:
            login(client)
    except (EOFError, KeyboardInterrupt):
        print("\n已取消登录。", file=sys.stderr)
        return 1
    except (LoginError, OSError, httpx.HTTPError) as exc:
        print(f"登录测试失败：{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
