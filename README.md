# DLUT CAS 登录客户端

大连理工大学统一身份认证的 Python SDK，参照 [Go 版](https://github.com/aimmetal-tech/dlut-login) 实现。支持已有会话登录、账号密码、人工图形验证码、短信验证和设备确认。需要 Python 3.11 或更高版本。

## 安装与门户登录

在项目根目录运行以下命令。

```sh
python -m pip install .
python -m dlut_login
```

交互命令使用 `https://portal.dlut.edu.cn/tp/index.html` 作为 service，在当前目录保存 `.session_cookies.json`。密码输入不回显。需要图形验证码时，打开终端显示的临时图片，输入验证码后图片会被清理。已有短信验证码时输入 `y` 可跳过发送。设备确认默认仅允许本次登录。

## 接入业务系统

把示例中的 `service` 替换为业务系统实际使用的 CAS 回跳地址，保留原查询参数，不带 `ticket`。

```python
from getpass import getpass
from pathlib import Path
from tempfile import TemporaryDirectory

from dlut_login import Client, Stage

service = "https://example.edu/cas/callback"
with Client(".session_cookies.json") as client:
    stage = client.start(service)
    while stage != Stage.AUTHENTICATED:
        if stage == Stage.CREDENTIALS:
            stage = client.submit_credentials(input("账号："), getpass("密码："))
        elif stage == Stage.SMS:
            code = input("已有短信验证码请直接输入，回车获取新短信：").strip()
            if not code:
                with TemporaryDirectory() as directory:
                    image = Path(directory) / "captcha.jpg"
                    image.write_bytes(client.captcha())
                    print(image)
                    client.request_sms(input("图形验证码："))
                code = input("短信验证码：")
            stage = client.submit_sms(code)
        elif stage == Stage.DEVICE:
            stage = client.confirm_device(trust=False)

    response = client.http_client.get(client.callback_url)
    client.save()
```

`Stage.AUTHENTICATED` 表示 CAS 已返回与 service 匹配的一次性票据。SDK 会停在回跳前，由调用方使用共享 Cookie 的 `client.http_client` 访问回跳地址，再根据业务系统自己的接口或页面确认登录状态。门户返回 HTTP 200 本身不足以证明登录成功。

## 会话与错误处理

- 单个 `Client` 按顺序调用。使用 `with` 或在结束时调用 `close()`。认证前 `client.stage` 为 `None`，未取得票据时 `client.callback_url` 为空字符串。
- `Client()` 或 `Client("")` 只在内存中保留会话。指定缓存路径后，CAS 请求自动保存 Cookie。业务请求更新 Cookie 后调用 `save()`。
- Cookie 和二次认证进度沿用 Go 版 JSON 格式。短信和设备确认阶段保存在缓存路径加 `.pending.json` 的文件中，不保存账号密码、加密凭据或验证码。请妥善保管这两个文件。
- 重启后对相同 service 调用 `start()` 可继续验证。短信发送成功后一分钟内不能重复请求。切换 service 或放弃验证时先调用 `reset()`，该方法保留 Cookie。交互命令中可输入 `r` 重置。
- 认证失败抛出 `LoginError`。提交密码或短信验证码被拒绝后，可根据 `client.stage` 使用服务端更新的表单重试。网络错误和文件错误分别通过 `httpx.HTTPError` 和 `OSError` 传递。

## 开发验证

测试使用模拟 HTTP 响应和临时目录，无需账号。安装项目和 Ruff 后运行以下命令。

```sh
python -m unittest discover -s tests -v
ruff check .
ruff format --check .
```
