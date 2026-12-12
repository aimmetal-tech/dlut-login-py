# 项目结构

```text
.
|-- .gitignore
|-- AGENTS.md
|-- README.md
|-- pyproject.toml            # Python 包、版本与运行依赖
|-- dlut_login/
|   |-- __init__.py           # 导出 Client、Stage 和 LoginError
|   |-- __main__.py           # python -m dlut_login 交互式门户登录
|   |-- _cache.py             # Cookie 作用域、Go 版 JSON 缓存和原子写入
|   |-- _des.py               # CAS 登录页 strEnc 兼容加密
|   |-- _flow.py              # 表单解析、阶段恢复与回跳校验
|   `-- client.py             # 认证步骤、CAS 请求与业务 HTTP 会话
`-- tests/
    |-- test_cache.py         # Cookie 持久化、过期与缓存校验
    |-- test_client.py        # 离线认证流程与门户命令
    `-- test_des.py           # JavaScript 与 Go 加密向量
```

认证步骤顺序调用。CAS 只跟随站内中间跳转，带票据的业务回跳交给调用方。短信与设备确认阶段只保存必需的隐藏字段。不要提交真实 Cookie、认证进度或验证码。

在项目根目录使用 Python 3.11+。运行 `python -m pip install .` 安装项目，使用 `python -m pip wheel --no-deps --wheel-dir dist .` 构建 wheel。

离线验证使用 `python -m unittest discover -s tests -v`、`ruff check .` 和 `ruff format --check .`。测试只用模拟 HTTP 与临时文件。手动门户验证入口为 `python -m dlut_login`。
