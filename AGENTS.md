# Gemini PC Control — Project Context (AGENTS.md)

本文件是 `Gemini PC Control`（GitHub: `xianyu9n/gemini-pc-control`，默认分支 `master`）的唯一静态上下文事实源，供所有本地与云端 AI Coding Agent 共享。

## 1. 运行环境与服务入口

- **运行时与包管理**: Python `>=3.11,<3.12` + `uv`（虚拟环境位于 `.venv`，依赖配置见 `pyproject.toml`）。
- **本地控制面板与健康检查**（默认监听 `127.0.0.1:18766`）:
  - Web UI: `/ui`
  - Health Check: `/api/ping`
- **启动与热重载**:
  - `start.bat`: 启动桌面壳并开启 `--watch` 蓝绿热重载；保存 `src/` 下的代码会自动触发切流，通常无需手动重启。
  - `start_headless.bat`: 以无头后端模式（`--headless --watch`，不拉起 WebView2 窗口）后台启动，保留蓝绿热重载与 `/ui` 浏览器面板。
  - `stop.bat`: 干净停止服务与公网隧道（同时兼容桌面窗口与无头模式；仅在修改启动逻辑或依赖时使用）。
- **运行日志**:
  - 主日志: `logs/desktop.log`
  - 标准输出日志: `logs/desktop_stdio.log`

## 2. 模块边界（仅列一级职责，具体文件以实时检索为准）

- `src/main_desktop.py` / `src/main_server.py` / `src/hot_reload.py` / `src/config.py`: 桌面壳入口、核心服务端入口、蓝绿热重载切流与全局配置加载。
- `src/mcp_server/`: MCP Server 路由、工具注册与后台任务管理。
- `src/security/`: 权限门禁、双阶段审批、工作区租约（work lease）、路径沙箱、命令分类与守卫、操作摘要、审计与回滚。
- `src/codemode/`: 受限代码执行模式（校验器、Windows Job Object 隔离与 Runner）。
- `src/oauth/` / `src/tunnel/` / `src/desktop/`: OAuth 鉴权与存储、公网隧道（ngrok / tailscale）以及本地 Web UI 路由。
- `tests/` & `benchmarks/`: 单元测试套件（`pytest`）与安全/协议基准测试（`benchmarks/run.py`）。

## 3. 架构与安全红线（Invariants）

1. **零敏感信息泄露**: 严禁在源码、测试、提交记录或日志中硬编码审批 PIN 码、OAuth 密钥或 `.env` 中的敏感配置。
2. **权限与审批边界**: 修改 `src/security/`、审批确认流程或工作区租约时，必须同步评估越权风险，确保极高危操作始终受双阶段 PIN 保护。
3. **代码风格约束**: Ruff 启用 `E, F, I, B, S, ERA`（行宽 120，忽略 `E501`）；Mypy 启用 `pydantic.mypy` 并检查 `src/` 目录。

## 4. 质量门禁（对齐 `.github/workflows/ci.yml`）

每次代码改动后必须执行以下验证并汇报可观测结果：

```powershell
uv run ruff check src tests
uv run mypy
uv run pytest
```

若改动涉及安全门禁、路径沙箱或工具协议性能，补充运行基准回归：

```powershell
uv run pytest tests/test_benchmarks.py
uv run python -m benchmarks.run
```

## 5. 常见排查起点

- **服务异常 / 启动慢 / 切流失败**: 先看 `logs/desktop.log` 尾部报错，再核对 `src/hot_reload.py`。
- **安全策略 / 审批卡住**: 检查 `src/security/` 对应门禁与审批逻辑，对照 `tests/test_security.py` 与 `tests/test_leases_and_undo.py`。
- **Codemode 隔离或执行异常**: 检查 `src/codemode/` 与 `tests/test_codemode_runner.py`。

## 6. 文档防腐烂约定

当一次改动新增/重构了一级模块、变更了 CI 命令或调整了安全不变量时，必须在**同一次 Commit** 中同步更新本文件。动态任务、Bug 追踪与需求讨论统一放在 GitHub Issues，不写入本文件。
