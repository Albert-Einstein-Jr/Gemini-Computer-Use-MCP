# Local Agent Fused MCP Server（CLI 优先 + 控件树 + 视觉回退）

专为**网页端 Gemini（通过内网穿透 Streamable HTTP 或浏览器桥接）**设计的本地融合版 Windows MCP Server，复刻类似 Antigravity 的三层能力体系：

1. **第一层（核心默认，解决 ~85% 任务，零视觉）**：类 Antigravity 的文件、CLI 与后台进程管理工具
   - `run_powershell`：强制 UTF-8 输出（解决中文乱码）、超时自动清理整棵进程树、高危命令拦截与审计日志
   - `start_background_process` / `get_background_process_output` / `stop_background_process` / `list_background_processes`：管理常驻开发服务（如 `vite`、`uvicorn`、`tsc --watch`），支持环形日志缓冲实时读取、按进程树彻底终止，并随 MCP Server 退出自动清理
   - `read_file` / `write_file` / `edit_file` / `list_directory` / `grep_search`：精确行号读取与代码片段替换（自动兼容 Windows `CRLF`/`LF` 与无 BOM UTF-8），避免让模型拼命令行改文件
   - `get_environment_info` / `set_working_directory`
2. **第二层（桌面 GUI 控制，解决 ~10% 任务，零视觉）**：Windows UI Automation 无障碍控件树
   - `list_windows`：列出所有可见桌面窗口句柄、标题、进程与坐标
   - `inspect_ui_tree`：将目标窗口的按钮、输入框、列表项导出为纯文本树（0 视觉 Token）
   - `ui_interact`：支持按控件名/ID 直接触发点击或输入完整中文（`click_control`、`set_text`，支持 `left`/`right`/`middle`/`double`）、发送快捷键（`hotkey`）、激活窗口（`activate_window`）、滚轮（`scroll`）、悬停（`hover`）、平滑拖拽（`drag`）以及等待异步控件出现（`wait_for_control`）
3. **第三层（视觉兜底，仅最后 ~5% 场景）**：高分屏校准 + 压缩截图 + 本地图片读取 + `0~1000` 归一化坐标
   - `screenshot_fallback`：提示词层面严格压制截屏冲动，仅在自绘 Canvas/游戏/图片界面或空控件树时触发；自动启用 Windows Per-Monitor DPI v2 校准，长边缩放至 `1366px` JPEG 降低延迟，默认以 `return_mode="resource"`（`EmbeddedResource` Blob，兼容网页端 Gemini，也支持 `resource_only`/`image`/`image_only`/`data_uri`）返回且不覆盖用户剪贴板（`copy_to_clipboard=False`），保存本地后可通过 `ui_interact(action="click_norm", norm_x=..., norm_y=...)` 精准还原点击位置。
   - `read_image`：在允许目录内安全读取本地图片（PNG/JPEG/WEBP/BMP/GIF），支持自动缩放、格式转换（`auto`/`jpeg`/`png`/`webp`）、可选复制剪贴板，默认以 `return_mode="resource"` 返回（兼容网页端 Gemini），同时支持 `resource_only` / `image` / `image_only` / `data_uri` 以适配不同客户端连接器。

---

## 1. 环境初始化与启停服务

### 首次克隆安装（Windows + Python 3.11+）

```powershell
git clone <YOUR_REPO_URL> local-agent-mcp
cd local-agent-mcp
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
Copy-Item .env.example .env   # 可选：按需编辑 MCP_ALLOWED_ROOTS / MCP_PUBLIC_URL
```

### 启动与停止本地 MCP 服务

在 VS Code 终端或 PowerShell 中执行（**默认后台守护运行，打印接入地址后立即释放终端，不会阻塞命令行**）：

```powershell
.\start_http.ps1          # 后台无阻塞启动（默认监听 127.0.0.1:18765）
.\start_http.ps1 -Restart # 重启后台服务
.\stop_http.ps1           # 停止后台服务
Get-Content .\server.log -Wait -Tail 50 # 实时追踪请求日志（前台/后台启动都会写入 server.log）
```

（若你希望在前台占用终端实时看日志，可执行 `.\start_http.ps1 -Foreground` 或双击 `start_http.bat`。）

首次启动会自动在 `.env` 中生成一个 256 位随机密钥 `MCP_AUTH_TOKEN`。出于防日志泄露考虑，启动横幅默认仅显示脱敏密钥（如 `abcd****wxyz`），请在本地 `.env` 查看完整密钥（仅在前台交互终端显式传入 `--show-token` 时才会输出完整密钥）。默认仅监听本机 `127.0.0.1:18765`（避开百度输入法等软件占用的 `8765` 端口）。

---

## 2. 配置内网穿透（HTTPS 外网接口）

网页端要求公网 **HTTPS** 接口（协议为 MCP **Streamable HTTP**），把你的穿透客户端转发到本机 `http://127.0.0.1:18765` 即可：

* **Cloudflare Tunnel（临时测试或固定域名）**：
  ```powershell
  cloudflared tunnel --url http://127.0.0.1:18765
  ```
* **frp (`frpc.toml` 示例)**：
  将公网 HTTPS 反向代理（Nginx/Caddy 开启 HTTPS 并支持长连接/SSE 流式响应 `proxy_buffering off;`）转发至 frp 映射的本地 `127.0.0.1:18765`。
* **ngrok**：
  ```powershell
  ngrok http 18765
  ```

隧道打通后，可先在浏览器访问 `https://你的穿透域名/health`，返回 `{"status": "ok", "service": "local-agent-mcp"}` 即代表穿透成功。

---

## 3. 接入网页端 Gemini（原生标准 OAuth 2.1 授权）

网页端 Gemini 强制要求远程 MCP Server 支持标准 **OAuth 2.1 + PKCE（RFC 9728 / RFC 8414 / RFC 7591 动态客户端注册）**，服务端已完整内置整套 OAuth 2.1 授权中心：

1. **在 Gemini 网页端填入 MCP 地址**：
   ```text
   https://你的穿透域名/mcp
   ```
2. **关于 Client ID / Client Secret**：
   * 如果界面支持自动发现与动态注册（默认）：无需手动填写，Gemini 会自动读取 `/.well-known/oauth-protected-resource/mcp` 与 `/.well-known/oauth-authorization-server` 并调用 `/register` 完成注册。
   * 如果界面要求手动填写静态凭据：
     * **Client ID**：`gemini-web`
     * **Client Secret**：填 `.env` 中的 `MCP_AUTH_TOKEN`
3. **浏览器弹窗确认授权**：
   * 点击连接后会自动弹出你本地服务渲染的 **Authorize Local Agent MCP** 授权确认页。
   * 输入 `.env`（或启动终端打印）的 `MCP_AUTH_TOKEN`，点击 **Approve & Connect**，即完成标准 OAuth 2.1 握手（Token 会持久化保存在本地 `.oauth_state.json`，重启服务无需重复登录）。
4. **注意（FRP Host 改写）**：
   * 服务端默认从穿透请求的 `X-Forwarded-Host` / `Host` 自动识别你的公网域名。如果你的穿透面板开启了“强制将 Host 请求头改写为 `127.0.0.1`”，请在 `.env` 中显式填写 `MCP_PUBLIC_URL=https://你的穿透域名` 后执行 `.\start_http.ps1 -Restart`。

> 若在其他支持静态 Token 的命令行客户端使用，默认支持 `Authorization: Bearer <MCP_AUTH_TOKEN>` 或 `X-API-Key` 请求头；传统的 URL/Query 传参模式（`/<TOKEN>/mcp`、`?token=<TOKEN>`）默认关闭，如确需兼容可在 `.env` 设置 `MCP_ALLOW_URL_TOKEN=true`。

> 若你也想在本地客户端（如 Antigravity 的 `mcp_config.json` 或 MCP SuperAssistant 本地代理）以 `stdio` 方式挂载，可使用：
> `<你的仓库路径>/.venv/Scripts/python.exe` 参数 `["<你的仓库路径>/server.py", "--transport", "stdio"]`。

---

## 4. 安全建议与配置项（公网穿透必读）

* **切勿加 `--no-auth` 暴露到公网**，妥善保管 `.env` 中的 `MCP_AUTH_TOKEN`（随时清空改为 `AUTO` 重启即可轮换新密钥）；服务自身敏感文件（`.env`、`.oauth_state.json`、`server*.log`）已在代码层硬编码隔离，禁止通过文件/搜索/命令行工具读取。
* **强烈建议配置 `MCP_ALLOWED_ROOTS`**（例如 `MCP_ALLOWED_ROOTS=E:\Project`）以限制文件工具可访问范围；未配置时启动日志会输出 `[WARNING]`。
* **建议固定 `MCP_PUBLIC_URL=https://你的穿透域名`**，防止未固定域名时被反向代理或恶意请求伪造 `Host` / `X-Forwarded-Host`。
* **OAuth 2.1 安全边界**：
  * 回调域名默认受 `MCP_ALLOWED_REDIRECT_HOSTS` 白名单保护（内置 Google/Gemini OAuth 回调域及本机回环，支持精确匹配与 `.google.com` 类前缀点后缀匹配）；
  * 授权同意页已内置 CSRF 校验与单会话最多 5 次输错即刻作废机制；DCR 客户端注册设有上限与自动淘汰策略；
  * `gemini-public` 无密钥客户端默认关闭（需通过 `MCP_ENABLE_PUBLIC_CLIENT=true` 显式开启）；可通过 `MCP_CORS_ORIGINS` 收紧 CORS 允许源。
* **PowerShell 审计与策略**：所有 `run_powershell` 调用均记录审计摘要至 `server.log`，并拦截 `-EncodedCommand`/`iex`/系统目录删除与凭据读取；可通过 `MCP_POWERSHELL_MODE` 切换 `standard` / `restricted` / `disabled`。
* 当鼠标键盘自动化执行异常时，**将鼠标快速推到屏幕最左上角 `(0, 0)`** 即可触发 PyAutoGUI 硬件级紧急熔断。

### Windows UIPI 权限边界说明

* Windows 的用户界面特权隔离（UIPI）会阻止**普通用户权限**进程向**管理员权限窗口**（如任务管理器、管理员终端、部分安装器与系统设置）发送焦点切换或模拟键鼠输入。
* **日常请勿默认以管理员身份运行 MCP Server**（避免将远程工具调用面扩大为系统级提权权限）。
* `get_environment_info` 会返回当前服务的 `is_admin` 状态；当普通权限服务检测到目标窗口疑似提权或置前失败时，工具会在返回值中附带 `[UIPI Warning]` 诊断提示，提醒改由人工操作或仅在确需自动化提权软件且做好环境隔离时临时提权运行。

---

## 5. 代码结构与单元测试

```text
local-agent-mcp/
├── .env.example     # 配置模板（首次启动会自动生成 .env 与随机 MCP_AUTH_TOKEN）
├── .gitignore       # 自动忽略 .env、.oauth_state.json、日志、截图与 .venv
├── requirements.txt # Python 依赖清单
├── start_http.ps1   # 后台守护启动脚本（支持 -Restart / -Foreground）
├── start_http.bat   # 双击前台启动脚本
├── stop_http.ps1    # 安全停止脚本（按命令行校验 PID，防误杀）
├── config.py        # DPI 初始化、日志、.env 加载、运行时状态/锁、路径隔离与高危命令检测
├── auth.py          # OAuth 2.1 + PKCE + DCR Provider、同意页、隧道与访问日志中间件
├── tools_cli.py     # Tier 1：PowerShell、后台常驻进程管理、文件与流式搜索工具
├── tools_gui.py     # Tier 2/3：窗口枚举、UIA 控件树、UIPI 诊断、键鼠交互、截图与读图
├── server.py        # 精简入口、MCP 工具装配与优雅关闭
└── tests/
    └── test_core.py # 核心安全、编码、OAuth、GUI 边界与后台进程单元测试
```

运行回归测试（全程使用合成测试 Token，不触碰真实 `.env` / `.oauth_state.json`）：

```powershell
$env:MCP_AUTH_TOKEN="test-synthetic-token-1234567890abcdef"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
