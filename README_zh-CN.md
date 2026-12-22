# Tailscale+ Parsec Remote Control for Antigravity & DeepSeekHarness & Codex & Claude

[English](README.md) | 简体中文 | [安全与合规说明](SECURITY.md)

基于 **Tailscale + Parsec** 为主轴构建的跨平台远程集群与图形桌面控制引擎。零第三方 Python 依赖（100% 标准库实现，最低兼容至 Python `3.8`），原生提供面向 **Google Antigravity**、**DeepSeekHarness (DSH)**、**OpenAI Codex** 与 **Anthropic Claude** 的 **MCP (Model Context Protocol)**、**Skill** 与 **Python SDK** 接入口。

完整覆盖 **Windows 7 SP1、Windows 10、Windows 11、macOS、Linux** 五大系统的**被控主机端（Host）**与**操控端（Controller）**双向角色，同时插件化支持主流虚拟组网工具、8 款主流远程桌面软件，以及按需启用的四大可选附属包（**无显示器虚拟屏 VDD**、**Wake-on-LAN 跨网远程唤醒**、**双向剪贴板同步**、**HTTP/SSE 远程鉴权 MCP**）。

---

## 一、核心特性一览

1. **四大 AI 智能体平台一键接入（`ts-remote agent ...`）**
   - **Google Antigravity**：一键安装为支持免重启热加载的原生 Antigravity 插件包（`~/.gemini/config/plugins/ts-parsec-dsh/`，内含 `plugin.json`、`mcp_config.json` 与 `SKILL.md`），同时也支持全局 `~/.gemini/config/mcp_config.json`（本地 Stdio 与跨机 Streamable HTTP `/mcp`）。
   - **DeepSeekHarness (DSH)**：内置 `@deepseek-ai/dsh-mcp-client` 官方插件 YAML（支持本地 `stdio` 与跨网 `streamable-http` 双模式）及目录级 `.agents/mcp.json`。
   - **OpenAI Codex**：原生适配 `codex mcp add`、`~/.codex/config.toml`、`AGENTS.md` 以及 OpenAI/DeepSeek API Function-Calling Schema。
   - **Anthropic Claude**：原生适配 Claude Code（`claude mcp add` / `.mcp.json` / `CLAUDE.md`）、Claude Desktop（`claude_desktop_config.json`）及 Anthropic Messages SDK。
2. **多虚拟组网发现与链路诊断（Tailscale 为主）**
   - 默认主引擎 `tailscale`（实时识别 P2P `direct` 直连或 `relay:<region>` DERP 中继），扩展支持 `headscale`、`zerotier`（本地 CLI + Central REST API）、`netbird`、`easytier`、`wireguard`，或 `-P auto` 自动跨网聚合。
3. **多客户端远程图形界面操控（Parsec 为主）**
   - 默认主引擎 `parsec`，同时统一驱动 `moonlight`（配 Sunshine）、`rustdesk`（支持虚拟网 IP 直连）、`rdp`（`mstsc.exe` / `Windows App` / `xfreerdp`）、`vnc`（macOS 屏幕共享 / TightVNC / TigerVNC）、`anydesk`、`todesk`、`sunlogin`（向日葵）。
   - 内置 Windows 高分屏 `SetProcessDPIAware()` 防缩放偏移、多显示器左侧/上方副屏负坐标校准，以及面向多模态大模型的 `0.0..1.0` 窗口归一化坐标点击与拖拽。
4. **四大可选附属包（`ts_dsh_addons`，默认关闭，开发者按需选装启用）**
   - `vdd`：无显示器虚拟屏自动部署与卸载回滚（解决无头主机 Parsec `-15000` 报错，附带 RDP 断开后 `tscon` 恢复物理显卡控制台工具）。
   - `wol`：Wake-on-LAN 远程唤醒（支持同网段直发，以及**借道同局域网在线 Tailscale 跳板节点 SSH 异地中继唤醒**）。
   - `clipboard`：跨五平台显式按需双向剪贴板同步（Win7 PowerShell 2.0 `-Sta` 兼容，UTF-8 Base64 无乱码，无后台静默监听）。
   - `http-mcp`：安全加固版远程 MCP 服务（同时提供 `POST /mcp` Streamable HTTP 与 `GET /sse` + `POST /messages` 端点，强制 256-bit Bearer Token + Tailscale/回环地址绑定 + `Origin` 校验）。

---

## 二、安装部署

```bash
git clone https://github.com/see708737-ctrl/Tailscale-Parsec-Remote-Control-for-Antigravity-DeepSeekHarness-Codex-Claude.git
cd Tailscale-Parsec-Remote-Control-for-Antigravity-DeepSeekHarness-Codex-Claude

# 仅安装核心包（安装主命令 `ts-remote`，同时保留兼容别名 `ts-dsh`）
python3 -m pip install -e .

# 按需声明启用特定或全部附属包
python3 -m pip install -e ".[vdd,wol,clipboard,http-mcp]"
python3 -m pip install -e ".[all]"
```

**各操控端（Controller）环境准备**：
- **macOS 操控端**：`brew install cliclick dsh`，并在「系统设置 -> 隐私与安全性」中为终端或 IDE 授予 **辅助功能** 与 **屏幕录制** 权限。
- **Windows 7 / 10 / 11 操控端**：零外部依赖，直接调用系统内置 PowerShell 与 `.NET` (`user32.dll` / `System.Drawing`)；Win7 推荐使用官方 Python `3.8.10`。
- **Linux 操控端**：X11 环境安装 `sudo apt install xdotool scrot maim freerdp2-x11`；Wayland 环境安装 `ydotool grim wtype`。

---

## 三、四大 Agent 平台接入方法

### 1. Google Antigravity
```bash
# 一键安装为原生 Antigravity 插件包 (~/.gemini/config/plugins/ts-parsec-dsh/，免重启热加载)：
ts-remote agent antigravity --install

# 若需同时在 MCP 中挂载可选附属包（如 vdd, wol, clipboard）：
ts-remote agent antigravity --addons vdd,wol,clipboard --install
```

### 2. DeepSeekHarness (DSH)
仓库根目录已内置 `.agents/mcp.json` 与 Cordis 插件模板 [`examples/deepseek_harness.cordis.yml`](examples/deepseek_harness.cordis.yml)：
```bash
# 打印官方 @deepseek-ai/dsh-mcp-client YAML 配置（含本地 stdio 与远程 streamable-http 模式）：
ts-remote agent deepseek-harness

# 在当前工作区一键生成 .agents/mcp.json：
ts-remote agent deepseek-harness --addons vdd,wol,clipboard --install
```

### 3. OpenAI Codex CLI
```bash
ts-remote agent codex --install
# 或附带全部可选附属包：
ts-remote agent codex --addons all --install
```

### 4. Anthropic Claude (Claude Code / Claude Desktop)
```bash
# Claude Code 一键注册（在仓库内也可通过 .mcp.json 自动识别）：
ts-remote agent claude-code --install

# 输出 Claude Desktop 配置文件片段：
ts-remote agent claude-desktop
```

---

## 四、命令行速查手册

```bash
# 1. 环境自检与五平台组合推荐（Win7 / Win10 / Win11 / macOS / Linux）
ts-dsh doctor --host-os win11
ts-dsh matrix --controller macos --host win7

# 2. 虚拟组网节点探测（查看在线状态、direct/relay 链路模式、开放端口）
ts-dsh nodes --probe --ping
ts-dsh nodes -P auto --online --probe

# 2.5 Linux 极速复用 SSH 直连（~10ms ControlMaster 连接池，自动绕开并阻止误走 Parsec）
ts-remote ssh auto "uname -a && uptime"
ts-remote ssh home-linux "df -h" --cwd /var/log
ts-remote ssh --list            # 列出所有 Linux 节点、~/.ssh/config 别名及 22 端口状态
ts-remote ssh --export-config   # 导出所有 Linux 节点的持久连接复用 ~/.ssh/config 配置

# 3. 多机并发 SSH 命令执行与 SCP 文件分发
ts-dsh exec "hostname && whoami" -u root --os linux
ts-dsh exec "Get-ComputerInfo | Select-Object CsName,OsName" -H admin@100.64.0.10 --shell powershell
ts-dsh copy ./script.ps1 C:/Temp/script.ps1 -H admin@100.64.0.10

# 4. Parsec（主推）及多远控客户端 GUI 闭环操控
ts-dsh gui backends
ts-dsh parsec screenshot --activate --window-only -o /tmp/parsec.png
ts-dsh parsec click 0.5 0.5 --normalized
ts-dsh parsec drag 0.2 0.2 0.7 0.7 --normalized
ts-dsh parsec type "whoami" --enter
ts-dsh parsec run-macro examples/parsec_macro.json
ts-dsh gui -a rdp connect 100.64.0.10

# 5. 目标主机 / 操控端一键初始化脚本导出
ts-dsh init-script --os win11   # Win10 / Win11
ts-dsh init-script --os win7    # Win7 SP1 (PowerShell 2.0 兼容)
ts-dsh init-script --os macos
ts-dsh init-script --os linux

# 6. 四大可选附属包
ts-dsh addon list
ts-dsh addon vdd --os win11 --width 2560 --height 1440 --fps 120 --backend usbmmidd
ts-dsh addon vdd --os win11 --fix-rdp-console
ts-dsh addon wol AA:BB:CC:DD:EE:FF --relay root@100.64.0.20 --wait-ip 100.64.0.10
ts-dsh addon clipboard push -H admin@100.64.0.10 --remote-os win11 --text "跨平台同步测试"
ts-dsh addon clipboard pull admin@100.64.0.10 --remote-os win11 --sync-local
ts-dsh addon http-mcp --bind-tailscale --port 8765 --addons vdd,wol,clipboard
```

---

## 五、安全机制与合法合规声明

- **默认安全围栏**：内置虚拟组网/私网 CIDR 访问锁（默认拦截向外部公网陌生 IP 发起 SSH/SCP）、OpenSSH `accept-new` 主机密钥校验、高危擦盘命令阻断、截屏与审计日志 `0600` 权限保护、`TS_DSH_READONLY=1` 全局只读模式，以及远程 HTTP MCP 的恒定时间 Bearer Token 鉴权与 `Origin` 防跨站保护。详见 [SECURITY.md](SECURITY.md)。
- **合法授权使用**：本软件基于 [MIT License](LICENSE) 开源，不夹带任何第三方专有闭源二进制文件，不包含任何权限绕过或游戏反作弊规避代码。请仅在您拥有合法所有权或明确管理授权的设备与网络环境中使用。
