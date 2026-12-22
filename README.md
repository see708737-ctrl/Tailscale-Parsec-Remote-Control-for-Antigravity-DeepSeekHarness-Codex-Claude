# Tailscale+ Parsec Remote Control for Antigravity & DeepSeekHarness & Codex & Claude

English | [简体中文](README_zh-CN.md) | [Security & Compliance](SECURITY.md)

A zero-dependency, cross-platform remote orchestration and GUI/CLI control engine built primarily around **Tailscale + Parsec**, providing native **MCP (Model Context Protocol)**, **Skill**, and **Python SDK** integrations for **Google Antigravity**, **DeepSeekHarness (DSH)**, **OpenAI Codex**, and **Anthropic Claude**.

Supports **Windows 7 SP1, Windows 10, Windows 11, macOS, and Linux** in **both Target Host (Controlled) and Controller (Agent/Operator)** roles, alongside pluggable support for mainstream virtual mesh VPNs, mainstream remote desktop clients, and an opt-in modular addon pack (**Headless VDD**, **Wake-on-LAN**, **Bi-Directional Clipboard**, and **Remote Streamable-HTTP/SSE MCP**).

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Agents["AI Agent Harnesses"]
        AGY["Google Antigravity"]
        DSH["DeepSeekHarness (DSH)"]
        CDX["OpenAI Codex"]
        CLD["Claude Code / Desktop"]
    end

    subgraph Bridge["ts-parsec-dsh Controller (Win7 / Win10 / Win11 / macOS / Linux)"]
        MCP["Stdio & Hardened HTTP/SSE MCP"]
        CLI["Parallel SSH / SCP Engine"]
        GUI["Cross-Platform Window & Vision GUI Driver"]
        ADD["Opt-In Addons: VDD / WoL / Clipboard"]
    end

    subgraph Mesh["Virtual Mesh Overlay (Tailscale Primary)"]
        TS["Tailscale / Headscale / ZeroTier / NetBird / EasyTier / WireGuard"]
    end

    subgraph Hosts["Remote Target Hosts (Win7 / Win10 / Win11 / macOS / Linux)"]
        PRC["Parsec (Primary) / Moonlight+Sunshine / RustDesk / RDP / VNC"]
        SSH["OpenSSH / Tailscale SSH"]
    end

    Agents <-->|"JSON-RPC / Base64 Vision"| MCP
    MCP --> CLI & GUI & ADD
    CLI & GUI & ADD <-->|"Encrypted P2P Tunnel"| TS
    TS <--> PRC & SSH
```

---

## Key Capabilities

1. **Four First-Class Agent Integrations (`ts-remote agent ...`)**:
   - **Google Antigravity**: One-command installation as a hot-reloading native Antigravity Plugin Bundle (`~/.gemini/config/plugins/ts-parsec-dsh/` with `plugin.json`, `mcp_config.json`, and `SKILL.md`) or global `~/.gemini/config/mcp_config.json` (Stdio & Streamable HTTP `/mcp`).
   - **DeepSeekHarness (DSH)**: Ready-to-use `@deepseek-ai/dsh-mcp-client` Cordis YAML (`stdio` & `streamable-http`) + directory-scoped `.agents/mcp.json`.
   - **OpenAI Codex**: Native `codex mcp add` installer, `~/.codex/config.toml` generator, `AGENTS.md`, and OpenAI/DeepSeek function-calling tool schemas.
   - **Anthropic Claude**: Native `claude mcp add` installer, project `.mcp.json`, `CLAUDE.md`, `claude_desktop_config.json`, and Anthropic Messages API tool schemas.
2. **Multi-Mesh Virtual Networking (Tailscale Primary)**:
   - **Primary**: `tailscale` (P2P WireGuard, MagicDNS, direct vs DERP relay link diagnostics).
   - **Supported Peers**: `headscale`, `zerotier` (local CLI + Central REST API), `netbird`, `easytier`, `wireguard`, or `-P auto` multi-mesh aggregation.
3. **Multi-Client Remote Desktop GUI Control (Parsec Primary)**:
   - **Primary**: `parsec` (60/120 FPS ultra-low-latency GPU desktop streaming).
   - **Supported Clients**: `moonlight` (with Sunshine host), `rustdesk` (direct mesh IP), `rdp` (`mstsc.exe` / `Windows App` / `xfreerdp`), `vnc` (`Screen Sharing` / TightVNC / TigerVNC), `anydesk`, `todesk`, `sunlogin` (向日葵).
   - **Resilient Window Bridge**: Multi-monitor negative-coordinate safe, Windows HiDPI `SetProcessDPIAware()` calibrated, normalized `0.0..1.0` coordinates for multimodal vision models.
4. **Full 5-OS Host & Controller Coverage**:
   - **Windows 11**, **Windows 10**, **Windows 7 SP1** (PowerShell 2.0 C# Win32 driver + Python 3.8.10 + PuTTY `plink`/`pscp` fallback), **macOS**, and **Linux** (X11 & Wayland).
5. **Opt-In Modular Addons (`ts_dsh_addons`)**:
   - Disabled in MCP by default for minimal attack surface; developers selectively enable `vdd`, `wol`, `clipboard`, or `http_mcp`.

---

## Installation

Zero third-party Python packages are required (100% Python `>=3.8` standard library).

```bash
git clone https://github.com/see708737-ctrl/Tailscale-Parsec-Remote-Control-for-Antigravity-DeepSeekHarness-Codex-Claude.git
cd Tailscale-Parsec-Remote-Control-for-Antigravity-DeepSeekHarness-Codex-Claude

# Install core CLI & MCP server (installs `ts-remote` command, plus `ts-dsh` alias)
python3 -m pip install -e .

# Or install with specific / all optional addon extras
python3 -m pip install -e ".[vdd,wol,clipboard,http-mcp]"
python3 -m pip install -e ".[all]"
```

### Platform Controller Prerequisites
- **macOS Controller**: `brew install cliclick dsh` (grant **Accessibility** & **Screen Recording** permissions to your Terminal / Agent IDE).
- **Windows 7 / 10 / 11 Controller**: Built-in PowerShell + `.NET` (`user32.dll` / `System.Drawing`) works out of the box with zero extra binaries.
- **Linux Controller**: `sudo apt install xdotool scrot maim freerdp2-x11` (X11) or `ydotool grim wtype` (Wayland).

---

## Quick Integration: Antigravity, DeepSeekHarness, Codex & Claude

### 1. Google Antigravity
```bash
# Install as a native hot-reloading Antigravity Plugin Bundle (~/.gemini/config/plugins/ts-parsec-dsh/):
ts-remote agent antigravity --install

# Or install with optional addons (VDD, WoL, Clipboard) enabled in MCP:
ts-remote agent antigravity --addons vdd,wol,clipboard --install
```

### 2. DeepSeekHarness (DSH)
This repository ships with `.agents/mcp.json` and [`examples/deepseek_harness.cordis.yml`](examples/deepseek_harness.cordis.yml) out of the box.
```bash
# Print @deepseek-ai/dsh-mcp-client Cordis YAML (stdio & streamable-http) + .agents/mcp.json:
ts-remote agent deepseek-harness

# Or write directory-scoped .agents/mcp.json into current workspace:
ts-remote agent deepseek-harness --addons vdd,wol,clipboard --install
```
In DeepSeekHarness Cordis configuration (`cordis.yml` / `cordis.patch.yml`):
```yaml
- id: mcp-ts-remote
  name: '@deepseek-ai/dsh-mcp-client'
  config:
    serverName: ts_dsh
    transport: stdio
    command: ts-remote
    args: ['mcp']
```

### 3. OpenAI Codex CLI
```bash
# One-command registration via `codex mcp add`:
ts-remote agent codex --install

# Or with optional addons:
ts-remote agent codex --addons all --install
```

### 4. Claude Code & Claude Desktop
```bash
# Claude Code (also auto-detected in this repo via .mcp.json):
ts-remote agent claude-code --install

# Print Claude Desktop config (claude_desktop_config.json):
ts-remote agent claude-desktop
```

### 5. Python SDK Function-Calling Schemas (DeepSeek API / OpenAI SDK / Anthropic SDK)
```python
from ts_dsh.agent_bridge import (
    get_openai_tools,      # Compatible with OpenAI SDK & DeepSeek API (api.deepseek.com)
    get_anthropic_tools,   # Compatible with Anthropic Claude Messages API
    dispatch_sdk_tool_call,
)

tools = get_openai_tools(addons=["vdd", "wol", "clipboard"])
res = dispatch_sdk_tool_call("mesh_nodes", {"provider": "auto", "probe_ports": True}, addons=["vdd", "wol", "clipboard"])
```

---

## OS Support Matrix (Host & Controller)

| Operating System | As Target Host (Controlled) | As Controller (Operator / Agent Host) | Bootstrap Script |
| :--- | :--- | :--- | :--- |
| **Windows 11** | **Tailscale + Parsec (GPU Host)** + Built-in OpenSSH (`22`) + RDP (`3389`) | DPI-aware Win32 PowerShell C# bridge + OpenSSH | `scripts/setup_windows_host.ps1` |
| **Windows 10** | **Tailscale + Parsec (DXGI GPU Host)** + OpenSSH (`22`) + RDP (`3389`) | DPI-aware Win32 PowerShell C# bridge + OpenSSH | `scripts/setup_windows_host.ps1` |
| **Windows 7 SP1** | Tailscale `1.44.2` / ZeroTier `1.6.6` + **Native RDP (`3389`) / RustDesk** + Win32-OpenSSH `v8.9.1.0p1` *(Parsec Host requires Win10+ DXGI)* | **PowerShell 2.0 compatible** Win32 bridge + `mstsc.exe` / RustDesk + OpenSSH or **PuTTY `plink`/`pscp` fallback** (Python `3.8.10`) | `scripts/setup_win7.ps1` |
| **macOS** | **Tailscale + Parsec / Screen Sharing VNC (`5900`)** + Remote Login SSH (`22`) | `osascript` + `screencapture` + `cliclick` (or built-in Swift `CGEvent` fallback) | `scripts/setup_macos_host.sh` |
| **Linux** | **Tailscale (`--ssh`)** + **Sunshine** (for Moonlight) / `xrdp` (`3389`) / RustDesk | `xdotool` / `ydotool` + `maim` / `scrot` / `import` / `grim` + OpenSSH | `scripts/setup_linux_host.sh` |

---

## CLI Usage Guide

### 1. Diagnostics & Compatibility Matrix
```bash
ts-dsh doctor --host-os win11
ts-dsh matrix --controller macos --host win7
ts-dsh mesh
```

### 2. Discover Virtual Mesh Peers & Link Modes (`direct` vs `relay`)
```bash
# Tailscale (primary default)
ts-dsh nodes --probe --ping

# Aggregate across Tailscale, ZeroTier, NetBird, EasyTier, and WireGuard
ts-dsh nodes -P auto --online --probe
```

### 3. Fast Linux SSH (Bypasses Parsec Automatically) & Parallel DSH Execution
```bash
# Fast ControlMaster-multiplexed SSH to Linux (~10ms reuse latency; auto-picks online Linux node or ~/.ssh/config alias)
ts-remote ssh auto "uname -a && uptime"
ts-remote ssh home-linux "nvidia-smi" --cwd /workspace
ts-remote ssh --list            # List all Linux mesh peers, ~/.ssh/config aliases, and port 22 status
ts-remote ssh --export-config   # Generate multiplexed ~/.ssh/config block for all Linux peers

# Execute across multiple online nodes in parallel
ts-remote exec "hostname && uptime" -u root --os linux

# Execute PowerShell on Win7 / Win10 / Win11 hosts (UTF-16LE EncodedCommand)
ts-dsh exec "Get-Process | Select-Object -First 5" -H admin@100.64.0.10 --shell powershell

# Distribute files in parallel
ts-dsh copy ./deploy.ps1 C:/Temp/deploy.ps1 -H admin@100.64.0.10
```

### 4. Parsec & Multi-Client Remote GUI Automation
```bash
# Inspect all 8 supported remote desktop clients
ts-dsh gui backends

# Primary Parsec control
ts-dsh parsec status
ts-dsh parsec screenshot --activate --window-only -o /tmp/parsec.png
ts-dsh parsec click 0.5 0.5 --normalized
ts-dsh parsec drag 0.2 0.2 0.8 0.8 --normalized
ts-dsh parsec type "whoami" --enter
ts-dsh parsec run-macro examples/parsec_macro.json

# Switch to RDP, Moonlight, RustDesk, VNC, AnyDesk, ToDesk, or Sunlogin
ts-dsh gui -a rdp connect 100.64.0.10
ts-dsh gui -a moonlight click 0.5 0.5 --normalized
```

### 5. Optional Modular Addons (`ts-dsh addon ...`)
```bash
ts-dsh addon list

# [vdd] Headless GPU Virtual Display Driver (fixes Parsec -15000 on monitorless hosts)
ts-dsh addon vdd --os win11 --width 2560 --height 1440 --fps 120 --backend usbmmidd
ts-dsh addon vdd --os win11 -H admin@100.64.0.10 --apply
ts-dsh addon vdd --os win11 --fix-rdp-console   # Restore physical GPU console after RDP disconnect

# [wol] Wake-on-LAN (direct LAN broadcast or cross-subnet Tailscale SSH jump-host relay)
ts-dsh addon wol AA:BB:CC:DD:EE:FF --relay root@100.64.0.20 --wait-ip 100.64.0.10

# [clipboard] Explicit on-demand bi-directional clipboard sync (256 KiB cap, CJK UTF-8 safe)
ts-dsh addon clipboard push -H admin@100.64.0.10 --remote-os win11 --text "Hello via Tailscale"
ts-dsh addon clipboard pull admin@100.64.0.10 --remote-os win11 --sync-local

# [http-mcp] Hardened Streamable HTTP (/mcp) + HTTP/SSE (/sse) Remote MCP Server
ts-dsh addon http-mcp --bind-tailscale --port 8765 --addons vdd,wol,clipboard
```

---

## MCP Tools Reference

| Tool Name | Tier | Description |
| :--- | :--- | :--- |
| `linux_ssh_fast` | Core | **Primary Linux fast path (never Parsec)**: `~10ms` ControlMaster-pooled SSH (`auto`, substring, `~/.ssh/config` alias, or IP) |
| `platform_doctor` | Core | Detect controller OS (`win7`/`win10`/`win11`/`macos`/`linux`), GUI/SSH readiness, and optimal stack |
| `mesh_providers` | Core | Inspect installed virtual mesh VPN binaries/APIs (Tailscale primary) |
| `mesh_nodes` | Core | List peers, link mode (`direct`/`relay`), and open TCP ports (`22`, `3389`, `5900`, `5985`) |
| `dsh_exec` | Core | Parallel SSH/plink execution across mesh targets (`auto`/`sh`/`powershell`/`cmd`) |
| `dsh_copy` | Core | Parallel SCP/PSCP file distribution |
| `remote_gui_backends` | Core | Check installation & process state of Parsec and 7 other remote desktop apps |
| `remote_gui_connect` | Core | Launch remote desktop session via mesh IP or peer URI |
| `remote_gui_screenshot` | Core | Capture remote client window PNG (optional inline Base64 image block for vision models) |
| `remote_gui_action` | Core | Click (`0..1` normalized), drag, type, send keys, focus, query bounds, or run macro steps |
| `addon_vdd_manage` | Opt-In (`vdd`) | Generate, deploy, or uninstall headless virtual display configuration |
| `addon_wol_wake` | Opt-In (`wol`) | Wake powered-off hosts via local UDP or online Tailscale jump-host relay |
| `addon_clipboard_sync` | Opt-In (`clipboard`) | On-demand UTF-8 clipboard read/write/push/pull |

---

## Security, Compliance & Legal Notice

- **Default Security Guards**: Enforces private/mesh CIDR target boundaries (`100.64.0.0/10`, RFC1918, `fc00::/7`), OpenSSH TOFU (`accept-new`) host-key verification, destructive command blocking, `0600` screenshot permissions, optional `TS_DSH_READONLY=1` lock, JSONL audit logging (`TS_DSH_AUDIT_LOG`), and 256-bit Bearer Token + Origin validation on HTTP/SSE MCP. Full details in [SECURITY.md](SECURITY.md).
- **Authorized Use Only**: This software bundles zero proprietary binaries, zero authentication bypasses, and zero anti-cheat circumvention routines. Use solely on devices and networks you own or are explicitly authorized to administer.

## Testing & License

```bash
python3 -m unittest discover -s tests -v
```

Released under the [MIT License](LICENSE).
