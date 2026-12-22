# AGENTS.md — Antigravity, DeepSeekHarness, Codex & Claude Guide

**Tailscale+ Parsec Remote Control for Antigravity & DeepSeekHarness & Codex & Claude** (`ts-parsec-dsh`) provides a unified remote orchestration layer centered on **Tailscale + Parsec**, with multi-mesh VPN discovery, multi-client GUI automation, parallel SSH/SCP execution, and optional modular addons across **Windows 7, Windows 10, Windows 11, macOS, and Linux**.

## Quick Registration by Harness

- **Google Antigravity**: `ts-dsh agent antigravity --install`
- **DeepSeekHarness (DSH)**: `ts-dsh agent deepseek-harness` (or auto-loaded from `.agents/mcp.json` / `examples/deepseek_harness.cordis.yml`)
- **OpenAI Codex CLI**: `ts-dsh agent codex --install`
- **Claude Code**: `ts-dsh agent claude-code --install` (or auto-loaded from `.mcp.json`)

## Mandatory Linux Routing Rule (Never Force Parsec on Linux)

- **Linux targets MUST ALWAYS use fast multiplexed SSH (`linux_ssh_fast` MCP tool or `ts-remote ssh`), NEVER Parsec.**
  - Official Parsec has no Hosting daemon on Linux, and `remote_gui_connect(app="parsec")` actively blocks Linux mesh targets to prevent wasted agent turns.
  - `linux_ssh_fast` reuses a persistent `ControlMaster` SSH socket (`~10ms` command latency), auto-discovers online Linux nodes (`target="auto"`), matches partial hostnames, and inherits `Host` aliases from `~/.ssh/config` (e.g. `home-linux`).

## Recommended Agent Execution Loop

1. **Linux Host Tasks**: Immediately call `linux_ssh_fast(target="auto", command="...")` (or pass the Linux hostname / `~/.ssh/config` alias).
2. **Check Controller & Host Compatibility**: Call `platform_doctor` (pass `target_host_os` if known).
3. **Discover Peers & Link Quality**: Call `mesh_nodes` (`provider="tailscale"` default, or `"auto"`). Inspect `link_mode` (`direct` vs `relay:<region>`) and `open_ports`.
4. **Windows / macOS CLI Tasks**: When TCP `22` is open, run commands via `dsh_exec` (`shell_mode="powershell"` or `"cmd"` on Win7/10/11; `"auto"` on macOS/Linux).
5. **Windows / macOS Visual Desktop Tasks (Parsec / GUI Bridge)**:
   - Call `remote_gui_backends` to confirm `parsec` (primary) or fallback GUI client (`rdp`, `moonlight`, `rustdesk`, `vnc`).
   - Call `remote_gui_screenshot(window_only=true, return_base64=true)` to inspect the live remote window.
   - Call `remote_gui_action` with `normalized=true` (`0.0..1.0` window-relative coordinates) to click, drag, type, or press keys accurately across any DPI scale or monitor layout.
