---
name: ts-parsec-dsh
description: Tailscale + Parsec primary remote control and parallel SSH orchestration across Win7, Win10, Win11, macOS, and Linux for Antigravity, DeepSeekHarness (DSH), Codex, and Claude.
---

# ts-parsec-dsh Skill

Use `ts-dsh` (via MCP tools or CLI) whenever a task requires discovering virtual mesh nodes (Tailscale, Headscale, ZeroTier, NetBird, EasyTier, WireGuard), executing parallel remote commands, or controlling a remote desktop GUI session (Parsec, Moonlight, RustDesk, RDP, VNC, AnyDesk, ToDesk, Sunlogin).

## Decision Priority

1. **Tailscale + SSH (`dsh_exec` / `ts-dsh exec`)** when TCP `22` is reachable — deterministic and fastest. Pass `--shell powershell` or `shell_mode="powershell"` for Win7/Win10/Win11 targets.
2. **Tailscale + Parsec (`remote_gui_*` / `ts-dsh parsec ...`)** for ultra-low-latency GUI control of Win10/Win11/macOS workstations. Use `remote_gui_screenshot(window_only=true, return_base64=true)` and `remote_gui_action(normalized=true)`.
3. **Platform-Aware Fallbacks**:
   - **Win7 Host**: Parsec cannot host on Win7 (requires Win10+ DXGI API); use `ts-dsh gui -a rdp` (`3389`) or `-a rustdesk`, paired with Tailscale `1.44.2`.
   - **Linux Host**: Use Tailscale SSH for CLI, and Sunshine + `-a moonlight` or `xrdp` (`-a rdp`) for GUI.
   - **Optional Addons (`--addons vdd,wol,clipboard`)**: Use `addon_vdd_manage` for headless monitorless GPUs, `addon_wol_wake` (with `--relay`) to power on sleeping machines, and `addon_clipboard_sync` for UTF-8 clipboard transfer.
