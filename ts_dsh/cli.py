"""CLI entrypoint for ts-parsec-dsh (`ts-dsh`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from ts_dsh import __version__
from ts_dsh.agent_bridge import (
    SUPPORTED_AGENT_TARGETS,
    build_antigravity_snippet,
    build_claude_code_snippet,
    build_claude_desktop_snippet,
    build_codex_config_snippet,
    build_deepseek_harness_snippet,
    get_anthropic_tools,
    get_openai_tools,
    register_with_agent_cli,
)
from ts_dsh.compat import (
    PLATFORM_CAPABILITY_MATRIX,
    SUPPORTED_OS_TARGETS,
    recommend_pair,
    run_controller_doctor,
)
from ts_dsh.linux_fast import (
    fast_linux_exec,
    generate_linux_ssh_config_snippet,
    list_linux_candidates,
    resolve_linux_target,
)
from ts_dsh.mcp_server import serve_stdio
from ts_dsh.mesh import (
    DEFAULT_MESH_PROVIDER,
    SUPPORTED_MESH_PROVIDERS,
    discover_mesh_nodes,
    list_mesh_providers,
    mesh_ping,
    probe_mesh_node_ports,
)
from ts_dsh.remote_gui import (
    DEFAULT_REMOTE_APP,
    REMOTE_APP_PROFILES,
    capture_remote_screen,
    connect_remote_session,
    focus_remote_app,
    get_backend_status,
    get_remote_window_bounds,
    list_remote_backends,
    load_macro_file,
    run_remote_macro,
    send_remote_click,
    send_remote_drag,
    send_remote_key,
    send_remote_text,
)
from ts_dsh.runner import HostTarget, build_ssh_command, load_host_groups, run_dsh, run_dsh_copy
from ts_dsh_addons import ADDON_DESCRIPTIONS, AVAILABLE_ADDONS, parse_enabled_addons


BOOTSTRAP_SCRIPTS: Dict[str, str] = {
    "win11": r"""# Windows 10 / Windows 11 Bootstrap (Host + Controller) - Run in Admin PowerShell
# Primary Stack: Tailscale (latest) + Parsec (GPU Host & Client) + Built-in OpenSSH + RDP 3389
$ErrorActionPreference = "Stop"

Write-Host "[1/4] Enabling Built-in OpenSSH Client & Server..."
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0 | Out-Null
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic

Write-Host "[2/4] Enabling Remote Desktop (RDP 3389 fallback)..."
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name "fDenyTSConnections" -Value 0

Write-Host "[3/4] Scoping SSH (22) & RDP (3389) Firewall Rules to Virtual Mesh Subnets..."
foreach ($port in @(22, 3389)) {
    $name = "TsDsh-Mesh-TCP-$port"
    Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
    New-NetFirewallRule -Name $name -DisplayName "Allow Mesh VPN TCP $port" `
        -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort $port `
        -RemoteAddress 100.64.0.0/10,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 | Out-Null
}

Write-Host "[4/4] Installing Tailscale & Parsec via winget (if available)..."
if (Get-Command winget -ErrorAction SilentlyContinue) {
    winget install --id Tailscale.Tailscale -e --silent --accept-package-agreements --accept-source-agreements
    winget install --id Parsec.Parsec -e --silent --accept-package-agreements --accept-source-agreements
}
Write-Host "[+] Win10/Win11 ready for both Host and Controller roles."
""",
    "win7": r"""# Windows 7 SP1 Bootstrap (Host + Controller) - PowerShell 2.0 Compatible (Run as Administrator)
Write-Host "[1/4] Enabling Windows 7 Remote Desktop (TCP 3389)..."
Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 0

Write-Host "[2/4] Adding Win7 netsh Firewall Rules scoped to Tailscale/Mesh subnets..."
netsh advfirewall firewall delete rule name="TsDsh-Win7-SSH" 2>$null | Out-Null
netsh advfirewall firewall delete rule name="TsDsh-Win7-RDP" 2>$null | Out-Null
netsh advfirewall firewall add rule name="TsDsh-Win7-SSH" dir=in action=allow protocol=TCP localport=22 remoteip=100.64.0.0/10,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
netsh advfirewall firewall add rule name="TsDsh-Win7-RDP" dir=in action=allow protocol=TCP localport=3389 remoteip=100.64.0.0/10,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16

Write-Host "[3/4] Win32-OpenSSH v8.9.1.0p1-Beta & Tailscale 1.44.2 (last Win7 releases)..."
Write-Host "  - Win32-OpenSSH: https://github.com/PowerShell/Win32-OpenSSH/releases/download/v8.9.1.0p1-Beta/OpenSSH-Win64.zip"
Write-Host "  - Tailscale Win7: https://pkgs.tailscale.com/stable/tailscale-setup-1.44.2.exe"
Write-Host "[+] Win7 Host & Controller bootstrap complete."
""",
    "macos": r"""#!/usr/bin/env bash
set -euo pipefail
brew install dsh cliclick
brew install --cask tailscale parsec || true
sudo systemsetup -setremotelogin on || echo "Toggle Remote Login in System Settings > General > Sharing."
""",
    "linux": r"""#!/usr/bin/env bash
set -euo pipefail
if ! command -v tailscale >/dev/null 2>&1; then
    curl -fsSL https://tailscale.com/install.sh | sh
fi
if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update && sudo apt-get install -y openssh-server dsh xdotool scrot maim freerdp2-x11 xrdp
fi
sudo tailscale up --ssh || true
""",
}
BOOTSTRAP_SCRIPTS["win10"] = BOOTSTRAP_SCRIPTS["win11"]


def _parse_host_list(raw_hosts: Sequence[str], user: Optional[str] = None, port: int = 22) -> List[HostTarget]:
    targets: List[HostTarget] = []
    for raw in raw_hosts:
        if "@" in raw:
            u, addr = raw.split("@", 1)
            targets.append(HostTarget(address=addr, user=u, port=port))
        else:
            targets.append(HostTarget(address=raw, user=user, port=port))
    return targets


def _resolve_targets(args: argparse.Namespace) -> List[HostTarget]:
    targets: List[HostTarget] = []

    if getattr(args, "group", None):
        config_path = Path(args.config)
        groups = load_host_groups(config_path)
        if args.group not in groups:
            raise SystemExit(f"Group {args.group!r} not found in {config_path}")
        targets.extend(groups[args.group])

    if getattr(args, "hosts", None):
        for t in _parse_host_list(args.hosts, user=args.user, port=args.port):
            t.identity_file = args.identity
            targets.append(t)

    if not targets:
        provider = getattr(args, "provider", DEFAULT_MESH_PROVIDER) or DEFAULT_MESH_PROVIDER
        nodes = discover_mesh_nodes(
            provider=provider,
            online_only=not getattr(args, "include_offline", False),
            os_filter=getattr(args, "os", None),
            include_self=getattr(args, "include_self", False),
        )
        for node in nodes:
            if node.ipv4:
                targets.append(
                    HostTarget(
                        address=node.ipv4,
                        name=node.hostname,
                        user=args.user,
                        port=args.port,
                        identity_file=args.identity,
                        os_hint=node.os,
                    )
                )

    if getattr(args, "user", None):
        for target in targets:
            if not target.user:
                target.user = args.user
    if getattr(args, "identity", None):
        for target in targets:
            if not target.identity_file:
                target.identity_file = args.identity
    return targets


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_controller_doctor()
    if args.host_os:
        report["recommended_pair"] = recommend_pair(report["local_os"]["os_key"], args.host_os)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def _cmd_matrix(args: argparse.Namespace) -> int:
    if args.controller and args.host:
        rec = recommend_pair(args.controller, args.host)
        print(json.dumps(rec, indent=2, ensure_ascii=False))
        return 0
    if args.json:
        print(json.dumps(PLATFORM_CAPABILITY_MATRIX, indent=2, ensure_ascii=False))
        return 0
    for os_key, info in PLATFORM_CAPABILITY_MATRIX.items():
        print(f"=== [{os_key.upper()}] {info['label']} ===")
        print(f"  Mesh (Primary)   : {info['primary_mesh']}")
        print(f"  Host GUI         : {info['as_host_gui']['primary']}")
        print(f"  Controller Driver: {info['as_controller_gui']['driver']}")
        print(f"  SSH / DSH        : {info['ssh_dsh']}\n")
    return 0


def _cmd_mesh(args: argparse.Namespace) -> int:
    providers = list_mesh_providers()
    if args.json:
        print(json.dumps(providers, indent=2, ensure_ascii=False))
        return 0
    header = f"{'PROVIDER':<12} {'ROLE':<9} {'INSTALLED':<10} {'BINARY / API'}"
    print(header)
    print("-" * len(header))
    for p in providers:
        role = "primary" if p["primary"] else "addon"
        inst = "yes" if p["installed"] else "no"
        detail = p["binary"] or ("REST API token" if p["api_configured"] else "-")
        print(f"{p['provider']:<12} {role:<9} {inst:<10} {detail}")
    return 0


def _cmd_nodes(args: argparse.Namespace) -> int:
    nodes = discover_mesh_nodes(
        provider=args.provider,
        online_only=args.online,
        os_filter=args.os,
        include_self=not args.no_self,
        tag_filter=args.tag,
    )
    if args.probe:
        ports = [int(p) for p in args.ports.split(",") if p.strip()]
        for node in nodes:
            if node.online and not node.is_self and node.ipv4:
                probe_mesh_node_ports(node, ports=ports, timeout=args.timeout)

    if args.json:
        print(json.dumps([n.to_dict() for n in nodes], indent=2, ensure_ascii=False))
        return 0

    header = f"{'PROVIDER':<11} {'HOSTNAME':<24} {'IPV4':<16} {'OS':<9} {'STATE':<8} {'LINK':<11} {'PORTS'}"
    print(header)
    print("-" * len(header))
    for n in nodes:
        state = "self" if n.is_self else ("online" if n.online else "offline")
        ports_str = (
            ",".join(str(p) for p, ok in n.open_ports.items() if ok) or "-"
            if n.open_ports
            else "-"
        )
        print(
            f"{n.provider:<11} {n.hostname:<24} {n.ipv4:<16} "
            f"{(n.os or '-'):<9} {state:<8} {n.link_mode:<11} {ports_str}"
        )

    if args.ping:
        for n in nodes:
            if n.online and not n.is_self and n.ipv4:
                print(f"[ping {n.provider}:{n.hostname}] {mesh_ping(n.ipv4, provider=n.provider, count=1)}")
    return 0


def _cmd_exec(args: argparse.Namespace) -> int:
    targets = _resolve_targets(args)
    if not targets:
        print("No target hosts resolved.", file=sys.stderr)
        return 1
    results = run_dsh(
        targets,
        args.command,
        concurrency=args.concurrency,
        timeout=args.timeout,
        connect_timeout=args.connect_timeout,
        strict_host_key=args.strict_host_key,
        shell_mode=args.shell,
        allow_public_targets=True if args.allow_public_targets else None,
    )
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False))
    else:
        for r in results:
            status = "OK" if r.ok else f"FAIL({r.returncode})"
            print(f"=== [{r.host} ({r.address})] {status} {r.duration_sec}s ===")
            if r.stdout:
                print(r.stdout.rstrip())
            if r.stderr:
                print(f"[stderr] {r.stderr.rstrip()}", file=sys.stderr)
    return 0 if all(r.ok for r in results) else 1


def _cmd_copy(args: argparse.Namespace) -> int:
    targets = _resolve_targets(args)
    if not targets:
        print("No target hosts resolved.", file=sys.stderr)
        return 1
    results = run_dsh_copy(
        targets,
        args.src,
        args.dst,
        recursive=args.recursive,
        concurrency=args.concurrency,
        timeout=args.timeout,
        strict_host_key=args.strict_host_key,
        allow_public_targets=True if args.allow_public_targets else None,
    )
    for r in results:
        status = "OK" if r.ok else f"FAIL({r.returncode})"
        print(f"[{r.host} ({r.address})] {status} {r.duration_sec}s {r.stderr.strip()}")
    return 0 if all(r.ok for r in results) else 1


def _dispatch_gui_action(args: argparse.Namespace, app: str) -> int:
    action = args.gui_action
    if action == "backends":
        items = list_remote_backends()
        if getattr(args, "json", False):
            print(json.dumps(items, indent=2, ensure_ascii=False))
            return 0
        header = f"{'BACKEND':<11} {'ROLE':<9} {'INSTALLED':<10} {'RUNNING':<8} {'DESCRIPTION'}"
        print(header)
        print("-" * len(header))
        for b in items:
            role = "primary" if b["primary"] else "addon"
            inst = "yes" if b["installed"] else "no"
            run_s = "yes" if b["running"] else "no"
            print(f"{b['backend']:<11} {role:<9} {inst:<10} {run_s:<8} {b['display_name']}")
        return 0
    if action == "status":
        info = get_backend_status(app)
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0 if info["running"] else 1
    if action == "connect":
        msg = connect_remote_session(args.target, app=app, force=getattr(args, "force", False))
        print(msg)
        return 0
    if action == "focus":
        name = focus_remote_app(app)
        print(f"{name} window focused.")
        return 0
    if action == "bounds":
        bounds = get_remote_window_bounds(app)
        print(json.dumps(bounds.to_dict(), indent=2))
        return 0
    if action == "screenshot":
        out_path = Path(args.output) if args.output else (Path(tempfile.gettempdir()) / f"{app}_screen.png")
        out = capture_remote_screen(
            out_path,
            app=app,
            window_only=args.window_only,
            activate=args.activate,
        )
        print(f"Saved screenshot ({app}) to {out}")
        return 0
    if action == "click":
        ax, ay = send_remote_click(
            args.x,
            args.y,
            app=app,
            button=args.button,
            clicks=args.clicks,
            relative=args.relative,
            normalized=args.normalized,
            activate=not args.no_activate,
        )
        print(f"Clicked ({ax}, {ay}) in {app}")
        return 0
    if action == "drag":
        start_pt, end_pt = send_remote_drag(
            args.start_x,
            args.start_y,
            args.end_x,
            args.end_y,
            app=app,
            relative=args.relative,
            normalized=args.normalized,
            activate=not args.no_activate,
        )
        print(f"Dragged {start_pt} -> {end_pt} in {app}")
        return 0
    if action == "type":
        send_remote_text(args.text, app=app, press_enter=args.enter, activate=not args.no_activate)
        print(f"Typed text into {app} session.")
        return 0
    if action == "key":
        send_remote_key(args.key, app=app, activate=not args.no_activate)
        print(f"Sent key {args.key!r} to {app}.")
        return 0
    if action == "run-macro":
        steps = load_macro_file(Path(args.file))
        logs = run_remote_macro(steps, default_app=app, dry_run=args.dry_run)
        for line in logs:
            print(line)
        return 0
    raise SystemExit(f"Unknown GUI subcommand: {action}")


def _cmd_parsec(args: argparse.Namespace) -> int:
    return _dispatch_gui_action(args, "parsec")


def _cmd_gui(args: argparse.Namespace) -> int:
    return _dispatch_gui_action(args, args.app)


def _cmd_mcp(args: argparse.Namespace) -> int:
    enabled = parse_enabled_addons(args.addons)
    return serve_stdio(enabled_addons=enabled)


def _cmd_agent(args: argparse.Namespace) -> int:
    enabled = parse_enabled_addons(args.addons)
    if args.install:
        msg = register_with_agent_cli(args.target, addons_spec=args.addons or "")
        print(msg)
        return 0

    t = args.target
    if t == "antigravity":
        print(build_antigravity_snippet(addons_spec=args.addons or ""))
    elif t in ("deepseek-harness", "dsh"):
        print(build_deepseek_harness_snippet(addons_spec=args.addons or ""))
    elif t == "codex":
        print(build_codex_config_snippet(addons_spec=args.addons or ""))
    elif t == "claude-code":
        print(build_claude_code_snippet(addons_spec=args.addons or ""))
    elif t == "claude-desktop":
        print(build_claude_desktop_snippet(addons_spec=args.addons or ""))
    elif t == "openai-tools":
        print(json.dumps(get_openai_tools(addons=enabled), indent=2, ensure_ascii=False))
    elif t == "anthropic-tools":
        print(json.dumps(get_anthropic_tools(addons=enabled), indent=2, ensure_ascii=False))
    else:
        raise SystemExit(f"Unknown agent target: {t}")
    return 0


def _cmd_addon(args: argparse.Namespace) -> int:
    sub_name = args.addon_name

    if sub_name == "list":
        active = set(parse_enabled_addons(None))
        for key in AVAILABLE_ADDONS:
            state = "enabled (TS_DSH_ADDONS)" if key in active else "opt-in"
            print(f"{key:<12} [{state:<23}] {ADDON_DESCRIPTIONS[key]}")
        return 0

    if sub_name == "vdd":
        from ts_dsh_addons.vdd import (
            VddSpec,
            deploy_vdd_remote,
            generate_rdp_console_handoff_script,
            generate_vdd_script,
        )

        if args.fix_rdp_console:
            print(generate_rdp_console_handoff_script())
            return 0

        spec = VddSpec(
            os_target=args.os,
            width=args.width,
            height=args.height,
            refresh_hz=args.fps,
            backend=args.backend,
            sha256=args.sha256,
        )
        if not args.hosts:
            print(generate_vdd_script(spec, uninstall=args.uninstall))
            return 0
        targets = _parse_host_list(args.hosts, user=args.user, port=args.port)
        res = deploy_vdd_remote(targets, spec, uninstall=args.uninstall, apply=args.apply)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if sub_name == "wol":
        from ts_dsh_addons.wol import (
            send_magic_packet_local,
            send_magic_packet_via_relay,
            wait_for_host_awake,
        )

        if args.relay:
            res = send_magic_packet_via_relay(
                args.mac,
                args.relay,
                broadcast=args.broadcast,
                port=args.port,
                relay_os=args.relay_os,
            )
        else:
            res = send_magic_packet_local(args.mac, broadcast=args.broadcast, port=args.port)
        if args.wait_ip:
            res["wait_result"] = wait_for_host_awake(args.wait_ip, timeout_sec=args.wait_timeout)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if sub_name == "clipboard":
        from ts_dsh_addons.clipboard import (
            get_local_clipboard,
            pull_clipboard_from_remote,
            push_clipboard_to_remotes,
            set_local_clipboard,
        )

        act = args.clip_action
        if act == "get-local":
            print(get_local_clipboard())
            return 0
        if act == "set-local":
            n = set_local_clipboard(args.text)
            print(f"Updated local clipboard ({n} bytes).")
            return 0
        if act == "push":
            targets = _parse_host_list(args.hosts, user=args.user, port=args.port)
            res = push_clipboard_to_remotes(targets, remote_os=args.remote_os, text=args.text)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if act == "pull":
            targets = _parse_host_list([args.host], user=args.user, port=args.port)
            res = pull_clipboard_from_remote(
                targets[0],
                remote_os=args.remote_os,
                write_to_local=args.sync_local,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0

    if sub_name == "http-mcp":
        from ts_dsh_addons.http_mcp import run_http_mcp_server

        enabled = parse_enabled_addons(args.addons)
        cert = Path(args.tls_cert) if args.tls_cert else None
        key = Path(args.tls_key) if args.tls_key else None
        return run_http_mcp_server(
            host=args.host,
            port=args.port,
            bearer_token=args.token or None,
            bind_tailscale=args.bind_tailscale,
            allow_public_bind=args.allow_public_bind,
            enabled_addons=enabled,
            tls_cert=cert,
            tls_key=key,
        )

    raise SystemExit(f"Unknown addon: {sub_name}")


def _cmd_ssh_fast(args: argparse.Namespace) -> int:
    if args.list:
        items = list_linux_candidates(provider=args.provider, probe_ssh=True)
        if args.json:
            print(json.dumps(items, indent=2, ensure_ascii=False))
            return 0
        header = f"{'HOSTNAME':<24} {'IPV4':<16} {'ALIAS':<16} {'STATE':<8} {'LINK':<11} {'SSH(22)'}"
        print(header)
        print("-" * len(header))
        for it in items:
            st = "online" if it["online"] else "offline"
            s22 = "open" if it["ssh_port_22_open"] else "-"
            alias = it["ssh_config_alias"] or "-"
            print(f"{it['hostname']:<24} {it['ipv4']:<16} {alias:<16} {st:<8} {it['link_mode']:<11} {s22}")
        return 0

    if args.export_config:
        print(generate_linux_ssh_config_snippet(provider=args.provider, default_user=args.user or "root"))
        return 0

    if not args.command:
        # Interactive fast multiplexed SSH terminal login
        resolved = resolve_linux_target(
            args.target,
            user=args.user,
            port=args.port,
            identity_file=args.identity,
            provider=args.provider,
        )
        argv = build_ssh_command(resolved, "", multiplex=not args.no_mux)
        # Drop the trailing empty command string and BatchMode=yes for interactive login
        interactive_argv = [a for a in argv[:-1] if a != "BatchMode=yes"]
        clean_argv: List[str] = []
        skip_prev_o = False
        for idx, tok in enumerate(interactive_argv):
            if tok == "-o" and idx + 1 < len(interactive_argv) and interactive_argv[idx + 1].startswith("ConnectTimeout"):
                pass
            clean_argv.append(tok)
        # Remove orphan "-o" left from stripping BatchMode=yes
        final_argv: List[str] = []
        i = 0
        while i < len(interactive_argv):
            if interactive_argv[i] == "-o" and (i + 1 >= len(interactive_argv) or interactive_argv[i + 1].startswith("-")):
                i += 1
                continue
            final_argv.append(interactive_argv[i])
            i += 1
        os.execvp(final_argv[0], final_argv)

    res = fast_linux_exec(
        args.command,
        target=args.target,
        user=args.user,
        port=args.port,
        identity_file=args.identity,
        provider=args.provider,
        cwd=args.cwd,
        timeout=args.timeout,
        multiplex=not args.no_mux,
        allow_public_targets=True if args.allow_public_targets else None,
    )
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        status = "OK" if res["ok"] else f"FAIL({res['returncode']})"
        print(
            f"=== [{res['resolved_host']} ({res['resolved_address']}) via {res['transport']}] "
            f"{status} {res['duration_sec']}s ==="
        )
        if res["stdout"]:
            print(res["stdout"].rstrip())
        if res["stderr"]:
            print(res["stderr"].rstrip(), file=sys.stderr)
    return 0 if res["ok"] else int(res["returncode"] or 1)


def _cmd_init_script(args: argparse.Namespace) -> int:
    os_key = "win10" if args.os == "windows" else args.os
    print(BOOTSTRAP_SCRIPTS[os_key])
    return 0


def _attach_gui_subcommands(parent: argparse.ArgumentParser, *, include_backends: bool = False) -> None:
    psub = parent.add_subparsers(dest="gui_action", required=True)

    if include_backends:
        p_back = psub.add_parser("backends", help="List all supported remote desktop clients and status")
        p_back.add_argument("--json", action="store_true", help="Output JSON")

    psub.add_parser("status", help="Check whether the remote client and GUI driver are ready")

    p_conn = psub.add_parser("connect", help="Connect to a remote peer over Tailscale/mesh IP or peer ID")
    p_conn.add_argument("target", help="Mesh IP, hostname:port, or Parsec peer_id / URI")
    p_conn.add_argument("--force", action="store_true", help="Bypass Linux-Parsec guard")

    psub.add_parser("focus", help="Activate and focus the remote client window")
    psub.add_parser("bounds", help="Print remote client window bounds (x, y, width, height)")

    p_shot = psub.add_parser("screenshot", help="Capture remote client window or full screen")
    p_shot.add_argument("-o", "--output", default="", help="Output PNG path (defaults to temp dir)")
    p_shot.add_argument("--window-only", action="store_true", help="Capture only client window bounds")
    p_shot.add_argument("--activate", action="store_true", help="Focus client before capturing")

    p_click = psub.add_parser("click", help="Click inside the remote desktop session")
    p_click.add_argument("x", type=float, help="X coordinate (pixels or 0..1 when --normalized)")
    p_click.add_argument("y", type=float, help="Y coordinate (pixels or 0..1 when --normalized)")
    p_click.add_argument("--button", choices=["left", "right"], default="left")
    p_click.add_argument("--clicks", type=int, choices=[1, 2, 3], default=1)
    p_click.add_argument("--relative", action="store_true", help="Coordinates relative to client window")
    p_click.add_argument("--normalized", action="store_true", help="Normalized 0..1 coordinates in client window")
    p_click.add_argument("--no-activate", action="store_true", help="Do not focus window first")

    p_drag = psub.add_parser("drag", help="Drag from (start_x, start_y) to (end_x, end_y)")
    p_drag.add_argument("start_x", type=float)
    p_drag.add_argument("start_y", type=float)
    p_drag.add_argument("end_x", type=float)
    p_drag.add_argument("end_y", type=float)
    p_drag.add_argument("--relative", action="store_true")
    p_drag.add_argument("--normalized", action="store_true")
    p_drag.add_argument("--no-activate", action="store_true")

    p_type = psub.add_parser("type", help="Type text into the remote session")
    p_type.add_argument("text", help="Text to type")
    p_type.add_argument("--enter", action="store_true", help="Press Enter after typing")
    p_type.add_argument("--no-activate", action="store_true", help="Do not focus window first")

    p_key = psub.add_parser("key", help="Send a key press (e.g. enter, esc, tab)")
    p_key.add_argument("key", help="Key name or raw spec")
    p_key.add_argument("--no-activate", action="store_true", help="Do not focus window first")

    p_macro = psub.add_parser("run-macro", help="Run a JSON sequence of GUI actions")
    p_macro.add_argument("file", help="Path to macro JSON file")
    p_macro.add_argument("--dry-run", action="store_true", help="Validate and print steps without executing")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ts-remote",
        description=(
            "Cross-platform (Win7/10/11/macOS/Linux) Tailscale + Parsec primary remote controller & parallel SSH "
            "for Antigravity, DeepSeekHarness, OpenAI Codex, and Anthropic Claude (alias: ts-dsh)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # doctor
    p_doc = sub.add_parser("doctor", help="Inspect local controller/host OS readiness (Win7/10/11/macOS/Linux)")
    p_doc.add_argument("--host-os", choices=list(SUPPORTED_OS_TARGETS), help="Recommend stack for target host OS")
    p_doc.set_defaults(func=_cmd_doctor)

    # ssh (Fast multiplexed SSH direct path for Linux hosts — bypasses Parsec)
    p_ssh = sub.add_parser(
        "ssh",
        help="Fast multiplexed SSH to Linux hosts (auto-resolves peer/alias, ~10ms ControlMaster reuse, bypasses Parsec)",
    )
    p_ssh.add_argument(
        "target",
        nargs="?",
        default="auto",
        help="Linux target: 'auto' (default), hostname substring, ~/.ssh/config alias, or user@ip",
    )
    p_ssh.add_argument("command", nargs="?", default="", help="Remote command (omit for interactive SSH shell)")
    p_ssh.add_argument("--list", action="store_true", help="List discovered Linux mesh hosts and SSH port/alias status")
    p_ssh.add_argument("--export-config", action="store_true", help="Print multiplexed ~/.ssh/config block for Linux peers")
    p_ssh.add_argument("-P", "--provider", choices=["auto", *SUPPORTED_MESH_PROVIDERS], default=DEFAULT_MESH_PROVIDER)
    p_ssh.add_argument("-u", "--user", help="SSH username (auto-inherits from ~/.ssh/config if omitted)")
    p_ssh.add_argument("-p", "--port", type=int, default=None, help="SSH port (default 22 or ~/.ssh/config)")
    p_ssh.add_argument("-i", "--identity", help="SSH private key path")
    p_ssh.add_argument("--cwd", help="Remote working directory before executing command")
    p_ssh.add_argument("--no-mux", action="store_true", help="Disable OpenSSH ControlMaster connection pooling")
    p_ssh.add_argument("--timeout", type=int, default=30)
    p_ssh.add_argument("--allow-public-targets", action="store_true")
    p_ssh.add_argument("--json", action="store_true")
    p_ssh.set_defaults(func=_cmd_ssh_fast)

    # matrix
    p_mat = sub.add_parser("matrix", help="Show Win7/Win10/Win11/macOS/Linux host & controller support matrix")
    p_mat.add_argument("--controller", choices=list(SUPPORTED_OS_TARGETS), help="Controller OS")
    p_mat.add_argument("--host", choices=list(SUPPORTED_OS_TARGETS), help="Target Host OS")
    p_mat.add_argument("--json", action="store_true", help="Output JSON")
    p_mat.set_defaults(func=_cmd_matrix)

    # mesh
    p_mesh = sub.add_parser("mesh", help="Inspect installed virtual mesh VPN providers (Tailscale primary)")
    p_mesh.add_argument("--json", action="store_true", help="Output JSON")
    p_mesh.set_defaults(func=_cmd_mesh)

    # nodes
    p_nodes = sub.add_parser("nodes", help="List peers across Tailscale (default) or other mesh VPNs")
    p_nodes.add_argument(
        "-P",
        "--provider",
        choices=["auto", *SUPPORTED_MESH_PROVIDERS],
        default=DEFAULT_MESH_PROVIDER,
    )
    p_nodes.add_argument("--online", action="store_true")
    p_nodes.add_argument("--no-self", action="store_true")
    p_nodes.add_argument("--os", help="Filter by OS (windows, linux, macos)")
    p_nodes.add_argument("--tag", help="Filter by ACL tag")
    p_nodes.add_argument("--probe", action="store_true")
    p_nodes.add_argument("--ports", default="22,3389,5900,5985")
    p_nodes.add_argument("--timeout", type=float, default=1.5)
    p_nodes.add_argument("--ping", action="store_true")
    p_nodes.add_argument("--json", action="store_true")
    p_nodes.set_defaults(func=_cmd_nodes)

    # exec
    p_exec = sub.add_parser("exec", help="Execute a command concurrently across Tailscale/mesh hosts")
    p_exec.add_argument("command")
    p_exec.add_argument("-P", "--provider", choices=["auto", *SUPPORTED_MESH_PROVIDERS], default=DEFAULT_MESH_PROVIDER)
    p_exec.add_argument("--shell", choices=["auto", "sh", "powershell", "cmd"], default="auto")
    p_exec.add_argument("-H", "--hosts", nargs="+")
    p_exec.add_argument("-g", "--group")
    p_exec.add_argument("-c", "--config", default="hosts.json")
    p_exec.add_argument("-u", "--user")
    p_exec.add_argument("-p", "--port", type=int, default=22)
    p_exec.add_argument("-i", "--identity")
    p_exec.add_argument("--os")
    p_exec.add_argument("--include-offline", action="store_true")
    p_exec.add_argument("--include-self", action="store_true")
    p_exec.add_argument("-j", "--concurrency", type=int, default=10)
    p_exec.add_argument("--timeout", type=int, default=30)
    p_exec.add_argument("--connect-timeout", type=int, default=8)
    p_exec.add_argument("--strict-host-key", choices=["yes", "accept-new", "no"], default=None)
    p_exec.add_argument("--allow-public-targets", action="store_true", help="Allow SSH targets outside mesh/private CIDRs")
    p_exec.add_argument("--json", action="store_true")
    p_exec.set_defaults(func=_cmd_exec)

    # copy
    p_copy = sub.add_parser("copy", help="Concurrently copy files to Tailscale/mesh hosts via SCP/PSCP")
    p_copy.add_argument("src")
    p_copy.add_argument("dst")
    p_copy.add_argument("-P", "--provider", choices=["auto", *SUPPORTED_MESH_PROVIDERS], default=DEFAULT_MESH_PROVIDER)
    p_copy.add_argument("-r", "--recursive", action="store_true")
    p_copy.add_argument("-H", "--hosts", nargs="+")
    p_copy.add_argument("-g", "--group")
    p_copy.add_argument("-c", "--config", default="hosts.json")
    p_copy.add_argument("-u", "--user")
    p_copy.add_argument("-p", "--port", type=int, default=22)
    p_copy.add_argument("-i", "--identity")
    p_copy.add_argument("--os")
    p_copy.add_argument("-j", "--concurrency", type=int, default=8)
    p_copy.add_argument("--timeout", type=int, default=60)
    p_copy.add_argument("--strict-host-key", choices=["yes", "accept-new", "no"], default=None)
    p_copy.add_argument("--allow-public-targets", action="store_true")
    p_copy.set_defaults(func=_cmd_copy)

    # parsec
    p_parsec = sub.add_parser("parsec", help="Control a live Parsec session (primary low-latency GUI bridge)")
    _attach_gui_subcommands(p_parsec, include_backends=False)
    p_parsec.set_defaults(func=_cmd_parsec)

    # gui
    p_gui = sub.add_parser(
        "gui",
        help="Unified GUI controller for Parsec (default), Moonlight, RustDesk, RDP, VNC, AnyDesk, ToDesk, Sunlogin",
    )
    p_gui.add_argument("-a", "--app", choices=list(REMOTE_APP_PROFILES.keys()), default=DEFAULT_REMOTE_APP)
    _attach_gui_subcommands(p_gui, include_backends=True)
    p_gui.set_defaults(func=_cmd_gui)

    # mcp (Stdio MCP Server with optional --addons)
    p_mcp = sub.add_parser("mcp", help="Run stdio MCP server for Claude Code, Claude Desktop, and OpenAI Codex")
    p_mcp.add_argument(
        "--addons",
        default=None,
        help="Comma-separated optional addons to expose in MCP (e.g. 'vdd,wol,clipboard' or 'all'; default: none)",
    )
    p_mcp.set_defaults(func=_cmd_mcp)

    # agent
    p_agent = sub.add_parser(
        "agent",
        help="Generate or install MCP/SDK integrations for Antigravity, DeepSeekHarness (DSH), Codex, and Claude",
    )
    p_agent.add_argument(
        "target",
        choices=list(SUPPORTED_AGENT_TARGETS),
    )
    p_agent.add_argument("--addons", default=None, help="Optional addons to include (e.g. 'vdd,wol,clipboard' or 'all')")
    p_agent.add_argument("--install", action="store_true")
    p_agent.set_defaults(func=_cmd_agent)

    # addon (Opt-in Modular Addon Pack: list, vdd, wol, clipboard, http-mcp)
    p_addon = sub.add_parser("addon", help="Optional modular addons (vdd, wol, clipboard, http-mcp)")
    asub = p_addon.add_subparsers(dest="addon_name", required=True)

    asub.add_parser("list", help="List available optional addons and activation status")

    p_vdd = asub.add_parser("vdd", help="Headless GPU Virtual Display Driver (VDD) script generator & deployer")
    p_vdd.add_argument("--os", choices=["win11", "win10", "win7", "linux", "macos"], required=True)
    p_vdd.add_argument("--width", type=int, default=1920)
    p_vdd.add_argument("--height", type=int, default=1080)
    p_vdd.add_argument("--fps", type=int, default=60)
    p_vdd.add_argument("--backend", default="auto", help="auto, idd-sample, usbmmidd, nvidia-headless, xorg-dummy")
    p_vdd.add_argument("--sha256", default="", help="Optional expected SHA256 digest for driver download")
    p_vdd.add_argument("--uninstall", action="store_true", help="Generate/run rollback uninstall script")
    p_vdd.add_argument(
        "--fix-rdp-console",
        action="store_true",
        help="Output Windows tscon script to restore GPU console after RDP disconnect",
    )
    p_vdd.add_argument("-H", "--hosts", nargs="+", help="Remote hosts to target over DSH")
    p_vdd.add_argument("-u", "--user")
    p_vdd.add_argument("-p", "--port", type=int, default=22)
    p_vdd.add_argument("--apply", action="store_true", help="Execute remotely (default is safe dry-run preview)")

    p_wol = asub.add_parser("wol", help="Wake-on-LAN (direct local broadcast or Tailscale/mesh SSH jump-host relay)")
    p_wol.add_argument("mac", help="Target NIC MAC address (AA:BB:CC:DD:EE:FF)")
    p_wol.add_argument("--broadcast", default="255.255.255.255")
    p_wol.add_argument("--port", type=int, default=9)
    p_wol.add_argument("--relay", help="Online Tailscale/mesh peer on target LAN (e.g. root@100.x.y.z)")
    p_wol.add_argument("--relay-os", choices=["auto", "linux", "macos", "windows"], default="auto")
    p_wol.add_argument("--wait-ip", help="Poll target Tailscale/mesh IP until awake")
    p_wol.add_argument("--wait-timeout", type=int, default=60)

    p_clip = asub.add_parser("clipboard", help="Explicit bi-directional clipboard sync (Win7/10/11, macOS, Linux)")
    csub = p_clip.add_subparsers(dest="clip_action", required=True)
    csub.add_parser("get-local", help="Print local clipboard")
    p_cset = csub.add_parser("set-local", help="Write text to local clipboard")
    p_cset.add_argument("text")
    p_cpush = csub.add_parser("push", help="Push text (or local clipboard) to remote host(s)")
    p_cpush.add_argument("-H", "--hosts", nargs="+", required=True)
    p_cpush.add_argument("--remote-os", choices=["win11", "win10", "win7", "windows", "macos", "linux"], default="win11")
    p_cpush.add_argument("--text", default=None, help="Explicit text (omit to send current local clipboard)")
    p_cpush.add_argument("-u", "--user")
    p_cpush.add_argument("-p", "--port", type=int, default=22)
    p_cpull = csub.add_parser("pull", help="Pull clipboard from a remote host")
    p_cpull.add_argument("host", help="Remote host (ip or user@ip)")
    p_cpull.add_argument("--remote-os", choices=["win11", "win10", "win7", "windows", "macos", "linux"], default="win11")
    p_cpull.add_argument("--sync-local", action="store_true", help="Also write pulled text into local clipboard")
    p_cpull.add_argument("-u", "--user")
    p_cpull.add_argument("-p", "--port", type=int, default=22)

    p_hmcp = asub.add_parser("http-mcp", help="Run hardened HTTP/SSE & Streamable HTTP remote MCP server")
    p_hmcp.add_argument("--host", default="127.0.0.1", help="Bind IP (default 127.0.0.1)")
    p_hmcp.add_argument("--port", type=int, default=8765)
    p_hmcp.add_argument("--bind-tailscale", action="store_true", help="Bind strictly to local Tailscale 100.x.y.z IP")
    p_hmcp.add_argument("--allow-public-bind", action="store_true", help="Allow 0.0.0.0 / public IP bind (use with TLS)")
    p_hmcp.add_argument("--token", default="", help="Bearer token (auto-generated if omitted)")
    p_hmcp.add_argument("--addons", default=None, help="Optional addons to expose (e.g. 'vdd,wol,clipboard' or 'all')")
    p_hmcp.add_argument("--tls-cert", default="", help="Optional PEM certificate path for HTTPS")
    p_hmcp.add_argument("--tls-key", default="", help="Optional PEM private key path for HTTPS")

    p_addon.set_defaults(func=_cmd_addon)

    # init-script
    p_init = sub.add_parser("init-script", help="Print host/controller bootstrap script (Win7/10/11/macOS/Linux)")
    p_init.add_argument("--os", choices=["win7", "win10", "win11", "windows", "macos", "linux"], required=True)
    p_init.set_defaults(func=_cmd_init_script)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
