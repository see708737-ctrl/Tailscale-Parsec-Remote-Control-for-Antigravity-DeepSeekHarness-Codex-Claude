"""Zero-dependency MCP (Model Context Protocol) stdio server for Claude & OpenAI Codex with opt-in addon loading."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Tuple

from ts_dsh import __version__
from ts_dsh.compat import SUPPORTED_OS_TARGETS, recommend_pair, run_controller_doctor
from ts_dsh.linux_fast import (
    fast_linux_exec,
    generate_linux_ssh_config_snippet,
    list_linux_candidates,
)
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
    get_remote_window_bounds,
    list_remote_backends,
    run_remote_macro,
    send_remote_click,
    send_remote_drag,
    send_remote_key,
    send_remote_text,
)
from ts_dsh.runner import HostTarget, run_dsh, run_dsh_copy
from ts_dsh_addons import get_addon_mcp_tools, parse_enabled_addons


PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "linux_ssh_fast",
        "description": (
            "PRIMARY FAST PATH FOR LINUX TARGETS — ALWAYS USE THIS INSTEAD OF PARSEC FOR LINUX HOSTS. "
            "Connects to and executes commands on a Linux machine over persistent ControlMaster-multiplexed SSH "
            "(~10ms reuse latency, zero GUI overhead). Supports target='auto' (auto-picks online Linux peer), "
            "hostname substring, ~/.ssh/config alias (e.g. 'home-linux'), or mesh IP. "
            "Also lists Linux peers (action='list') or exports multiplexed ~/.ssh/config blocks (action='export_ssh_config')."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["exec", "list", "export_ssh_config"],
                    "default": "exec",
                },
                "target": {
                    "type": "string",
                    "default": "auto",
                    "description": "Linux target: 'auto', hostname/substring, ~/.ssh/config alias, or user@ip.",
                },
                "command": {
                    "type": "string",
                    "description": "Shell command to run on the Linux host (required when action='exec').",
                },
                "cwd": {"type": "string", "description": "Optional remote working directory."},
                "env": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Optional environment variables to export before running command.",
                },
                "user": {"type": "string", "description": "Optional SSH username (overrides ~/.ssh/config if set)."},
                "port": {"type": "integer", "description": "Optional SSH port (default 22)."},
                "provider": {
                    "type": "string",
                    "enum": ["auto", *SUPPORTED_MESH_PROVIDERS],
                    "default": DEFAULT_MESH_PROVIDER,
                },
                "multiplex": {
                    "type": "boolean",
                    "default": True,
                    "description": "Reuse persistent OpenSSH ControlMaster socket for ~10ms fast execution.",
                },
                "timeout": {"type": "integer", "default": 30},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "platform_doctor",
        "description": (
            "Inspect local controller OS (Win7/Win10/Win11/macOS/Linux), GUI automation driver readiness, "
            "SSH/PuTTY availability, and platform compatibility matrix."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_host_os": {
                    "type": "string",
                    "enum": list(SUPPORTED_OS_TARGETS),
                    "description": "Optional target host OS to get optimal Mesh + Parsec/GUI + DSH stack recommendation.",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "mesh_providers",
        "description": (
            "Inspect installed virtual mesh VPN providers on this machine. "
            "Tailscale is the primary provider; also checks Headscale, ZeroTier, NetBird, EasyTier, and WireGuard."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "mesh_nodes",
        "description": (
            "Discover peers in the virtual mesh network (defaults to 'tailscale', or 'auto' to aggregate all active meshes) "
            "and optionally probe remote ports (SSH 22, RDP 3389, VNC 5900, WinRM 5985)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "provider": {
                    "type": "string",
                    "enum": ["auto", *SUPPORTED_MESH_PROVIDERS],
                    "default": DEFAULT_MESH_PROVIDER,
                    "description": "Mesh provider to query ('tailscale' primary, or 'auto' for all installed).",
                },
                "online_only": {"type": "boolean", "default": False},
                "include_self": {"type": "boolean", "default": True},
                "os_filter": {"type": "string", "description": "Optional OS filter: windows, linux, macos"},
                "probe_ports": {"type": "boolean", "default": True},
                "ping": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "dsh_exec",
        "description": (
            "Execute a shell/PowerShell/CMD command concurrently across Tailscale/mesh hosts via SSH/plink (DSH semantics). "
            "Supports Win7, Win10, Win11, macOS, and Linux hosts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Command to execute remotely."},
                "hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Explicit host addresses or user@ip entries. Omit to auto-target online mesh nodes.",
                },
                "provider": {
                    "type": "string",
                    "enum": ["auto", *SUPPORTED_MESH_PROVIDERS],
                    "default": DEFAULT_MESH_PROVIDER,
                },
                "shell_mode": {
                    "type": "string",
                    "enum": ["auto", "sh", "powershell", "cmd"],
                    "default": "auto",
                    "description": "Use 'powershell' (Win7 PS2.0+ safe) or 'cmd' when targeting Windows hosts if needed.",
                },
                "user": {"type": "string", "description": "Optional SSH username."},
                "port": {"type": "integer", "default": 22},
                "concurrency": {"type": "integer", "default": 10},
                "timeout": {"type": "integer", "default": 30},
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "dsh_copy",
        "description": "Distribute a local file or directory concurrently to multiple Tailscale/mesh hosts via SCP/PSCP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "src": {"type": "string", "description": "Local file or directory path."},
                "dst": {"type": "string", "description": "Remote destination path."},
                "hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Target hosts (ip or user@ip).",
                },
                "user": {"type": "string"},
                "port": {"type": "integer", "default": 22},
                "recursive": {"type": "boolean", "default": False},
                "timeout": {"type": "integer", "default": 60},
            },
            "required": ["src", "dst", "hosts"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_gui_backends",
        "description": (
            "Inspect installed and running remote desktop GUI clients on this controller (Win7/10/11, macOS, Linux). "
            "Parsec is primary; also checks Moonlight, RustDesk, RDP (mstsc/Windows App/FreeRDP), VNC, AnyDesk, ToDesk, Sunlogin."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_gui_connect",
        "description": (
            "Launch or connect a remote desktop client session over Tailscale/mesh IP or peer ID "
            "(defaults to 'parsec'; supports 'moonlight', 'rustdesk', 'rdp', 'vnc', 'anydesk', 'todesk', 'sunlogin'). "
            "NOTE: Do NOT use 'parsec' for Linux hosts (blocked automatically; use `linux_ssh_fast` instead)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Tailscale/mesh IP, hostname:port, or Parsec peer_id."},
                "app": {
                    "type": "string",
                    "enum": list(REMOTE_APP_PROFILES.keys()),
                    "default": DEFAULT_REMOTE_APP,
                },
                "force": {
                    "type": "boolean",
                    "default": False,
                    "description": "Bypass Linux-Parsec guard only if explicitly instructed.",
                },
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_gui_screenshot",
        "description": (
            "Focus and capture a screenshot of the active remote desktop window (defaults to Parsec) on Win7/10/11/macOS/Linux. "
            "Set return_base64=true so Claude/Codex vision models can directly inspect the remote screen."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {
                    "type": "string",
                    "enum": list(REMOTE_APP_PROFILES.keys()),
                    "default": DEFAULT_REMOTE_APP,
                },
                "output_path": {"type": "string", "description": "Optional custom PNG save path."},
                "window_only": {"type": "boolean", "default": True},
                "activate": {"type": "boolean", "default": True},
                "return_base64": {
                    "type": "boolean",
                    "default": False,
                    "description": "Attach inline image block for multimodal vision inspection.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_gui_action",
        "description": (
            "Send GUI input to a live remote desktop window (Parsec by default, or Moonlight/RustDesk/RDP/VNC/etc.) "
            "on Win7/10/11, macOS, or Linux controllers: click, drag, type, key, focus, bounds, or macro."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {
                    "type": "string",
                    "enum": list(REMOTE_APP_PROFILES.keys()),
                    "default": DEFAULT_REMOTE_APP,
                },
                "action": {
                    "type": "string",
                    "enum": ["focus", "bounds", "click", "drag", "type", "key", "macro"],
                },
                "x": {"type": "number", "description": "X coordinate (0..1 when normalized=true)."},
                "y": {"type": "number", "description": "Y coordinate (0..1 when normalized=true)."},
                "end_x": {"type": "number", "description": "Drag end X coordinate."},
                "end_y": {"type": "number", "description": "Drag end Y coordinate."},
                "button": {"type": "string", "enum": ["left", "right"], "default": "left"},
                "clicks": {"type": "integer", "enum": [1, 2, 3], "default": 1},
                "normalized": {
                    "type": "boolean",
                    "default": True,
                    "description": "Interpret (x, y) as 0..1 ratios within the remote client window.",
                },
                "relative": {"type": "boolean", "default": False},
                "text": {"type": "string", "description": "Text string for 'type' action."},
                "enter": {"type": "boolean", "default": False},
                "key": {"type": "string", "description": "Key spec for 'key' action (e.g. enter, esc, tab)."},
                "steps": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Steps array when action='macro'.",
                },
                "dry_run": {"type": "boolean", "default": False},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
]


def get_effective_mcp_tools(enabled_addons: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
    """Return core MCP tools plus any opt-in addon tools."""
    resolved = list(enabled_addons) if enabled_addons is not None else parse_enabled_addons()
    addon_tools, _ = get_addon_mcp_tools(resolved)
    return [*MCP_TOOLS, *addon_tools]


def execute_tool(
    name: str,
    arguments: Optional[Dict[str, Any]] = None,
    *,
    enabled_addons: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """Execute a core or opt-in addon MCP tool by name and return MCP content blocks."""
    args = arguments or {}

    if name.startswith("addon_"):
        resolved = list(enabled_addons) if enabled_addons is not None else parse_enabled_addons()
        _, handlers = get_addon_mcp_tools(resolved)
        if name not in handlers:
            raise PermissionError(
                f"Addon tool {name!r} is disabled. Start MCP with `--addons all` (or enable its addon in TS_DSH_ADDONS)."
            )
        return handlers[name](args)

    if name == "linux_ssh_fast":
        act = str(args.get("action") or "exec")
        prov = str(args.get("provider") or DEFAULT_MESH_PROVIDER)
        if act == "list":
            data = list_linux_candidates(provider=prov, probe_ssh=True)
            return [{"type": "text", "text": json.dumps(data, indent=2, ensure_ascii=False)}]
        if act == "export_ssh_config":
            snippet = generate_linux_ssh_config_snippet(
                provider=prov,
                default_user=str(args.get("user") or "root"),
            )
            return [{"type": "text", "text": snippet}]
        cmd_str = str(args.get("command") or "").strip()
        if not cmd_str:
            raise ValueError("`command` is required when linux_ssh_fast action='exec'.")
        res = fast_linux_exec(
            cmd_str,
            target=str(args.get("target") or "auto"),
            user=args.get("user"),
            port=int(args["port"]) if args.get("port") is not None else None,
            provider=prov,
            cwd=args.get("cwd"),
            env=args.get("env"),
            timeout=int(args.get("timeout", 30)),
            multiplex=bool(args.get("multiplex", True)),
        )
        return [{"type": "text", "text": json.dumps(res, indent=2, ensure_ascii=False)}]

    if name == "platform_doctor":
        report = run_controller_doctor()
        target_host = args.get("target_host_os")
        if target_host:
            report["recommended_pair"] = recommend_pair(report["local_os"]["os_key"], str(target_host))
        return [{"type": "text", "text": json.dumps(report, indent=2, ensure_ascii=False)}]

    if name == "mesh_providers":
        data = list_mesh_providers()
        return [{"type": "text", "text": json.dumps(data, indent=2, ensure_ascii=False)}]

    if name == "mesh_nodes":
        provider = str(args.get("provider") or DEFAULT_MESH_PROVIDER)
        nodes = discover_mesh_nodes(
            provider=provider,
            online_only=bool(args.get("online_only", False)),
            os_filter=args.get("os_filter"),
            include_self=bool(args.get("include_self", True)),
        )
        probe = bool(args.get("probe_ports", True))
        do_ping = bool(args.get("ping", False))
        payload = []
        for n in nodes:
            if probe and n.online and not n.is_self and n.ipv4:
                probe_mesh_node_ports(n)
            item = n.to_dict()
            if do_ping and n.online and not n.is_self and n.ipv4:
                item["ping"] = mesh_ping(n.ipv4, provider=n.provider, count=1)
            payload.append(item)
        return [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]

    if name == "dsh_exec":
        command = str(args["command"])
        port = int(args.get("port", 22))
        user = args.get("user")
        shell_mode = str(args.get("shell_mode") or "auto")
        raw_hosts = args.get("hosts") or []
        targets: List[HostTarget] = []
        if raw_hosts:
            for h in raw_hosts:
                if "@" in h:
                    u, addr = h.split("@", 1)
                    targets.append(HostTarget(address=addr, user=u, port=port))
                else:
                    targets.append(HostTarget(address=h, user=user, port=port))
        else:
            nodes = discover_mesh_nodes(
                provider=str(args.get("provider") or DEFAULT_MESH_PROVIDER),
                online_only=True,
                include_self=False,
            )
            targets = [
                HostTarget(address=n.ipv4, name=n.hostname, user=user, port=port)
                for n in nodes
                if n.ipv4
            ]
        results = run_dsh(
            targets,
            command,
            concurrency=int(args.get("concurrency", 10)),
            timeout=int(args.get("timeout", 30)),
            shell_mode=shell_mode,
        )
        return [{"type": "text", "text": json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False)}]

    if name == "dsh_copy":
        port = int(args.get("port", 22))
        user = args.get("user")
        targets = []
        for h in args["hosts"]:
            if "@" in h:
                u, addr = h.split("@", 1)
                targets.append(HostTarget(address=addr, user=u, port=port))
            else:
                targets.append(HostTarget(address=h, user=user, port=port))
        results = run_dsh_copy(
            targets,
            str(args["src"]),
            str(args["dst"]),
            recursive=bool(args.get("recursive", False)),
            timeout=int(args.get("timeout", 60)),
        )
        return [{"type": "text", "text": json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False)}]

    if name == "remote_gui_backends":
        return [{"type": "text", "text": json.dumps(list_remote_backends(), indent=2, ensure_ascii=False)}]

    if name == "remote_gui_connect":
        msg = connect_remote_session(
            str(args["target"]),
            app=str(args.get("app") or DEFAULT_REMOTE_APP),
            force=bool(args.get("force", False)),
        )
        return [{"type": "text", "text": msg}]

    if name == "remote_gui_screenshot":
        app = str(args.get("app") or DEFAULT_REMOTE_APP)
        raw_out = args.get("output_path")
        out = Path(str(raw_out)) if raw_out else (Path(tempfile.gettempdir()) / f"ts_dsh_{app}.png")
        saved = capture_remote_screen(
            out,
            app=app,
            window_only=bool(args.get("window_only", True)),
            activate=bool(args.get("activate", True)),
        )
        blocks: List[Dict[str, Any]] = [
            {"type": "text", "text": json.dumps({"app": app, "path": str(saved)}, ensure_ascii=False)}
        ]
        if args.get("return_base64"):
            b64 = base64.b64encode(saved.read_bytes()).decode("ascii")
            blocks.append({"type": "image", "data": b64, "mimeType": "image/png"})
        return blocks

    if name == "remote_gui_action":
        app = str(args.get("app") or DEFAULT_REMOTE_APP)
        act = str(args["action"])
        if act == "focus":
            app_name = focus_remote_app(app)
            return [{"type": "text", "text": f"Focused {app_name}"}]
        if act == "bounds":
            b = get_remote_window_bounds(app)
            return [{"type": "text", "text": json.dumps(b.to_dict(), indent=2)}]
        if act == "click":
            ax, ay = send_remote_click(
                float(args["x"]),
                float(args["y"]),
                app=app,
                button=str(args.get("button", "left")),
                clicks=int(args.get("clicks", 1)),
                normalized=bool(args.get("normalized", True)),
                relative=bool(args.get("relative", False)),
            )
            return [{"type": "text", "text": json.dumps({"clicked": [ax, ay], "app": app})}]
        if act == "drag":
            start_pt, end_pt = send_remote_drag(
                float(args["x"]),
                float(args["y"]),
                float(args["end_x"]),
                float(args["end_y"]),
                app=app,
                normalized=bool(args.get("normalized", True)),
                relative=bool(args.get("relative", False)),
            )
            return [{"type": "text", "text": json.dumps({"drag_from": start_pt, "drag_to": end_pt, "app": app})}]
        if act == "type":
            send_remote_text(
                str(args["text"]),
                app=app,
                press_enter=bool(args.get("enter", False)),
            )
            return [{"type": "text", "text": f"Typed text into {app}"}]
        if act == "key":
            send_remote_key(str(args["key"]), app=app)
            return [{"type": "text", "text": f"Sent key {args['key']!r} to {app}"}]
        if act == "macro":
            logs = run_remote_macro(
                list(args.get("steps") or []),
                default_app=app,
                dry_run=bool(args.get("dry_run", False)),
            )
            return [{"type": "text", "text": "\n".join(logs)}]
        raise ValueError(f"Unsupported remote_gui_action: {act!r}")

    raise KeyError(f"Unknown MCP tool: {name!r}")


def handle_jsonrpc_message(
    msg: Dict[str, Any],
    *,
    enabled_addons: Optional[Iterable[str]] = None,
) -> Optional[Dict[str, Any]]:
    """Process a single JSON-RPC 2.0 request/notification and return response dict (or None for notifications)."""
    method = msg.get("method", "")
    req_id = msg.get("id")

    if "id" not in msg:
        return None

    if method == "initialize":
        client_proto = (msg.get("params") or {}).get("protocolVersion") or PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "ts-parsec-dsh", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        tools = get_effective_mcp_tools(enabled_addons)
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

    if method == "tools/call":
        params = msg.get("params") or {}
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") or {}
        try:
            content = execute_tool(tool_name, tool_args, enabled_addons=enabled_addons)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": content, "isError": False},
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error executing {tool_name}: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message(stream: BinaryIO) -> Tuple[Optional[Dict[str, Any]], str]:
    while True:
        line = stream.readline()
        if not line:
            return None, "ndjson"
        stripped = line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            return json.loads(body.decode("utf-8")), "content-length"

        return json.loads(stripped.decode("utf-8")), "ndjson"


def _write_message(stream: BinaryIO, payload: Dict[str, Any], framing: str) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stream.write(header + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def serve_stdio(
    stdin: Optional[BinaryIO] = None,
    stdout: Optional[BinaryIO] = None,
    *,
    enabled_addons: Optional[Iterable[str]] = None,
) -> int:
    """Run the MCP stdio loop until EOF."""
    resolved_addons = list(enabled_addons) if enabled_addons is not None else parse_enabled_addons()
    in_stream = stdin or sys.stdin.buffer
    out_stream = stdout or sys.stdout.buffer
    while True:
        msg, framing = _read_message(in_stream)
        if msg is None:
            return 0
        resp = handle_jsonrpc_message(msg, enabled_addons=resolved_addons)
        if resp is not None:
            _write_message(out_stream, resp, framing)
