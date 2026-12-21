"""Addon: Wake-on-LAN (Direct UDP Magic Packet + Cross-Subnet Tailscale/Mesh SSH Jump-Host Relay)."""

from __future__ import annotations

import json
import re
import socket
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ts_dsh.mesh import probe_tcp_port
from ts_dsh.runner import HostTarget, execute_one
from ts_dsh.security import require_write_permission, write_audit_log


def normalize_mac(mac: str) -> bytes:
    """Validate a MAC address (AA:BB:CC:DD:EE:FF, AA-BB-..., or AABB.CCDD.EEFF) and return 6 raw bytes."""
    hex_only = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(hex_only) != 12:
        raise ValueError(f"Invalid MAC address {mac!r}: expected 12 hex digits.")
    return bytes.fromhex(hex_only)


def build_magic_packet(mac: str, *, secure_on_hex: Optional[str] = None) -> bytes:
    """Construct an IEEE 802.3 Wake-on-LAN magic packet (102 bytes, or 108 bytes with SecureOn password)."""
    mac_bytes = normalize_mac(mac)
    packet = b"\xff" * 6 + mac_bytes * 16
    if secure_on_hex:
        clean_pw = re.sub(r"[^0-9a-fA-F]", "", secure_on_hex)
        if len(clean_pw) not in (8, 12):
            raise ValueError("SecureOn password must be 4 or 6 hex bytes (8 or 12 hex chars).")
        packet += bytes.fromhex(clean_pw)
    return packet


def send_magic_packet_local(
    mac: str,
    *,
    broadcast: str = "255.255.255.255",
    port: int = 9,
    interface_ip: str = "",
    secure_on_hex: Optional[str] = None,
    count: int = 3,
) -> Dict[str, Any]:
    """Broadcast WoL magic packet directly from the local machine."""
    require_write_permission("wol_wake")
    payload = build_magic_packet(mac, secure_on_hex=secure_on_hex)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if interface_ip:
            sock.bind((interface_ip, 0))
        for _ in range(max(1, count)):
            sock.sendto(payload, (broadcast, port))
    write_audit_log("wol_local", {"mac": mac, "broadcast": broadcast, "port": port})
    return {
        "mode": "local_udp",
        "mac": mac,
        "broadcast": broadcast,
        "port": port,
        "packets_sent": max(1, count),
        "packet_bytes": len(payload),
    }


def send_magic_packet_via_relay(
    mac: str,
    relay_host: str,
    *,
    broadcast: str = "255.255.255.255",
    port: int = 9,
    relay_os: str = "auto",
    ssh_port: int = 22,
    identity_file: Optional[str] = None,
) -> Dict[str, Any]:
    """Wake an offline PC across the internet by bouncing the WoL broadcast off an online Tailscale/mesh peer on the same LAN."""
    require_write_permission("wol_relay_wake")
    payload_hex = build_magic_packet(mac).hex()

    if "@" in relay_host:
        user, addr = relay_host.split("@", 1)
        target = HostTarget(address=addr, user=user, port=ssh_port, identity_file=identity_file)
    else:
        target = HostTarget(address=relay_host, port=ssh_port, identity_file=identity_file)

    if relay_os.lower() in ("windows", "win7", "win10", "win11"):
        # Compatible with Win7 PowerShell 2.0 through Win11!
        ps_cmd = (
            f"$hex='{payload_hex}'; "
            "$bytes = New-Object byte[] ($hex.Length / 2); "
            "for($i=0; $i -lt $bytes.Length; $i++){ $bytes[$i] = [Convert]::ToByte($hex.Substring($i*2,2),16) }; "
            "$udp = New-Object System.Net.Sockets.UdpClient; "
            "$udp.EnableBroadcast = $true; "
            f"[void]$udp.Send($bytes, $bytes.Length, '{broadcast}', {int(port)}); "
            "$udp.Close(); Write-Output 'wol_relay_sent'"
        )
        res = execute_one(target, ps_cmd, timeout=15, shell_mode="powershell")
    else:
        py_script = (
            "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
            "s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1); "
            f"p=bytes.fromhex('{payload_hex}'); "
            f"[s.sendto(p,('{broadcast}',{int(port)})) for _ in range(3)]; "
            "print('wol_relay_sent')"
        )
        py_cmd = f"(command -v python3 || command -v python) >/dev/null && $(command -v python3 || command -v python) -c \"{py_script}\""
        res = execute_one(target, py_cmd, timeout=15)

    write_audit_log("wol_relay", {"mac": mac, "relay": relay_host, "broadcast": broadcast, "ok": res.ok})
    return {
        "mode": "mesh_ssh_relay",
        "mac": mac,
        "relay_host": relay_host,
        "broadcast": broadcast,
        "port": port,
        "ok": res.ok,
        "stdout": res.stdout.strip(),
        "stderr": res.stderr.strip(),
    }


def wait_for_host_awake(
    target_ip: str,
    *,
    probe_ports: List[int] = [3389, 22],
    timeout_sec: int = 90,
    interval_sec: float = 3.0,
) -> Dict[str, Any]:
    """Poll target Tailscale/mesh IP until one of its management ports comes online."""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        for p in probe_ports:
            if probe_tcp_port(target_ip, p, timeout=1.5):
                return {"awake": True, "ip": target_ip, "open_port": p}
        time.sleep(interval_sec)
    return {"awake": False, "ip": target_ip, "open_port": None}


def load_wol_inventory(path: Path) -> Dict[str, Dict[str, Any]]:
    """Load named MAC inventory JSON (`{"hosts": {"office-pc": {"mac": "...", "ip": "...", "relay": "..."}}}`)."""
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return dict(data.get("hosts") or data)


WOL_MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "addon_wol_wake",
        "description": (
            "[Optional Addon: wol] Wake a powered-off machine via Wake-on-LAN magic packet "
            "(either direct local UDP broadcast or relayed via an online Tailscale/mesh jump host on the target LAN)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mac": {"type": "string", "description": "Target NIC MAC address (e.g. AA:BB:CC:DD:EE:FF)."},
                "broadcast": {"type": "string", "default": "255.255.255.255"},
                "port": {"type": "integer", "default": 9},
                "relay_host": {
                    "type": "string",
                    "description": "Optional online Tailscale/mesh jump host (user@100.x.y.z) on the target's LAN.",
                },
                "relay_os": {
                    "type": "string",
                    "enum": ["auto", "linux", "macos", "windows"],
                    "default": "auto",
                },
                "wait_ip": {
                    "type": "string",
                    "description": "Optional target Tailscale/mesh IP to poll after sending magic packet.",
                },
                "wait_timeout_sec": {"type": "integer", "default": 60},
            },
            "required": ["mac"],
            "additionalProperties": False,
        },
    }
]


def execute_wol_mcp_tool(name: str, args: Dict[str, Any]) -> List[Dict[str, Any]]:
    if name != "addon_wol_wake":
        raise KeyError(name)
    mac = str(args["mac"])
    bcast = str(args.get("broadcast", "255.255.255.255"))
    port = int(args.get("port", 9))
    relay = str(args.get("relay_host") or "").strip()

    if relay:
        result = send_magic_packet_via_relay(
            mac,
            relay,
            broadcast=bcast,
            port=port,
            relay_os=str(args.get("relay_os", "auto")),
        )
    else:
        result = send_magic_packet_local(mac, broadcast=bcast, port=port)

    wait_ip = str(args.get("wait_ip") or "").strip()
    if wait_ip:
        result["wait_result"] = wait_for_host_awake(
            wait_ip,
            timeout_sec=int(args.get("wait_timeout_sec", 60)),
        )
    return [{"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)}]
