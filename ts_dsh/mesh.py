"""Unified virtual mesh network discovery (Tailscale primary + ZeroTier/NetBird/EasyTier/WireGuard) across Win7/10/11/macOS/Linux."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple


SUPPORTED_MESH_PROVIDERS = (
    "tailscale",
    "headscale",
    "zerotier",
    "netbird",
    "easytier",
    "wireguard",
)
DEFAULT_MESH_PROVIDER = "tailscale"


@dataclass
class MeshNode:
    """Normalized peer representation across virtual mesh VPN tools."""

    hostname: str
    ipv4: str
    ipv6: str = ""
    dns_name: str = ""
    os: str = ""
    online: bool = False
    is_self: bool = False
    provider: str = DEFAULT_MESH_PROVIDER
    relay: str = ""
    cur_addr: str = ""
    tags: List[str] = field(default_factory=list)
    open_ports: Dict[int, bool] = field(default_factory=dict)
    peer_id: str = ""

    @property
    def link_mode(self) -> str:
        """Identify whether peer traffic is P2P direct or relayed (e.g. Tailscale DERP / NetBird TURN)."""
        if self.is_self:
            return "local"
        if not self.online:
            return "offline"
        if self.cur_addr:
            return "direct"
        if self.relay:
            return f"relay:{self.relay}"
        return "overlay"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["link_mode"] = self.link_mode
        return d


def _which_candidates(candidates: Iterable[Optional[str]]) -> Optional[str]:
    for c in candidates:
        if not c:
            continue
        expanded = os.path.expandvars(os.path.expanduser(c))
        resolved = shutil.which(expanded)
        if resolved:
            return resolved
        if os.path.isfile(expanded) and (os.name == "nt" or os.access(expanded, os.X_OK)):
            return expanded
    return None


def find_provider_binary(provider: str) -> Optional[str]:
    """Locate the CLI binary for a given mesh VPN provider on Win7/Win10/Win11/macOS/Linux."""
    p = provider.lower()
    if p in ("tailscale", "headscale"):
        return _which_candidates(
            [
                "tailscale",
                "tailscale.exe",
                "/usr/local/bin/tailscale",
                "/opt/homebrew/bin/tailscale",
                "/usr/bin/tailscale",
                "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
                r"%ProgramFiles%\Tailscale\tailscale.exe",
                r"%ProgramFiles(x86)%\Tailscale\tailscale.exe",
                # Legacy Tailscale <= 1.44.2 path on Windows 7
                r"%ProgramFiles%\Tailscale IPN\tailscale.exe",
                r"%ProgramFiles(x86)%\Tailscale IPN\tailscale.exe",
            ]
        )
    if p == "zerotier":
        return _which_candidates(
            [
                "zerotier-cli",
                "zerotier-cli.bat",
                "/usr/local/bin/zerotier-cli",
                "/Library/Application Support/ZeroTier/One/zerotier-cli",
                "/usr/sbin/zerotier-cli",
                r"%ProgramData%\ZeroTier\One\zerotier-cli.bat",
                r"%ProgramFiles(x86)%\ZeroTier\One\zerotier-cli.bat",
                r"%ProgramFiles%\ZeroTier\One\zerotier-cli.bat",
            ]
        )
    if p == "netbird":
        return _which_candidates(
            [
                "netbird",
                "netbird.exe",
                "/usr/local/bin/netbird",
                "/opt/homebrew/bin/netbird",
                "/usr/bin/netbird",
                r"%ProgramFiles%\NetBird\netbird.exe",
            ]
        )
    if p == "easytier":
        return _which_candidates(
            [
                "easytier-cli",
                "easytier-cli.exe",
                "/usr/local/bin/easytier-cli",
                "/opt/homebrew/bin/easytier-cli",
                r"%ProgramFiles%\EasyTier\easytier-cli.exe",
                r"%LocalAppData%\EasyTier\easytier-cli.exe",
            ]
        )
    if p == "wireguard":
        return _which_candidates(
            [
                "wg",
                "wg.exe",
                "/usr/bin/wg",
                "/usr/local/bin/wg",
                "/opt/homebrew/bin/wg",
                r"%ProgramFiles%\WireGuard\wg.exe",
                r"%ProgramFiles(x86)%\WireGuard\wg.exe",
            ]
        )
    raise ValueError(f"Unsupported mesh provider: {provider!r}")


def list_mesh_providers() -> List[Dict[str, Any]]:
    """Inspect installation and priority status of supported mesh VPN tools."""
    items: List[Dict[str, Any]] = []
    for name in SUPPORTED_MESH_PROVIDERS:
        binary = find_provider_binary(name)
        api_ready = name == "zerotier" and bool(
            os.environ.get("ZEROTIER_API_TOKEN") and os.environ.get("ZEROTIER_NETWORK_ID")
        )
        items.append(
            {
                "provider": name,
                "primary": name == DEFAULT_MESH_PROVIDER,
                "installed": bool(binary) or api_ready,
                "binary": binary or "",
                "api_configured": api_ready,
            }
        )
    return items


# ---------------------------------------------------------------------------
# 1. Tailscale / Headscale (Primary Engine)
# ---------------------------------------------------------------------------


def parse_tailscale_json(payload: Dict[str, Any], *, provider_override: Optional[str] = None) -> List[MeshNode]:
    """Parse `tailscale status --json` output (supports both Tailscale and Headscale)."""
    backend_state = str(payload.get("BackendState") or "Running")
    if backend_state in ("Stopped", "NeedsLogin", "NoState", "NeedsMachineAuth"):
        raise RuntimeError(
            f"Tailscale daemon is in state {backend_state!r}. Run `tailscale up` or re-authenticate."
        )
    control_url = str(payload.get("ControlURL") or "")
    detected_provider = provider_override or (
        "headscale"
        if control_url and "tailscale.com" not in control_url
        else "tailscale"
    )

    def _extract_ips(raw_ips: Iterable[str]) -> Tuple[str, str]:
        ipv4, ipv6 = "", ""
        for ip in raw_ips or []:
            if ":" in ip and not ipv6:
                ipv6 = ip
            elif "." in ip and not ipv4:
                ipv4 = ip
        return ipv4, ipv6

    nodes: List[MeshNode] = []
    self_info = payload.get("Self") or {}
    if self_info:
        v4, v6 = _extract_ips(self_info.get("TailscaleIPs", []))
        nodes.append(
            MeshNode(
                hostname=self_info.get("HostName", "self"),
                dns_name=(self_info.get("DNSName") or "").rstrip("."),
                ipv4=v4,
                ipv6=v6,
                os=(self_info.get("OS") or "").lower(),
                online=bool(self_info.get("Online", True)),
                is_self=True,
                provider=detected_provider,
                relay=self_info.get("Relay") or "",
                cur_addr=self_info.get("CurAddr") or "",
                tags=list(self_info.get("Tags") or []),
                peer_id=str(self_info.get("ID") or ""),
            )
        )

    for peer_key, peer_info in (payload.get("Peer") or {}).items():
        v4, v6 = _extract_ips(peer_info.get("TailscaleIPs", []))
        nodes.append(
            MeshNode(
                hostname=peer_info.get("HostName", ""),
                dns_name=(peer_info.get("DNSName") or "").rstrip("."),
                ipv4=v4,
                ipv6=v6,
                os=(peer_info.get("OS") or "").lower(),
                online=bool(peer_info.get("Online", False)),
                is_self=False,
                provider=detected_provider,
                relay=peer_info.get("Relay") or "",
                cur_addr=peer_info.get("CurAddr") or "",
                tags=list(peer_info.get("Tags") or []),
                peer_id=str(peer_info.get("ID") or peer_key),
            )
        )

    nodes.sort(key=lambda n: (not n.is_self, not n.online, n.hostname.lower()))
    return nodes


def _discover_tailscale(provider_label: str = "tailscale") -> List[MeshNode]:
    ts_bin = find_provider_binary("tailscale")
    if not ts_bin:
        raise FileNotFoundError("tailscale CLI not found.")
    proc = subprocess.run(
        [ts_bin, "status", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        timeout=10,
    )
    nodes = parse_tailscale_json(json.loads(proc.stdout))
    if provider_label == "headscale":
        return [n for n in nodes if n.provider == "headscale"]
    return nodes


# ---------------------------------------------------------------------------
# 2. ZeroTier (Local CLI + Optional ZeroTier Central REST API)
# ---------------------------------------------------------------------------


def parse_zerotier_members_api(members: List[Dict[str, Any]], self_node_id: str = "") -> List[MeshNode]:
    """Parse ZeroTier Central/Controller `/network/<id>/member` JSON array."""
    nodes: List[MeshNode] = []
    for m in members:
        cfg = m.get("config") or {}
        assigned = cfg.get("ipAssignments") or []
        ipv4 = next((ip for ip in assigned if "." in ip), "")
        ipv6 = next((ip for ip in assigned if ":" in ip), "")
        node_id = str(m.get("nodeId") or cfg.get("id") or "")
        name = str(m.get("name") or node_id or "zt-peer")
        if "online" in m:
            online = bool(m.get("online"))
        else:
            last_online_ms = int(m.get("lastOnline") or 0)
            online = (time.time() * 1000 - last_online_ms) < 180_000 if last_online_ms else False
        nodes.append(
            MeshNode(
                hostname=name,
                ipv4=ipv4,
                ipv6=ipv6,
                online=online,
                is_self=bool(self_node_id and node_id == self_node_id),
                provider="zerotier",
                cur_addr=str(m.get("physicalAddress") or ""),
                peer_id=node_id,
            )
        )
    return nodes


def parse_zerotier_cli(
    networks: List[Dict[str, Any]],
    peers: List[Dict[str, Any]],
) -> List[MeshNode]:
    """Parse `zerotier-cli listnetworks -j` and `zerotier-cli listpeers -j`."""
    nodes: List[MeshNode] = []
    for net in networks:
        assigned = [ip.split("/")[0] for ip in (net.get("assignedAddresses") or [])]
        ipv4 = next((ip for ip in assigned if "." in ip), "")
        ipv6 = next((ip for ip in assigned if ":" in ip), "")
        if ipv4 or ipv6:
            nodes.append(
                MeshNode(
                    hostname=str(net.get("name") or "zt-self"),
                    ipv4=ipv4,
                    ipv6=ipv6,
                    online=str(net.get("status") or "").upper() == "OK",
                    is_self=True,
                    provider="zerotier",
                    peer_id=str(net.get("nwid") or ""),
                )
            )
    for peer in peers:
        role = str(peer.get("role") or "").upper()
        if role == "PLANET":
            continue
        addr = str(peer.get("address") or "")
        paths = peer.get("paths") or []
        active_path = next((p for p in paths if p.get("active")), paths[0] if paths else {})
        phys = str(active_path.get("address") or "")
        lat = int(peer.get("latency") or -1)
        nodes.append(
            MeshNode(
                hostname=f"zt-{addr}" if addr else "zt-peer",
                ipv4="",
                online=lat >= 0 or bool(paths),
                is_self=False,
                provider="zerotier",
                cur_addr=phys,
                peer_id=addr,
            )
        )
    return nodes


def _discover_zerotier() -> List[MeshNode]:
    token = os.environ.get("ZEROTIER_API_TOKEN", "").strip()
    nwid = os.environ.get("ZEROTIER_NETWORK_ID", "").strip()
    base_url = os.environ.get("ZEROTIER_API_URL", "https://api.zerotier.com/api/v1").rstrip("/")

    if token and nwid:
        req = urllib.request.Request(
            f"{base_url}/network/{nwid}/member",
            headers={"Authorization": f"token {token}", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            members = json.loads(resp.read().decode("utf-8"))
        return parse_zerotier_members_api(members)

    zt_bin = find_provider_binary("zerotier")
    if not zt_bin:
        raise FileNotFoundError(
            "zerotier-cli not found and ZEROTIER_API_TOKEN/ZEROTIER_NETWORK_ID not set."
        )
    net_proc = subprocess.run(
        [zt_bin, "listnetworks", "-j"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        timeout=8,
    )
    peer_proc = subprocess.run(
        [zt_bin, "listpeers", "-j"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        timeout=8,
    )
    return parse_zerotier_cli(json.loads(net_proc.stdout), json.loads(peer_proc.stdout))


# ---------------------------------------------------------------------------
# 3. NetBird (`netbird status --json`)
# ---------------------------------------------------------------------------


def parse_netbird_json(payload: Dict[str, Any]) -> List[MeshNode]:
    """Parse `netbird status --json` output."""
    nodes: List[MeshNode] = []
    self_ip = str(payload.get("netbirdIp") or "").split("/")[0]
    self_fqdn = str(payload.get("fqdn") or "").rstrip(".")
    if self_ip or self_fqdn:
        nodes.append(
            MeshNode(
                hostname=self_fqdn.split(".")[0] if self_fqdn else "netbird-self",
                dns_name=self_fqdn,
                ipv4=self_ip,
                online=True,
                is_self=True,
                provider="netbird",
            )
        )

    peers_block = payload.get("peers") or {}
    for detail in peers_block.get("details") or []:
        fqdn = str(detail.get("fqdn") or "").rstrip(".")
        ip = str(detail.get("netbirdIp") or "").split("/")[0]
        status = str(detail.get("status") or "").lower()
        conn_type = str(detail.get("connectionType") or "")
        nodes.append(
            MeshNode(
                hostname=fqdn.split(".")[0] if fqdn else ip,
                dns_name=fqdn,
                ipv4=ip,
                online=status == "connected",
                is_self=False,
                provider="netbird",
                relay="relayed" if conn_type.lower() == "relayed" else "",
                cur_addr=str(detail.get("iceCandidateEndpoint", {}).get("remote") or "")
                if isinstance(detail.get("iceCandidateEndpoint"), dict)
                else "",
                peer_id=str(detail.get("publicKey") or ""),
            )
        )
    return nodes


def _discover_netbird() -> List[MeshNode]:
    nb_bin = find_provider_binary("netbird")
    if not nb_bin:
        raise FileNotFoundError("netbird CLI not found.")
    proc = subprocess.run(
        [nb_bin, "status", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        timeout=10,
    )
    return parse_netbird_json(json.loads(proc.stdout))


# ---------------------------------------------------------------------------
# 4. EasyTier (`easytier-cli -o json peer`)
# ---------------------------------------------------------------------------


def parse_easytier_json(entries: List[Dict[str, Any]]) -> List[MeshNode]:
    """Parse `easytier-cli -o json peer` JSON list."""
    nodes: List[MeshNode] = []
    for item in entries:
        ipv4 = str(item.get("ipv4") or "").split("/")[0]
        hostname = str(item.get("hostname") or ipv4 or "easytier-peer")
        cost = str(item.get("cost") or "").lower()
        is_self = cost == "local"
        nodes.append(
            MeshNode(
                hostname=hostname,
                ipv4=ipv4,
                online=True,
                is_self=is_self,
                provider="easytier",
                relay="" if cost in ("local", "p2p", "1") else cost,
                cur_addr=str(item.get("tunnel_proto") or ""),
                peer_id=str(item.get("id") or ""),
            )
        )
    return nodes


def _discover_easytier() -> List[MeshNode]:
    et_bin = find_provider_binary("easytier")
    if not et_bin:
        raise FileNotFoundError("easytier-cli not found.")
    proc = subprocess.run(
        [et_bin, "-o", "json", "peer"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        timeout=8,
    )
    return parse_easytier_json(json.loads(proc.stdout))


# ---------------------------------------------------------------------------
# 5. WireGuard (`wg show all dump` + optional peer alias map)
# ---------------------------------------------------------------------------


def parse_wireguard_dump(
    dump_text: str,
    *,
    alias_map: Optional[Dict[str, str]] = None,
    now_epoch: Optional[float] = None,
) -> List[MeshNode]:
    """Parse `wg show all dump` tab-separated output."""
    aliases = alias_map or {}
    now = now_epoch if now_epoch is not None else time.time()
    nodes: List[MeshNode] = []

    for raw_line in dump_text.splitlines():
        cols = raw_line.strip().split("\t")
        if len(cols) < 9:
            continue
        iface, pubkey, _psk, endpoint, allowed_ips, handshake_str = cols[:6]
        v4, v6 = "", ""
        for cidr in allowed_ips.split(","):
            ip = cidr.strip().split("/")[0]
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) and ip != "0.0.0.0" and not v4:
                v4 = ip
            elif ":" in ip and ip != "::" and not v6:
                v6 = ip
        try:
            handshake = int(handshake_str)
        except ValueError:
            handshake = 0
        online = handshake > 0 and (now - handshake) < 180
        short_key = pubkey[:8]
        name = aliases.get(pubkey) or aliases.get(v4) or f"wg-{iface}-{short_key}"
        nodes.append(
            MeshNode(
                hostname=name,
                ipv4=v4,
                ipv6=v6,
                online=online,
                is_self=False,
                provider="wireguard",
                cur_addr="" if endpoint == "(none)" else endpoint,
                peer_id=pubkey,
            )
        )
    return nodes


def _discover_wireguard() -> List[MeshNode]:
    wg_bin = find_provider_binary("wireguard")
    if not wg_bin:
        raise FileNotFoundError("wg CLI not found.")
    proc = subprocess.run(
        [wg_bin, "show", "all", "dump"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        timeout=8,
    )
    alias_path = Path(os.environ.get("TS_DSH_WG_PEERS", "~/.config/ts-dsh/wireguard_peers.json")).expanduser()
    aliases: Dict[str, str] = {}
    if alias_path.is_file():
        aliases = json.loads(alias_path.read_text(encoding="utf-8"))
    return parse_wireguard_dump(proc.stdout, alias_map=aliases)


# ---------------------------------------------------------------------------
# Unified Dispatcher & Port Probing
# ---------------------------------------------------------------------------


_DISCOVERERS: Dict[str, Callable[[], List[MeshNode]]] = {
    "tailscale": lambda: _discover_tailscale("tailscale"),
    "headscale": lambda: _discover_tailscale("headscale"),
    "zerotier": _discover_zerotier,
    "netbird": _discover_netbird,
    "easytier": _discover_easytier,
    "wireguard": _discover_wireguard,
}


def discover_mesh_nodes(
    *,
    provider: str = DEFAULT_MESH_PROVIDER,
    online_only: bool = False,
    os_filter: Optional[str] = None,
    include_self: bool = False,
    tag_filter: Optional[str] = None,
) -> List[MeshNode]:
    """Discover peers from Tailscale (default), a specific mesh VPN, or 'auto' (all installed)."""
    prov = provider.lower()
    raw_nodes: List[MeshNode] = []

    if prov == "auto":
        seen_keys: Set[Tuple[str, str]] = set()
        for candidate in ("tailscale", "zerotier", "netbird", "easytier", "wireguard"):
            try:
                discovered = _DISCOVERERS[candidate]()
            except (FileNotFoundError, subprocess.SubprocessError, urllib.error.URLError, OSError, ValueError):
                continue
            for n in discovered:
                dedup_key = (n.provider, n.ipv4 or n.peer_id or n.hostname)
                if dedup_key not in seen_keys:
                    seen_keys.add(dedup_key)
                    raw_nodes.append(n)
    else:
        if prov not in _DISCOVERERS:
            raise ValueError(
                f"Unknown provider {provider!r}. Choose from: auto, {', '.join(SUPPORTED_MESH_PROVIDERS)}"
            )
        raw_nodes = _DISCOVERERS[prov]()

    os_target = os_filter.lower() if os_filter else None
    filtered: List[MeshNode] = []
    for node in raw_nodes:
        if not include_self and node.is_self:
            continue
        if online_only and not node.online:
            continue
        if os_target and node.os != os_target:
            continue
        if tag_filter and tag_filter not in node.tags:
            continue
        filtered.append(node)
    return filtered


def probe_tcp_port(host: str, port: int, timeout: float = 1.5) -> bool:
    """Return True if TCP host:port accepts a connection within timeout."""
    if not host:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_mesh_node_ports(
    node: MeshNode,
    ports: Iterable[int] = (22, 3389, 5900, 5985),
    timeout: float = 1.5,
) -> Dict[int, bool]:
    """Probe common remote control TCP ports (SSH 22, RDP 3389, VNC 5900, WinRM 5985)."""
    results = {port: probe_tcp_port(node.ipv4, port, timeout=timeout) for port in ports}
    node.open_ports = results
    return results


def mesh_ping(target: str, *, provider: str = DEFAULT_MESH_PROVIDER, count: int = 1, timeout: int = 10) -> str:
    """Ping a peer via Tailscale overlay ping (primary) or cross-platform system ICMP ping fallback."""
    if provider.lower() in ("tailscale", "headscale"):
        ts_bin = find_provider_binary("tailscale")
        if ts_bin:
            proc = subprocess.run(
                [ts_bin, "ping", f"--c={count}", target],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            return (proc.stdout or proc.stderr or "").strip()

    ping_flag = "-n" if os.name == "nt" else "-c"
    proc = subprocess.run(
        ["ping", ping_flag, str(count), target],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return (proc.stdout or proc.stderr or "").strip()
