"""Tailscale compatibility facade over `ts_dsh.mesh` (Tailscale primary provider)."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from ts_dsh.mesh import (
    MeshNode as TailscaleNode,
    discover_mesh_nodes,
    find_provider_binary,
    mesh_ping,
    parse_tailscale_json,
    probe_mesh_node_ports,
    probe_tcp_port,
)


def find_tailscale_bin() -> str:
    """Locate the tailscale CLI binary on macOS/Linux/Windows."""
    path = find_provider_binary("tailscale")
    if not path:
        raise FileNotFoundError(
            "tailscale CLI not found in PATH or standard locations. "
            "Install Tailscale or add it to PATH."
        )
    return path


def parse_tailscale_status(payload: Dict[str, Any]) -> List[TailscaleNode]:
    """Parse `tailscale status --json` output into TailscaleNode records."""
    return parse_tailscale_json(payload, provider_override="tailscale")


def discover_nodes(
    *,
    online_only: bool = False,
    os_filter: Optional[str] = None,
    include_self: bool = False,
    tag_filter: Optional[str] = None,
) -> List[TailscaleNode]:
    """Query local tailscaled and return filtered TailscaleNode list."""
    return discover_mesh_nodes(
        provider="tailscale",
        online_only=online_only,
        os_filter=os_filter,
        include_self=include_self,
        tag_filter=tag_filter,
    )


def probe_node_ports(
    node: TailscaleNode,
    ports: Iterable[int] = (22, 3389, 5985),
    timeout: float = 1.5,
) -> Dict[int, bool]:
    """Probe common remote-management TCP ports on a Tailscale node."""
    return probe_mesh_node_ports(node, ports=ports, timeout=timeout)


def tailscale_ping(target: str, count: int = 1, timeout: int = 10) -> str:
    """Run `tailscale ping` to check direct vs DERP relay latency."""
    return mesh_ping(target, provider="tailscale", count=count, timeout=timeout)


__all__ = [
    "TailscaleNode",
    "discover_nodes",
    "find_tailscale_bin",
    "parse_tailscale_status",
    "probe_node_ports",
    "probe_tcp_port",
    "tailscale_ping",
]
