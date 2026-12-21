"""Optional modular addons package for ts-parsec-dsh.

Developers can selectively enable none, specific, or all addons via:
  - CLI flag: `ts-dsh mcp --addons vdd,wol,clipboard` or `--addons all`
  - Environment variable: `TS_DSH_ADDONS=vdd,wol,clipboard,http_mcp`
  - Direct CLI subcommands: `ts-dsh addon <vdd|wol|clipboard|http-mcp> ...`
  - Pip extras: `pip install "ts-parsec-dsh[vdd,wol,clipboard,http-mcp]"` or `pip install "ts-parsec-dsh[all]"`

Available Addons:
  - `vdd`       : Headless GPU Virtual Display Driver (VDD) deployment & management
  - `wol`       : Wake-on-LAN (direct UDP magic packet + Tailscale/mesh SSH jump-host relay)
  - `clipboard` : Explicit bi-directional clipboard sync (Win7/10/11, macOS, Linux) with size guards
  - `http_mcp`  : Authenticated HTTP/SSE + Streamable HTTP remote MCP server
"""

from __future__ import annotations

import os
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

AVAILABLE_ADDONS: Tuple[str, ...] = ("vdd", "wol", "clipboard", "http_mcp")

ADDON_DESCRIPTIONS: Dict[str, str] = {
    "vdd": "Headless GPU Virtual Display Driver (IddSampleDriver / usbmmidd / Xorg dummy / BetterDisplay)",
    "wol": "Wake-on-LAN (Direct UDP Magic Packet + Cross-Subnet Tailscale/Mesh SSH Relay)",
    "clipboard": "Cross-Platform Bi-Directional Clipboard Sync (Win7 PS2.0 -Sta / Win10-11 / macOS / Linux)",
    "http_mcp": "Hardened HTTP/SSE & Streamable HTTP Remote MCP Server (Bearer Token + Mesh IP Bind)",
}


def parse_enabled_addons(spec: Optional[str] = None) -> List[str]:
    """Resolve enabled addon names from an explicit comma-separated spec or TS_DSH_ADDONS env var."""
    raw = spec if spec is not None else os.environ.get("TS_DSH_ADDONS", "")
    tokens = [t.strip().lower().replace("-", "_") for t in raw.split(",") if t.strip()]
    if not tokens or tokens == ["none"]:
        return []
    if "all" in tokens:
        return list(AVAILABLE_ADDONS)
    resolved: List[str] = []
    seen: Set[str] = set()
    for tok in tokens:
        if tok not in AVAILABLE_ADDONS:
            raise ValueError(
                f"Unknown addon {tok!r}. Available addons: {', '.join(AVAILABLE_ADDONS)}, all"
            )
        if tok not in seen:
            seen.add(tok)
            resolved.append(tok)
    return resolved


def get_addon_mcp_tools(enabled: Iterable[str]) -> Tuple[List[Dict[str, Any]], Dict[str, Callable[[Dict[str, Any]], List[Dict[str, Any]]]]]:
    """Dynamically load MCP tool schemas and handlers ONLY for developer-selected addons."""
    tools: List[Dict[str, Any]] = []
    handlers: Dict[str, Callable[[Dict[str, Any]], List[Dict[str, Any]]]] = {}

    for name in enabled:
        if name == "vdd":
            from ts_dsh_addons.vdd import VDD_MCP_TOOLS, execute_vdd_mcp_tool

            for t in VDD_MCP_TOOLS:
                tools.append(t)
                handlers[t["name"]] = lambda args, _n=t["name"]: execute_vdd_mcp_tool(_n, args)
        elif name == "wol":
            from ts_dsh_addons.wol import WOL_MCP_TOOLS, execute_wol_mcp_tool

            for t in WOL_MCP_TOOLS:
                tools.append(t)
                handlers[t["name"]] = lambda args, _n=t["name"]: execute_wol_mcp_tool(_n, args)
        elif name == "clipboard":
            from ts_dsh_addons.clipboard import CLIPBOARD_MCP_TOOLS, execute_clipboard_mcp_tool

            for t in CLIPBOARD_MCP_TOOLS:
                tools.append(t)
                handlers[t["name"]] = lambda args, _n=t["name"]: execute_clipboard_mcp_tool(_n, args)
        # Note: `http_mcp` is a server transport mode rather than a callable tool inside stdio MCP.

    return tools, handlers
