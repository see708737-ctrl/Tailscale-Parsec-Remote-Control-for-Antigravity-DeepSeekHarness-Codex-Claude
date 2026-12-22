"""Fast SSH discovery, ~/.ssh/config alias resolution, ControlMaster pooling, and Anti-Parsec Linux guard."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ts_dsh.mesh import DEFAULT_MESH_PROVIDER, MeshNode, discover_mesh_nodes, probe_tcp_port
from ts_dsh.runner import CommandResult, HostTarget, execute_one, get_mux_socket_dir


@dataclass
class SshConfigHost:
    """Parsed Host block from ~/.ssh/config."""

    alias: str
    hostname: str = ""
    user: Optional[str] = None
    port: int = 22
    identity_file: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def parse_ssh_config(config_path: Optional[Path] = None) -> Dict[str, SshConfigHost]:
    """Parse concrete (non-wildcard) Host aliases from ~/.ssh/config and Include files."""
    root_cfg = config_path or (Path.home() / ".ssh" / "config")
    if not root_cfg.is_file():
        return {}

    files_to_read: List[Path] = [root_cfg]
    # Collect simple Include directives from top-level ~/.ssh/config
    try:
        for raw_line in root_cfg.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "include":
                pattern = os.path.expanduser(parts[1].strip("\"'"))
                inc_path = Path(pattern)
                if not inc_path.is_absolute():
                    inc_path = root_cfg.parent / pattern
                for matched in sorted(inc_path.parent.glob(inc_path.name)):
                    if matched.is_file() and matched not in files_to_read:
                        files_to_read.append(matched)
    except OSError:
        return {}

    hosts: Dict[str, SshConfigHost] = {}
    current_aliases: List[str] = []

    for cfg_file in files_to_read:
        try:
            lines = cfg_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        current_aliases = []
        for raw in lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "=" in stripped and not stripped.lower().startswith("host "):
                key_part, val_part = stripped.split("=", 1)
                key, val = key_part.strip().lower(), val_part.strip().strip("\"'")
            else:
                tokens = stripped.split(None, 1)
                if len(tokens) != 2:
                    continue
                key, val = tokens[0].lower(), tokens[1].strip().strip("\"'")

            if key == "host":
                current_aliases = [
                    a for a in val.split() if "*" not in a and "?" not in a and not a.startswith("!")
                ]
                for alias in current_aliases:
                    hosts.setdefault(alias, SshConfigHost(alias=alias))
            elif current_aliases:
                for alias in current_aliases:
                    entry = hosts[alias]
                    if key == "hostname" and not entry.hostname:
                        entry.hostname = val
                    elif key == "user" and not entry.user:
                        entry.user = val
                    elif key == "port" and val.isdigit():
                        entry.port = int(val)
                    elif key == "identityfile" and not entry.identity_file:
                        entry.identity_file = os.path.expanduser(val)

    return hosts


def list_linux_candidates(
    *,
    provider: str = DEFAULT_MESH_PROVIDER,
    online_only: bool = False,
    probe_ssh: bool = True,
) -> List[Dict[str, Any]]:
    """Discover all Linux mesh nodes AND concrete ~/.ssh/config aliases (even if Tailscale is stopped)."""
    ssh_aliases = parse_ssh_config()
    ip_to_alias = {cfg.hostname: alias for alias, cfg in ssh_aliases.items() if cfg.hostname}
    seen_ips: set[str] = set()

    try:
        nodes = discover_mesh_nodes(
            provider=provider,
            online_only=online_only,
            os_filter="linux",
            include_self=False,
        )
    except (FileNotFoundError, RuntimeError, subprocess.SubprocessError, OSError):
        nodes = []

    items: List[Dict[str, Any]] = []
    for n in nodes:
        if n.ipv4:
            seen_ips.add(n.ipv4)
        ssh_open = probe_tcp_port(n.ipv4, 22, timeout=1.2) if (probe_ssh and n.online and n.ipv4) else False
        alias = ip_to_alias.get(n.ipv4, "")
        items.append(
            {
                "hostname": n.hostname,
                "dns_name": n.dns_name,
                "ipv4": n.ipv4,
                "provider": n.provider,
                "online": n.online,
                "link_mode": n.link_mode,
                "ssh_port_22_open": ssh_open,
                "ssh_config_alias": alias,
            }
        )

    # Also surface ~/.ssh/config Host entries not already listed (works even when Tailscale is stopped!)
    for alias, cfg in ssh_aliases.items():
        addr = cfg.hostname or alias
        if addr in seen_ips:
            continue
        ssh_open = probe_tcp_port(addr, cfg.port, timeout=1.0) if probe_ssh else False
        if online_only and not ssh_open:
            continue
        items.append(
            {
                "hostname": alias,
                "dns_name": addr,
                "ipv4": addr,
                "provider": "ssh-config",
                "online": ssh_open,
                "link_mode": "direct" if ssh_open else "configured",
                "ssh_port_22_open": ssh_open,
                "ssh_config_alias": alias,
            }
        )
    return items


def resolve_linux_target(
    target: str = "auto",
    *,
    user: Optional[str] = None,
    port: Optional[int] = None,
    identity_file: Optional[str] = None,
    provider: str = DEFAULT_MESH_PROVIDER,
    ssh_config_path: Optional[Path] = None,
) -> HostTarget:
    """Resolve 'auto', a ~/.ssh/config alias, a partial hostname, or an IP into a fast SSH HostTarget."""
    raw = (target or "auto").strip()
    explicit_user: Optional[str] = user
    if "@" in raw and raw.lower() != "auto":
        explicit_user, raw = raw.split("@", 1)

    ssh_aliases = parse_ssh_config(ssh_config_path)

    # 1. Exact match in ~/.ssh/config (e.g. `home-linux`)
    if raw in ssh_aliases:
        cfg = ssh_aliases[raw]
        return HostTarget(
            address=cfg.hostname or cfg.alias,
            name=cfg.alias,
            user=explicit_user or cfg.user,
            port=port or cfg.port,
            identity_file=identity_file or cfg.identity_file,
            os_hint="linux",
        )

    # 2. Query virtual mesh Linux nodes
    linux_nodes: List[MeshNode] = []
    try:
        linux_nodes = discover_mesh_nodes(
            provider=provider,
            online_only=False,
            os_filter="linux",
            include_self=False,
        )
    except (FileNotFoundError, RuntimeError, subprocess.SubprocessError, OSError):
        linux_nodes = []

    if raw.lower() in ("auto", "linux", ""):
        online_linux = [n for n in linux_nodes if n.online and n.ipv4]
        if not online_linux:
            # Fallback to any reachable ~/.ssh/config alias (e.g. LAN host or when Tailscale daemon is stopped)
            for alias, cfg in ssh_aliases.items():
                addr = cfg.hostname or alias
                if probe_tcp_port(addr, port or cfg.port, timeout=1.0):
                    return HostTarget(
                        address=addr,
                        name=alias,
                        user=explicit_user or cfg.user,
                        port=port or cfg.port,
                        identity_file=identity_file or cfg.identity_file,
                        os_hint="linux",
                    )
            offline_names = [f"{n.hostname} ({n.ipv4})" for n in linux_nodes]
            hint = f" Offline Linux nodes seen: {', '.join(offline_names)}." if offline_names else ""
            raise RuntimeError(
                f"No online Linux nodes found in {provider} mesh or ~/.ssh/config.{hint} "
                "Ensure Tailscale is running (`tailscale up`), power on the Linux host, or pass an explicit IP/alias."
            )
        # Prefer the first online Linux node whose port 22 responds immediately
        chosen = online_linux[0]
        for cand in online_linux:
            if probe_tcp_port(cand.ipv4, port or 22, timeout=1.0):
                chosen = cand
                break
        matched_cfg = next((c for c in ssh_aliases.values() if c.hostname == chosen.ipv4), None)
        return HostTarget(
            address=chosen.ipv4,
            name=chosen.hostname,
            user=explicit_user or (matched_cfg.user if matched_cfg else None),
            port=port or (matched_cfg.port if matched_cfg else 22),
            identity_file=identity_file or (matched_cfg.identity_file if matched_cfg else None),
            os_hint="linux",
        )

    # 3. Exact or case-insensitive / substring match against mesh Linux hostnames, DNS names, or IPs
    lower_q = raw.lower()
    for matcher in (
        lambda n: n.ipv4 == raw or n.hostname.lower() == lower_q or n.dns_name.lower() == lower_q,
        lambda n: lower_q in n.hostname.lower() or lower_q in n.dns_name.lower(),
    ):
        for n in linux_nodes:
            if matcher(n) and n.ipv4:
                matched_cfg = next((c for c in ssh_aliases.values() if c.hostname == n.ipv4), None)
                return HostTarget(
                    address=n.ipv4,
                    name=n.hostname,
                    user=explicit_user or (matched_cfg.user if matched_cfg else None),
                    port=port or (matched_cfg.port if matched_cfg else 22),
                    identity_file=identity_file or (matched_cfg.identity_file if matched_cfg else None),
                    os_hint="linux",
                )

    # 4. Direct IP / hostname fallback
    return HostTarget(
        address=raw,
        name=raw,
        user=explicit_user,
        port=port or 22,
        identity_file=identity_file,
        os_hint="linux",
    )


def fast_linux_exec(
    command: str,
    *,
    target: str = "auto",
    user: Optional[str] = None,
    port: Optional[int] = None,
    identity_file: Optional[str] = None,
    provider: str = DEFAULT_MESH_PROVIDER,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    timeout: int = 30,
    multiplex: bool = True,
    allow_public_targets: Optional[bool] = None,
) -> Dict[str, Any]:
    """Execute a command on a Linux host over persistent multiplexed SSH (bypasses Parsec/GUI overhead)."""
    resolved = resolve_linux_target(
        target,
        user=user,
        port=port,
        identity_file=identity_file,
        provider=provider,
    )

    effective_cmd = command
    if env:
        exports = " ".join(f"{k}={shlex.quote(str(v))}" for k, v in env.items() if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k))
        if exports:
            effective_cmd = f"export {exports}; {effective_cmd}"
    if cwd:
        effective_cmd = f"cd {shlex.quote(cwd)} && {effective_cmd}"

    result: CommandResult = execute_one(
        resolved,
        effective_cmd,
        timeout=timeout,
        connect_timeout=6,
        shell_mode="sh",
        multiplex=multiplex,
        allow_public_targets=allow_public_targets,
    )
    stderr_out = result.stderr
    if result.returncode == 255 and resolved.address.startswith("100."):
        try:
            discover_mesh_nodes(provider=provider, include_self=True)
        except RuntimeError as ts_err:
            stderr_out = f"{stderr_out.rstrip()}\n[Hint] {ts_err}".strip()

    mux_dir = get_mux_socket_dir()
    return {
        "transport": "ssh-multiplexed" if (multiplex and mux_dir is not None) else "ssh-direct",
        "parsec_bypassed": True,
        "resolved_host": resolved.label,
        "resolved_address": resolved.address,
        "ssh_user": resolved.user or "(default)",
        "port": resolved.port,
        "ok": result.ok,
        "returncode": result.returncode,
        "duration_sec": result.duration_sec,
        "stdout": result.stdout,
        "stderr": stderr_out,
    }


def is_known_linux_mesh_target(target: str, *, provider: str = "auto") -> Optional[MeshNode]:
    """Check whether `target` (IP, hostname, or MagicDNS) corresponds to a known Linux node in the mesh."""
    clean = target.strip().lower()
    if not clean or "://" in clean:
        return None
    if ":" in clean and not clean.startswith("["):
        clean = clean.split(":", 1)[0]
    try:
        nodes = discover_mesh_nodes(provider=provider, include_self=False)
    except Exception:  # noqa: BLE001
        return None

    for n in nodes:
        if n.os == "linux" and (
            clean == n.ipv4.lower()
            or clean == n.hostname.lower()
            or (n.dns_name and clean == n.dns_name.lower())
        ):
            return n
    return None


def generate_linux_ssh_config_snippet(
    *,
    provider: str = DEFAULT_MESH_PROVIDER,
    default_user: str = "root",
) -> str:
    """Generate an OpenSSH config block with ControlMaster pooling for all discovered Linux mesh nodes."""
    try:
        nodes = discover_mesh_nodes(provider=provider, os_filter="linux", include_self=False)
    except Exception:  # noqa: BLE001
        nodes = []

    mux_dir = get_mux_socket_dir() or Path("~/.ssh/cm").expanduser()
    lines = [
        "# Generated by ts-remote: Fast Multiplexed SSH for Linux Mesh Nodes",
        "# Paste into ~/.ssh/config or ~/.ssh/config.d/ts-remote-linux.conf",
    ]
    if not nodes:
        lines.append("# (No Linux nodes currently discovered in mesh)")
        return "\n".join(lines)

    for n in nodes:
        if not n.ipv4:
            continue
        safe_alias = re.sub(r"[^A-Za-z0-9._-]+", "-", n.hostname).strip("-").lower() or f"linux-{n.ipv4}"
        lines.extend(
            [
                f"\nHost {safe_alias}",
                f"    HostName {n.ipv4}",
                f"    User {default_user}",
                "    ControlMaster auto",
                f"    ControlPath {mux_dir}/%C",
                "    ControlPersist 10m",
                "    ServerAliveInterval 5",
                "    ServerAliveCountMax 3",
            ]
        )
    return "\n".join(lines)
