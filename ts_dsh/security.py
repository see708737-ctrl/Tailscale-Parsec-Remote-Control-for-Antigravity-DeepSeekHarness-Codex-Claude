"""Security guards, SSH host-key policy negotiation, target CIDR validation, and audit logging."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Optional


# Virtual mesh & private IPv4/IPv6 ranges allowed by default to prevent SSRF / data exfiltration
_ALLOWED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),   # Tailscale / NetBird / CGNAT mesh range
    ipaddress.ip_network("10.0.0.0/8"),       # ZeroTier / EasyTier / WireGuard / RFC1918
    ipaddress.ip_network("172.16.0.0/12"),    # ZeroTier / Docker / RFC1918
    ipaddress.ip_network("192.168.0.0/16"),   # ZeroTier / LAN / RFC1918
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback
    ipaddress.ip_network("fd7a:115c:a1e0::/48"),  # Tailscale IPv6 ULA
    ipaddress.ip_network("fc00::/7"),         # Unique Local IPv6 (Mesh / WireGuard)
    ipaddress.ip_network("::1/128"),          # IPv6 Loopback
)

# High-risk destructive command patterns blocked when TS_DSH_SAFE_EXEC=1 (enabled by default in MCP)
_DESTRUCTIVE_PATTERNS = (
    re.compile(r"(?:^|[;&|]\s*)rm\s+-[rf]{1,4}\s+/(?:\s|$|\*)"),
    re.compile(r"(?:^|[;&|]\s*)mkfs(?:\.[a-z0-9]+)?\s+"),
    re.compile(r"(?:^|[;&|]\s*)dd\s+.*of=/dev/(?:sd|nvme|vd|disk)"),
    re.compile(r"\bFormat-Volume\b", re.IGNORECASE),
    re.compile(r"\bformat\s+[a-zA-Z]:", re.IGNORECASE),
)

_OPENSSH_POLICY_CACHE: Dict[str, str] = {}


def is_readonly_mode() -> bool:
    """Return True when TS_DSH_READONLY=1 is active (blocks exec, copy, GUI input, VDD install)."""
    return os.environ.get("TS_DSH_READONLY", "").strip().lower() in ("1", "true", "yes")


def require_write_permission(operation: str) -> None:
    """Raise PermissionError if the toolkit is running in read-only mode."""
    if is_readonly_mode():
        raise PermissionError(
            f"Operation {operation!r} blocked because TS_DSH_READONLY=1 is enabled."
        )


def is_allowed_target_address(host: str, *, allow_public: Optional[bool] = None) -> bool:
    """Verify target IP/hostname belongs to a virtual mesh or private network unless public targets are enabled."""
    if allow_public is None:
        allow_public = os.environ.get("TS_DSH_ALLOW_PUBLIC_TARGETS", "").strip().lower() in ("1", "true", "yes")
    if allow_public:
        return True

    clean = host.strip().strip("[]")
    if not clean:
        return False

    try:
        ip_obj = ipaddress.ip_address(clean)
        return any(ip_obj in net for net in _ALLOWED_NETWORKS)
    except ValueError:
        # Hostname: allow Tailscale MagicDNS (.ts.net), NetBird (.netbird.cloud / .internal), local mDNS, or single-label mesh names
        lower = clean.lower()
        if "." not in lower:
            return True
        allowed_suffixes = (".ts.net", ".tailscale.net", ".netbird.cloud", ".netbird.selfhosted", ".local", ".lan", ".internal")
        return lower.endswith(allowed_suffixes)


def enforce_target_policy(host: str, *, allow_public: Optional[bool] = None) -> None:
    """Raise PermissionError if target address violates the mesh/private CIDR guard."""
    if not is_allowed_target_address(host, allow_public=allow_public):
        raise PermissionError(
            f"Target {host!r} is outside virtual mesh / private subnets. "
            "Set TS_DSH_ALLOW_PUBLIC_TARGETS=1 or pass --allow-public-targets to override."
        )


def validate_command_safety(command: str, *, enforce_guard: bool = True) -> None:
    """Check read-only mode and block catastrophic disk-wipe commands in automated/MCP flows."""
    require_write_permission("dsh_exec")
    if not enforce_guard:
        return
    if os.environ.get("TS_DSH_DISABLE_CMD_GUARD", "").strip() in ("1", "true"):
        return
    for pat in _DESTRUCTIVE_PATTERNS:
        if pat.search(command):
            raise PermissionError(
                f"Command blocked by safety guard (matched destructive pattern {pat.pattern!r}). "
                "Set TS_DSH_DISABLE_CMD_GUARD=1 if intentional."
            )


def negotiate_ssh_host_key_policy(ssh_binary: str = "ssh", requested: Optional[str] = None) -> str:
    """Select 'accept-new' (TOFU) on OpenSSH >= 7.6, falling back to 'no' only on legacy Win7/CentOS OpenSSH."""
    env_override = requested or os.environ.get("TS_DSH_SSH_HOST_KEY_POLICY", "").strip()
    if env_override in ("yes", "accept-new", "no"):
        return env_override

    if ssh_binary in _OPENSSH_POLICY_CACHE:
        return _OPENSSH_POLICY_CACHE[ssh_binary]

    policy = "accept-new"
    try:
        proc = subprocess.run([ssh_binary, "-V"], capture_output=True, text=True, timeout=3)
        banner = f"{proc.stdout} {proc.stderr}"
        match = re.search(r"OpenSSH[_A-Za-z]*([0-9]+)\.([0-9]+)", banner)
        if match:
            major, minor = int(match.group(1)), int(match.group(2))
            if (major, minor) < (7, 6):
                policy = "no"
    except (OSError, subprocess.SubprocessError):
        pass

    _OPENSSH_POLICY_CACHE[ssh_binary] = policy
    return policy


def secure_file_chmod(path: Path, mode: int = 0o600) -> None:
    """Restrict sensitive files (screenshots, tokens, audit logs) to owner-only on POSIX."""
    if os.name != "nt" and path.exists():
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def write_audit_log(event: str, details: Dict[str, Any], log_path: Optional[Path] = None) -> None:
    """Append a structured JSONL audit event when TS_DSH_AUDIT_LOG or explicit path is configured."""
    raw_env = os.environ.get("TS_DSH_AUDIT_LOG", "").strip()
    target = log_path or (Path(raw_env).expanduser() if raw_env else None)
    if target is None:
        return
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "ts": round(time.time(), 3),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": event,
            "details": details,
        }
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        secure_file_chmod(target, 0o600)
    except OSError:
        pass
