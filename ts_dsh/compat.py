"""OS detection, compatibility matrix, and doctor checks across Win7/Win10/Win11/macOS/Linux."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple


SUPPORTED_OS_TARGETS = ("win7", "win10", "win11", "macos", "linux")


@dataclass(frozen=True)
class HostOSProfile:
    """Detected operating system details for controller or host."""

    os_key: str  # win7, win10, win11, macos, linux
    family: str  # windows, macos, linux
    release: str
    version: str
    arch: str
    python_version: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def detect_local_os(
    *,
    system_override: Optional[str] = None,
    release_override: Optional[str] = None,
    version_override: Optional[str] = None,
) -> HostOSProfile:
    """Accurately identify Win7 vs Win10 vs Win11 vs macOS vs Linux."""
    sys_name = (system_override or platform.system()).lower()
    rel = release_override or platform.release()
    ver = version_override or platform.version()
    arch = platform.machine()
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    if sys_name in ("darwin", "macos"):
        return HostOSProfile(
            os_key="macos",
            family="macos",
            release=rel,
            version=ver,
            arch=arch,
            python_version=py_ver,
        )

    if sys_name == "windows":
        # Windows 7 is NT 6.1 (release == '7'); Win10 & Win11 are NT 10.0 with build >= 22000 for Win11
        build_num = 0
        parts = [p for p in ver.replace("-", ".").split(".") if p.isdigit()]
        if len(parts) >= 3:
            build_num = int(parts[2])

        if rel.startswith("7") or ver.startswith("6.1"):
            os_key = "win7"
        elif build_num >= 22000 or rel == "11":
            os_key = "win11"
        else:
            os_key = "win10"

        return HostOSProfile(
            os_key=os_key,
            family="windows",
            release=rel,
            version=ver,
            arch=arch,
            python_version=py_ver,
        )

    return HostOSProfile(
        os_key="linux",
        family="linux",
        release=rel,
        version=ver,
        arch=arch,
        python_version=py_ver,
    )


# Compatibility & recommended stack definitions for all 5 platforms (both Host & Controller roles)
PLATFORM_CAPABILITY_MATRIX: Dict[str, Dict[str, Any]] = {
    "win11": {
        "label": "Windows 11",
        "primary_mesh": "tailscale (latest)",
        "alt_mesh": ["zerotier", "netbird", "easytier", "wireguard"],
        "as_host_gui": {
            "primary": "parsec (native GPU hosting, ultra-low latency)",
            "fallbacks": ["rdp (native TCP 3389)", "sunshine (for moonlight)", "rustdesk", "todesk", "sunlogin"],
        },
        "as_controller_gui": {
            "driver": "win32-powershell (user32.dll + System.Drawing + SendKeys)",
            "supported_clients": ["parsec", "moonlight", "rustdesk", "rdp (mstsc.exe)", "vnc", "anydesk", "todesk", "sunlogin"],
        },
        "ssh_dsh": "Built-in OpenSSH Client & Server (System32\\OpenSSH)",
    },
    "win10": {
        "label": "Windows 10 (1803+)",
        "primary_mesh": "tailscale (latest)",
        "alt_mesh": ["zerotier", "netbird", "easytier", "wireguard"],
        "as_host_gui": {
            "primary": "parsec (native GPU hosting via DXGI Desktop Duplication)",
            "fallbacks": ["rdp (native TCP 3389)", "sunshine", "rustdesk", "todesk", "sunlogin"],
        },
        "as_controller_gui": {
            "driver": "win32-powershell (user32.dll + System.Drawing + SendKeys)",
            "supported_clients": ["parsec", "moonlight", "rustdesk", "rdp (mstsc.exe)", "vnc", "anydesk", "todesk", "sunlogin"],
        },
        "ssh_dsh": "Built-in OpenSSH Client & Server (1809+) or Win32-OpenSSH",
    },
    "win7": {
        "label": "Windows 7 SP1 (Legacy Compatibility Mode)",
        "primary_mesh": "tailscale 1.44.2 (last official Win7 build, requires KB4474419 SHA-2)",
        "alt_mesh": ["zerotier 1.6.6", "easytier", "wireguard 0.5.3"],
        "as_host_gui": {
            "primary": "rdp (native TCP 3389, Aero/RemoteFX low-latency; Parsec Hosting requires Win10+ DXGI)",
            "fallbacks": ["rustdesk", "vnc (TightVNC/UltraVNC)", "anydesk", "todesk", "sunlogin"],
        },
        "as_controller_gui": {
            "driver": "win32-powershell-v2 (PS 2.0 compatible C# P/Invoke user32.dll + System.Drawing, zero ConvertTo-Json)",
            "supported_clients": [
                "rdp (mstsc.exe built-in)",
                "parsec (legacy Win7 client build)",
                "moonlight",
                "rustdesk",
                "vnc",
                "anydesk",
                "todesk",
                "sunlogin",
            ],
            "python_note": "Use Python 3.8.10 (official Win7 installer) or PythonWin7 3.9+; ts-parsec-dsh supports Python >=3.8.",
        },
        "ssh_dsh": "Win32-OpenSSH v8.9.1.0p1-Beta (last Win7 release), Git-for-Windows ssh, or PuTTY plink/pscp fallback",
    },
    "macos": {
        "label": "macOS (Intel & Apple Silicon)",
        "primary_mesh": "tailscale (App Store / Standalone / Homebrew)",
        "alt_mesh": ["zerotier", "netbird", "easytier", "wireguard"],
        "as_host_gui": {
            "primary": "parsec / screen-sharing (native VNC TCP 5900)",
            "fallbacks": ["rustdesk", "sunshine", "anydesk", "todesk", "sunlogin"],
        },
        "as_controller_gui": {
            "driver": "macos-quartz (osascript + screencapture + cliclick / Swift CGEvent fallback)",
            "supported_clients": ["parsec", "moonlight", "rustdesk", "rdp (Windows App)", "vnc (Screen Sharing)", "anydesk", "todesk", "sunlogin"],
        },
        "ssh_dsh": "Built-in OpenSSH Client & Remote Login (sshd) + Homebrew dsh",
    },
    "linux": {
        "label": "Linux (Ubuntu/Debian/RHEL/Arch, X11 & Wayland)",
        "primary_mesh": "tailscale (native + `tailscale up --ssh`)",
        "alt_mesh": ["headscale", "zerotier", "netbird", "easytier", "wireguard"],
        "as_host_gui": {
            "primary": "sunshine (pairs with Moonlight for Parsec-grade GPU streaming) or xrdp (TCP 3389)",
            "fallbacks": ["rustdesk", "vnc (TigerVNC/x11vnc)", "anydesk", "todesk"],
            "note": "Official Parsec Linux package is client-only (no Parsec hosting daemon on Linux).",
        },
        "as_controller_gui": {
            "driver": "linux-x11-wayland (xdotool/wmctrl/ydotool + import/maim/scrot/gnome-screenshot/grim)",
            "supported_clients": ["parsec", "moonlight", "rustdesk", "rdp (xfreerdp)", "vnc (vncviewer)", "anydesk", "todesk"],
        },
        "ssh_dsh": "Built-in OpenSSH + Tailscale SSH + apt/dnf/pacman dsh/pdsh",
    },
}


def recommend_pair(controller_os: str, host_os: str) -> Dict[str, Any]:
    """Recommend the optimal Mesh + GUI + CLI DSH combo for a given (controller_os -> host_os) pair."""
    ctrl = controller_os.lower()
    host = host_os.lower()
    if ctrl not in PLATFORM_CAPABILITY_MATRIX:
        raise ValueError(f"Unknown controller OS {controller_os!r}. Choose from {SUPPORTED_OS_TARGETS}")
    if host not in PLATFORM_CAPABILITY_MATRIX:
        raise ValueError(f"Unknown host OS {host_os!r}. Choose from {SUPPORTED_OS_TARGETS}")

    # Mesh selection
    if "win7" in (ctrl, host):
        mesh_rec = "Tailscale (use v1.44.2 on Win7 node, latest on peer) or ZeroTier / EasyTier"
    else:
        mesh_rec = "Tailscale (latest P2P WireGuard direct)"

    # GUI remote control selection (Tailscale + Parsec first whenever host supports Parsec Hosting!)
    if host in ("win10", "win11"):
        if ctrl == "win7":
            gui_primary = "Tailscale + RDP (mstsc.exe -> 3389) or Parsec Legacy Win7 Client / Moonlight"
        else:
            gui_primary = "Tailscale + Parsec (Primary Ultra-Low-Latency GPU Stream)"
        gui_fallback = "Tailscale + RDP (TCP 3389) / RustDesk / Moonlight+Sunshine"
    elif host == "win7":
        # Win7 cannot host Parsec due to missing Win10 DXGI Desktop Duplication API
        gui_primary = "Tailscale (1.44.2) + Native RDP (TCP 3389) or RustDesk Direct IP"
        gui_fallback = "TightVNC (TCP 5900) / ToDesk / Sunlogin"
    elif host == "macos":
        gui_primary = "Tailscale + Parsec (or macOS Native Screen Sharing VNC TCP 5900)"
        gui_fallback = "RustDesk Direct IP / Sunshine+Moonlight"
    else:  # linux host
        gui_primary = "Tailscale + Sunshine (host) / Moonlight (controller) or Parsec->xrdp/RustDesk"
        gui_fallback = "Tailscale + xrdp (TCP 3389) / VNC (TCP 5900)"

    # CLI DSH selection
    if host == "linux":
        cli_rec = "Tailscale SSH (`tailscale up --ssh`) via `ts-dsh exec`"
    elif host == "win7":
        cli_rec = "Win32-OpenSSH v8.9.1.0p1-Beta on TCP 22 via `ts-dsh exec --shell cmd|powershell`"
    elif host in ("win10", "win11"):
        cli_rec = "Windows OpenSSH Server on TCP 22 via `ts-dsh exec --shell powershell`"
    else:
        cli_rec = "macOS Remote Login (SSH TCP 22) via `ts-dsh exec`"

    return {
        "controller_os": ctrl,
        "host_os": host,
        "recommended_mesh": mesh_rec,
        "primary_gui_stack": gui_primary,
        "fallback_gui_stack": gui_fallback,
        "dsh_cli_channel": cli_rec,
    }


def run_controller_doctor() -> Dict[str, Any]:
    """Inspect local machine readiness to act as a Controller (and Host) across Win7/10/11/macOS/Linux."""
    profile = detect_local_os()
    checks: Dict[str, Any] = {}

    if profile.family == "macos":
        checks["gui_driver"] = "macos-quartz"
        checks["osascript"] = bool(shutil.which("osascript"))
        checks["screencapture"] = bool(shutil.which("screencapture"))
        checks["cliclick"] = bool(shutil.which("cliclick"))
        checks["swift_cgevent_fallback"] = bool(shutil.which("swift"))
        checks["gui_ready"] = checks["osascript"] and checks["screencapture"] and (
            checks["cliclick"] or checks["swift_cgevent_fallback"]
        )
    elif profile.family == "windows":
        ps = shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        mstsc = shutil.which("mstsc") or r"C:\Windows\System32\mstsc.exe"
        checks["gui_driver"] = "win32-powershell-v2" if profile.os_key == "win7" else "win32-powershell"
        checks["powershell"] = os.path.exists(ps) if os.path.isabs(ps) else bool(ps)
        checks["mstsc_rdp_client"] = os.path.exists(mstsc) if os.path.isabs(mstsc) else bool(mstsc)
        checks["gui_ready"] = bool(checks["powershell"])
    else:
        session_type = os.environ.get("XDG_SESSION_TYPE", "x11")
        xdotool = bool(shutil.which("xdotool"))
        ydotool = bool(shutil.which("ydotool"))
        wmctrl = bool(shutil.which("wmctrl"))
        shooters = [
            name
            for name in ("import", "maim", "scrot", "gnome-screenshot", "grim", "spectacle")
            if shutil.which(name)
        ]
        checks["gui_driver"] = f"linux-{session_type}"
        checks["xdotool"] = xdotool
        checks["ydotool"] = ydotool
        checks["wmctrl"] = wmctrl
        checks["screenshot_tools"] = shooters
        checks["gui_ready"] = (xdotool or ydotool) and bool(shooters)

    from ts_dsh.runner import find_ssh_binaries

    ssh_info = find_ssh_binaries()
    checks["ssh_client"] = ssh_info

    return {
        "local_os": profile.to_dict(),
        "capabilities": PLATFORM_CAPABILITY_MATRIX[profile.os_key],
        "controller_checks": checks,
    }
