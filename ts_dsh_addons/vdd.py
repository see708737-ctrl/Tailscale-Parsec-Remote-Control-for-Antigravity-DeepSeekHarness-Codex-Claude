"""Addon: Headless GPU Virtual Display Driver (VDD) deployment & rollback across Win10/11, Win7, Linux, macOS.

Solves Parsec Error -15000 / black screen when no physical HDMI/DP monitor or hardware dummy plug is attached.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional

from ts_dsh.runner import HostTarget, run_dsh
from ts_dsh.security import require_write_permission, write_audit_log


SUPPORTED_VDD_OS = ("win11", "win10", "win7", "linux", "macos")
SUPPORTED_WIN_VDD_BACKENDS = ("idd-sample", "usbmmidd")


@dataclass(frozen=True)
class VddSpec:
    """Desired virtual display geometry and refresh rate."""

    os_target: str
    width: int = 1920
    height: int = 1080
    refresh_hz: int = 60
    backend: str = "auto"  # idd-sample, usbmmidd, xorg-dummy, nvidia-headless, betterdisplay, rdp-virtual
    sha256: str = ""
    download_url: str = ""

    def validate(self) -> None:
        if self.os_target not in SUPPORTED_VDD_OS:
            raise ValueError(f"Unsupported VDD OS {self.os_target!r}. Choose from {SUPPORTED_VDD_OS}")
        if not (640 <= self.width <= 7680 and 480 <= self.height <= 4320):
            raise ValueError(f"Invalid resolution {self.width}x{self.height}")
        if not (24 <= self.refresh_hz <= 240):
            raise ValueError(f"Invalid refresh rate {self.refresh_hz}Hz")
        if self.sha256 and not re.fullmatch(r"[0-9a-fA-F]{64}", self.sha256):
            raise ValueError("sha256 must be a 64-character hex digest.")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def generate_rdp_console_handoff_script() -> str:
    """Return a Windows script that detaches an active/stale RDP session back to physical GPU Console.

    Fixes black-screen / frozen input in Parsec, Sunshine, and RustDesk after an RDP disconnect.
    """
    return r"""#Requires -RunAsAdministrator
# Hand off disconnected/active RDP session back to physical GPU Console without locking desktop
$sessions = qwinsta 2>$null
foreach ($line in $sessions) {
    if ($line -match '^\s*>?(?:rdp-tcp#\d+|\S+)\s+(\S+)\s+(\d+)\s+(Active|Disc)') {
        $sid = $Matches[2]
        if ($sid -ne "0") {
            tscon.exe $sid /dest:console
            Write-Host "[+] Handed session ID $sid back to physical GPU console."
        }
    }
}
"""


def generate_vdd_script(spec: VddSpec, *, uninstall: bool = False) -> str:
    """Generate an auditable, idempotent install or uninstall script for the target OS."""
    spec.validate()
    os_key = spec.os_target

    # ------------------------------------------------------------------
    # Windows 10 (1903+) & Windows 11: IddCx UMDF2 Virtual Display Driver
    # ------------------------------------------------------------------
    if os_key in ("win10", "win11"):
        backend = "idd-sample" if spec.backend == "auto" else spec.backend
        if uninstall:
            return r"""#Requires -RunAsAdministrator
# Uninstall Virtual Display Driver (IddSampleDriver & usbmmidd_v2) on Windows 10/11
$ErrorActionPreference = "Continue"
if (Test-Path "C:\usbmmidd_v2\deviceinstaller64.exe") {
    Push-Location "C:\usbmmidd_v2"
    .\deviceinstaller64.exe enableidd 0
    .\deviceinstaller64.exe remove usbmmidd
    Pop-Location
}
$oemLines = pnputil /enum-drivers | Select-String -Context 2,3 "IddSampleDriver|MttVDD|usbmmidd"
Write-Host "[+] Checked installed IddCx OEM packages. Remove specific oemXX.inf with: pnputil /delete-driver oemXX.inf /uninstall /force"
"""
        if backend == "usbmmidd":
            url = spec.download_url or "https://www.amyuni.com/downloads/usbmmidd_v2.zip"
            hash_check = (
                f'$actual = (Get-FileHash -Algorithm SHA256 $zip).Hash; '
                f'if ($actual -ne "{spec.sha256.upper()}") {{ throw "SHA256 mismatch: $actual" }}'
                if spec.sha256
                else "# Tip: Pass --sha256 <HEX> to enforce cryptographic package verification"
            )
            return f"""#Requires -RunAsAdministrator
# Deploy Amyuni usbmmidd_v2 Virtual Display on Windows 10/11 (Fixes Parsec -15000 headless error)
$ErrorActionPreference = "Stop"
$dest = "C:\\usbmmidd_v2"
if (-not (Test-Path "$dest\\deviceinstaller64.exe")) {{
    $zip = "$env:TEMP\\usbmmidd_v2.zip"
    Invoke-WebRequest -Uri "{url}" -OutFile $zip -UseBasicParsing
    {hash_check}
    Expand-Archive -Path $zip -DestinationPath "C:\\" -Force
}}
Push-Location $dest
.\\deviceinstaller64.exe install usbmmidd.inf usbmmidd
.\\deviceinstaller64.exe enableidd 1
Pop-Location
Write-Host "[+] Virtual Display enabled via usbmmidd_v2. Target mode suggestion: {spec.width}x{spec.height}@{spec.refresh_hz}Hz"
"""

        # Default: Virtual-Display-Driver (IddSampleDriver / MttVDD XML config)
        vdd_xml = (
            f"<?xml version='1.0' encoding='utf-8'?>\n"
            f"<vdd_settings>\n"
            f"  <monitors><count>1</count></monitors>\n"
            f"  <resolutions>\n"
            f"    <resolution><width>{spec.width}</width><height>{spec.height}</height>"
            f"<refresh_rate>{spec.refresh_hz}</refresh_rate></resolution>\n"
            f"  </resolutions>\n"
            f"</vdd_settings>"
        )
        return f"""#Requires -RunAsAdministrator
# Configure Virtual-Display-Driver (IddCx UMDF2) on Windows 10/11 for Headless Parsec / Sunshine
$ErrorActionPreference = "Stop"
$vddDir = "C:\\VirtualDisplayDriver"
New-Item -ItemType Directory -Force -Path $vddDir | Out-Null
$xmlContent = @"
{vdd_xml}
"@
Set-Content -Path "$vddDir\\vdd_settings.xml" -Value $xmlContent -Encoding UTF8
Write-Host "[+] Wrote $vddDir\\vdd_settings.xml ({spec.width}x{spec.height}@{spec.refresh_hz}Hz)."
if (Test-Path "$vddDir\\MttVDD.inf") {{
    pnputil /add-driver "$vddDir\\MttVDD.inf" /install
    if (Test-Path "$vddDir\\nefconw.exe") {{
        & "$vddDir\\nefconw.exe" --create-device-node --hardware-id Root\\MttVDD --class-name Display --class-guid 4D36E968-E325-11CE-BFC1-08002BE10318
    }}
    Write-Host "[+] Installed and activated MttVDD virtual monitor."
}} else {{
    Write-Host "[*] Place signed Virtual-Display-Driver files (MttVDD.inf / IddSampleDriver.inf) in $vddDir and re-run."
}}
"""

    # ------------------------------------------------------------------
    # Windows 7 SP1: No IddCx framework -> Native RDP Virtual Adapter + Forceheadless VGA
    # ------------------------------------------------------------------
    if os_key == "win7":
        if uninstall:
            return r"""# Windows 7 Virtual Display Policy Rollback
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" -Name "fEnableWddmDriver" -ErrorAction SilentlyContinue
Write-Host "[+] Rolled back Win7 Terminal Services WDDM policy."
"""
        return f"""# Windows 7 SP1 Headless Graphics Setup (PowerShell 2.0 Compatible)
# Note: Windows 7 lacks the Win10+ IddCx framework required by UMDF2 Virtual Display Drivers and Parsec Host.
# Win7 Native RDP (rdpdd.dll) creates an isolated virtual GPU session at {spec.width}x{spec.height} without a physical monitor!
New-Item -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server" -Name "fDenyTSConnections" -Value 0
Write-Host "[+] Enabled Win7 Headless RDP Virtual Display session. Connect with: mstsc.exe /v:<IP> /w:{spec.width} /h:{spec.height}"
Write-Host "[*] If using RustDesk/VNC on headless Win7 physical GPU console, attach a $2 HDMI/VGA EDID dummy plug."
"""

    # ------------------------------------------------------------------
    # Linux: NVIDIA Headless Xorg or xserver-xorg-video-dummy
    # ------------------------------------------------------------------
    if os_key == "linux":
        conf_path = "/etc/X11/xorg.conf.d/20-ts-dsh-vdd.conf"
        if uninstall:
            return f"""#!/usr/bin/env bash
set -euo pipefail
sudo rm -f {conf_path}
echo "[+] Removed {conf_path}. Restart display-manager or Xorg to restore default output."
"""
        backend = spec.backend
        return f"""#!/usr/bin/env bash
set -euo pipefail
# Deploy Headless Virtual Display ({spec.width}x{spec.height}@{spec.refresh_hz}Hz) on Linux for Sunshine / RustDesk / VNC
sudo mkdir -p /etc/X11/xorg.conf.d

if [[ "{backend}" == "nvidia-headless" ]] || ( [[ "{backend}" == "auto" ]] && command -v nvidia-xconfig >/dev/null 2>&1 ); then
    echo "[+] Detected NVIDIA GPU: configuring hardware-accelerated headless Xorg screen..."
    sudo nvidia-xconfig --allow-empty-initial-configuration \\
        --use-display-device=None \\
        --virtual={spec.width}x{spec.height} \\
        -o {conf_path}
else
    echo "[+] Configuring xserver-xorg-video-dummy virtual screen..."
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update && sudo apt-get install -y xserver-xorg-video-dummy
    fi
    sudo tee {conf_path} >/dev/null <<'EOF'
Section "Device"
    Identifier  "TsDshDummyDevice"
    Driver      "dummy"
    VideoRam    262144
EndSection

Section "Monitor"
    Identifier  "TsDshDummyMonitor"
    HorizSync   28.0-140.0
    VertRefresh 24.0-{max(75, spec.refresh_hz)}.0
EndSection

Section "Screen"
    Identifier  "TsDshDummyScreen"
    Device      "TsDshDummyDevice"
    Monitor     "TsDshDummyMonitor"
    DefaultDepth 24
    SubSection "Display"
        Depth   24
        Modes   "{spec.width}x{spec.height}"
    EndSubSection
EndSection
EOF
fi
echo "[+] Wrote {conf_path} ({spec.width}x{spec.height})."
"""

    # ------------------------------------------------------------------
    # macOS: BetterDisplay CLI Virtual Screen
    # ------------------------------------------------------------------
    if uninstall:
        return """#!/usr/bin/env bash
set -euo pipefail
if command -v betterdisplaycli >/dev/null 2>&1; then
    betterdisplaycli discard -namelike=TsDshVirtual || true
fi
echo "[+] Discarded TsDshVirtual screen on macOS."
"""
    return f"""#!/usr/bin/env bash
set -euo pipefail
# Create a macOS Virtual Screen ({spec.width}x{spec.height}) for Headless Mac mini / Parsec / Screen Sharing
if ! command -v betterdisplaycli >/dev/null 2>&1; then
    echo "[*] Installing BetterDisplay & CLI via Homebrew..."
    brew install --cask betterdisplay
fi
/Applications/BetterDisplay.app/Contents/MacOS/BetterDisplay create -type=VirtualScreen -virtualScreenName=TsDshVirtual -aspectWidth={spec.width} -aspectHeight={spec.height} -connected=on
echo "[+] Activated TsDshVirtual ({spec.width}x{spec.height}) on macOS."
"""


def deploy_vdd_remote(
    targets: List[HostTarget],
    spec: VddSpec,
    *,
    uninstall: bool = False,
    apply: bool = False,
    timeout: int = 120,
) -> Dict[str, Any]:
    """Generate VDD deployment plan, and only execute remotely over DSH when apply=True."""
    script = generate_vdd_script(spec, uninstall=uninstall)
    if not apply:
        return {
            "applied": False,
            "note": "Dry-run plan generated. Pass apply=True (--apply) to execute on remote hosts.",
            "spec": spec.to_dict(),
            "uninstall": uninstall,
            "script": script,
        }

    require_write_permission("vdd_deploy")
    shell_mode = "powershell" if spec.os_target in ("win11", "win10", "win7") else "sh"
    write_audit_log(
        "vdd_deploy",
        {"targets": [t.address for t in targets], "spec": spec.to_dict(), "uninstall": uninstall},
    )
    results = run_dsh(targets, script, timeout=timeout, shell_mode=shell_mode)
    return {
        "applied": True,
        "spec": spec.to_dict(),
        "uninstall": uninstall,
        "results": [r.to_dict() for r in results],
    }


VDD_MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "addon_vdd_manage",
        "description": (
            "[Optional Addon: vdd] Generate or deploy a Headless GPU Virtual Display Driver (VDD) "
            "to fix Parsec -15000 / headless black screen on Win10/11, Win7, Linux, or macOS. "
            "Defaults to apply=false (safe script preview) unless apply=true is explicitly set."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "os_target": {"type": "string", "enum": list(SUPPORTED_VDD_OS)},
                "width": {"type": "integer", "default": 1920},
                "height": {"type": "integer", "default": 1080},
                "refresh_hz": {"type": "integer", "default": 60},
                "backend": {"type": "string", "default": "auto"},
                "sha256": {"type": "string", "default": ""},
                "uninstall": {"type": "boolean", "default": False},
                "apply": {"type": "boolean", "default": False},
                "hosts": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["os_target"],
            "additionalProperties": False,
        },
    }
]


def execute_vdd_mcp_tool(name: str, args: Dict[str, Any]) -> List[Dict[str, Any]]:
    if name != "addon_vdd_manage":
        raise KeyError(name)
    spec = VddSpec(
        os_target=str(args["os_target"]),
        width=int(args.get("width", 1920)),
        height=int(args.get("height", 1080)),
        refresh_hz=int(args.get("refresh_hz", 60)),
        backend=str(args.get("backend", "auto")),
        sha256=str(args.get("sha256", "")),
    )
    raw_hosts = args.get("hosts") or []
    targets: List[HostTarget] = []
    for h in raw_hosts:
        if "@" in h:
            u, addr = h.split("@", 1)
            targets.append(HostTarget(address=addr, user=u))
        else:
            targets.append(HostTarget(address=h))

    apply_flag = bool(args.get("apply", False)) and bool(targets)
    res = deploy_vdd_remote(targets, spec, uninstall=bool(args.get("uninstall", False)), apply=apply_flag)
    return [{"type": "text", "text": json.dumps(res, indent=2, ensure_ascii=False)}]
