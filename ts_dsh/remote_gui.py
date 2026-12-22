"""Cross-platform Remote Desktop GUI controller (Win7/Win10/Win11, macOS, Linux controllers).

Primary backend: Parsec.
Also supports: Moonlight (Sunshine), RustDesk, RDP (mstsc/Windows App/FreeRDP), VNC, AnyDesk, ToDesk, Sunlogin.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import platform
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ts_dsh.security import require_write_permission, secure_file_chmod, write_audit_log


DEFAULT_REMOTE_APP = "parsec"


@dataclass(frozen=True)
class RemoteAppProfile:
    """Cross-platform metadata for detecting, launching, focusing, and automating a remote desktop app."""

    key: str
    display_name: str
    macos_app_names: Tuple[str, ...]
    macos_process_names: Tuple[str, ...]
    win_process_names: Tuple[str, ...]
    win_exe_candidates: Tuple[str, ...]
    linux_process_names: Tuple[str, ...]
    cli_binaries: Tuple[str, ...] = ()
    uri_template: str = ""
    primary: bool = False


REMOTE_APP_PROFILES: Dict[str, RemoteAppProfile] = {
    "parsec": RemoteAppProfile(
        key="parsec",
        display_name="Parsec (Primary Ultra-Low-Latency GPU Streamer)",
        macos_app_names=("Parsec",),
        macos_process_names=("parsecd", "Parsec"),
        win_process_names=("parsecd", "pservice"),
        win_exe_candidates=(
            r"%ProgramFiles%\Parsec\parsecd.exe",
            r"%ProgramFiles(x86)%\Parsec\parsecd.exe",
            r"%AppData%\Parsec\parsecd.exe",
            r"%LocalAppData%\Parsec\parsecd.exe",
        ),
        linux_process_names=("parsecd", "parsec"),
        cli_binaries=("parsecd", "parsec", "/Applications/Parsec.app/Contents/MacOS/parsecd"),
        uri_template="parsec://peer_id={target}",
        primary=True,
    ),
    "moonlight": RemoteAppProfile(
        key="moonlight",
        display_name="Moonlight (Pairs with Sunshine Host for GPU Streaming)",
        macos_app_names=("Moonlight",),
        macos_process_names=("Moonlight",),
        win_process_names=("Moonlight",),
        win_exe_candidates=(
            r"%ProgramFiles%\Moonlight Game Streaming\Moonlight.exe",
            r"%LocalAppData%\Programs\Moonlight Game Streaming\Moonlight.exe",
        ),
        linux_process_names=("moonlight", "moonlight-qt"),
        cli_binaries=("moonlight", "moonlight-qt", "/Applications/Moonlight.app/Contents/MacOS/Moonlight"),
    ),
    "rustdesk": RemoteAppProfile(
        key="rustdesk",
        display_name="RustDesk (Open-Source Cross-Platform / Win7-Win11-macOS-Linux Direct IP)",
        macos_app_names=("RustDesk",),
        macos_process_names=("RustDesk", "rustdesk"),
        win_process_names=("rustdesk",),
        win_exe_candidates=(
            r"%ProgramFiles%\RustDesk\rustdesk.exe",
            r"%ProgramFiles(x86)%\RustDesk\rustdesk.exe",
            r"%LocalAppData%\RustDesk\rustdesk.exe",
        ),
        linux_process_names=("rustdesk",),
        cli_binaries=("rustdesk", "/Applications/RustDesk.app/Contents/MacOS/RustDesk"),
        uri_template="rustdesk://{target}",
    ),
    "rdp": RemoteAppProfile(
        key="rdp",
        display_name="Native RDP (mstsc.exe on Win7/10/11, Windows App on macOS, FreeRDP on Linux)",
        macos_app_names=("Windows App", "Microsoft Remote Desktop"),
        macos_process_names=("Windows App", "Microsoft Remote Desktop"),
        win_process_names=("mstsc",),
        win_exe_candidates=(r"%SystemRoot%\System32\mstsc.exe",),
        linux_process_names=("xfreerdp", "sdl-freerdp", "remmina"),
        cli_binaries=("mstsc.exe", "xfreerdp", "sdl-freerdp"),
        uri_template="rdp://full%20address=s:{target}",
    ),
    "vnc": RemoteAppProfile(
        key="vnc",
        display_name="VNC / macOS Screen Sharing / TightVNC / TigerVNC (TCP 5900)",
        macos_app_names=("Screen Sharing", "VNC Viewer"),
        macos_process_names=("Screen Sharing", "vncviewer"),
        win_process_names=("tvnviewer", "vncviewer"),
        win_exe_candidates=(
            r"%ProgramFiles%\TightVNC\tvnviewer.exe",
            r"%ProgramFiles(x86)%\TightVNC\tvnviewer.exe",
            r"%ProgramFiles%\RealVNC\VNC Viewer\vncviewer.exe",
        ),
        linux_process_names=("vncviewer", "xtigervncviewer", "gvncviewer"),
        cli_binaries=("vncviewer", "tvnviewer.exe"),
        uri_template="vnc://{target}",
    ),
    "anydesk": RemoteAppProfile(
        key="anydesk",
        display_name="AnyDesk",
        macos_app_names=("AnyDesk",),
        macos_process_names=("AnyDesk",),
        win_process_names=("AnyDesk",),
        win_exe_candidates=(
            r"%ProgramFiles(x86)%\AnyDesk\AnyDesk.exe",
            r"%ProgramFiles%\AnyDesk\AnyDesk.exe",
        ),
        linux_process_names=("anydesk",),
        cli_binaries=("anydesk", "/Applications/AnyDesk.app/Contents/MacOS/AnyDesk"),
        uri_template="anydesk:{target}",
    ),
    "todesk": RemoteAppProfile(
        key="todesk",
        display_name="ToDesk",
        macos_app_names=("ToDesk",),
        macos_process_names=("ToDesk", "ToDesk_Service"),
        win_process_names=("ToDesk",),
        win_exe_candidates=(
            r"%ProgramFiles%\ToDesk\ToDesk.exe",
            r"%ProgramFiles(x86)%\ToDesk\ToDesk.exe",
        ),
        linux_process_names=("ToDesk", "todesk"),
        cli_binaries=("todesk", "/Applications/ToDesk.app/Contents/MacOS/ToDesk"),
    ),
    "sunlogin": RemoteAppProfile(
        key="sunlogin",
        display_name="Sunlogin / Oray (向日葵远程控制)",
        macos_app_names=("SunloginClient",),
        macos_process_names=("SunloginClient",),
        win_process_names=("SunloginClient",),
        win_exe_candidates=(
            r"%ProgramFiles%\Oray\SunLogin\SunloginClient\SunloginClient.exe",
            r"%ProgramFiles(x86)%\Oray\SunLogin\SunloginClient\SunloginClient.exe",
        ),
        linux_process_names=("sunloginclient",),
        cli_binaries=("sunloginclient", "/Applications/SunloginClient.app/Contents/MacOS/SunloginClient"),
    ),
}


@dataclass
class WindowBounds:
    """Screen coordinates of a remote desktop client window."""

    x: int
    y: int
    width: int
    height: int

    def resolve_point(self, rel_x: float, rel_y: float, *, normalized: bool = False) -> Tuple[int, int]:
        """Convert relative pixels or normalized (0..1) window coords to absolute screen coords."""
        if normalized:
            abs_x = self.x + int(round(self.width * rel_x))
            abs_y = self.y + int(round(self.height * rel_y))
        else:
            abs_x = self.x + int(round(rel_x))
            abs_y = self.y + int(round(rel_y))
        return abs_x, abs_y

    def to_dict(self) -> Dict[str, int]:
        return asdict(self)


def get_app_profile(app: str = DEFAULT_REMOTE_APP) -> RemoteAppProfile:
    key = app.lower()
    if key not in REMOTE_APP_PROFILES:
        raise ValueError(
            f"Unsupported remote app {app!r}. Supported: {', '.join(REMOTE_APP_PROFILES)}"
        )
    return REMOTE_APP_PROFILES[key]


def _controller_family() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "windows":
        return "windows"
    return "linux"


def _default_screenshot_path(filename: str = "parsec_screen.png") -> Path:
    return Path(tempfile.gettempdir()) / filename


# ---------------------------------------------------------------------------
# Cross-platform binary & process discovery
# ---------------------------------------------------------------------------


def _find_installed_macos_app(profile: RemoteAppProfile) -> Optional[str]:
    if _controller_family() != "macos":
        return None
    if profile.key == "vnc":
        for vnc_sys_path in (
            Path("/System/Applications/Utilities/Screen Sharing.app"),
            Path("/System/Library/CoreServices/Applications/Screen Sharing.app"),
        ):
            if vnc_sys_path.exists():
                return "Screen Sharing"
    search_dirs = [Path("/Applications"), Path.home() / "Applications", Path.home() / "Desktop"]
    for app_name in profile.macos_app_names:
        for base in search_dirs:
            if (base / f"{app_name}.app").exists():
                return app_name
    return None


def _find_windows_exe(profile: RemoteAppProfile) -> Optional[str]:
    if _controller_family() != "windows":
        return None
    for cand in (*profile.win_exe_candidates, *profile.cli_binaries):
        expanded = os.path.expandvars(cand)
        found = shutil.which(expanded)
        if found:
            return found
        if os.path.isfile(expanded):
            return expanded
    return None


def _find_cli_binary(profile: RemoteAppProfile) -> Optional[str]:
    if _controller_family() == "windows":
        return _find_windows_exe(profile)
    for cand in profile.cli_binaries:
        expanded = os.path.expandvars(os.path.expanduser(cand))
        resolved = shutil.which(expanded)
        if resolved:
            return resolved
        if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
            return expanded
    return None


def _fmt_cliclick_xy(x: int, y: int) -> str:
    """Format coordinates for cliclick; negative values require '=' prefix to avoid relative offset mode."""
    fx = f"={x}" if x < 0 else str(x)
    fy = f"={y}" if y < 0 else str(y)
    return f"{fx},{fy}"


def _decode_console_bytes(raw: bytes) -> str:
    """Decode subprocess stdout resiliently across UTF-8 and Chinese Windows CP936/GB18030 locales."""
    for enc in ("utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _list_running_processes(profile: RemoteAppProfile) -> List[str]:
    fam = _controller_family()
    matches: List[str] = []

    if fam == "windows":
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
        )
        stdout_text = _decode_console_bytes(proc.stdout)
        wanted = {n.lower()[:-4] if n.lower().endswith(".exe") else n.lower() for n in profile.win_process_names}
        reader = csv.reader(io.StringIO(stdout_text))
        for row in reader:
            if len(row) >= 2:
                img = row[0].strip()
                base = img[:-4].lower() if img.lower().endswith(".exe") else img.lower()
                if base in wanted:
                    matches.append(f"{row[1].strip()} {img}")
        return matches

    target_names = profile.macos_process_names if fam == "macos" else profile.linux_process_names
    for proc_name in target_names:
        proc = subprocess.run(["pgrep", "-fl", proc_name], capture_output=True, text=True)
        for line in proc.stdout.splitlines():
            clean = line.strip()
            if profile.key == "parsec" and "CoreParsec.framework" in clean:
                continue
            if clean and clean not in matches:
                matches.append(clean)
    return matches


def get_backend_status(app: str = DEFAULT_REMOTE_APP) -> Dict[str, Any]:
    """Check installation, running processes, and GUI driver readiness on Win7/10/11/macOS/Linux."""
    profile = get_app_profile(app)
    fam = _controller_family()
    installed_app = _find_installed_macos_app(profile) if fam == "macos" else ""
    cli_bin = _find_cli_binary(profile) or ""
    running_lines = _list_running_processes(profile)

    status: Dict[str, Any] = {
        "controller_os": fam,
        "backend": profile.key,
        "display_name": profile.display_name,
        "primary": profile.primary,
        "installed": bool(installed_app or cli_bin),
        "app_bundle": installed_app or "",
        "cli_binary": cli_bin,
        "running": bool(running_lines),
        "processes": running_lines,
    }
    if fam == "macos":
        status["cliclick_installed"] = bool(shutil.which("cliclick"))
        status["screencapture_installed"] = bool(shutil.which("screencapture"))
    elif fam == "windows":
        ps = shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        status["win32_powershell_ready"] = os.path.exists(ps) if os.path.isabs(ps) else bool(ps)
    else:
        status["xdotool_installed"] = bool(shutil.which("xdotool") or shutil.which("ydotool"))
        status["screenshot_tool_installed"] = any(
            shutil.which(t) for t in ("import", "maim", "scrot", "gnome-screenshot", "grim", "spectacle")
        )
    return status


def list_remote_backends() -> List[Dict[str, Any]]:
    """Return status for Parsec (primary) and all supported remote control clients."""
    return [get_backend_status(key) for key in REMOTE_APP_PROFILES]


# ---------------------------------------------------------------------------
# Cross-platform session launching (Win7/10/11, macOS, Linux)
# ---------------------------------------------------------------------------


def connect_remote_session(
    target: str,
    *,
    app: str = DEFAULT_REMOTE_APP,
    desktop_app_name: str = "Desktop",
    force: bool = False,
) -> str:
    """Initiate a remote desktop connection over Tailscale/mesh IP on Win7/10/11, macOS, or Linux.

    Anti-Parsec Guard for Linux:
    Official Parsec does not support Hosting on Linux. If `app == 'parsec'` and `target` resolves
    to a Linux node in the virtual mesh (unless `force=True`), refuse to launch Parsec so AI agents
    immediately switch to fast SSH (`linux_ssh_fast` / `ts-remote ssh`).
    """
    require_write_permission("remote_gui_connect")
    profile = get_app_profile(app)

    if profile.key == "parsec" and not force:
        from ts_dsh.linux_fast import is_known_linux_mesh_target

        linux_node = is_known_linux_mesh_target(target)
        if linux_node is not None:
            raise RuntimeError(
                f"Blocked Parsec connection to Linux host '{linux_node.hostname}' ({linux_node.ipv4}): "
                "Parsec does not support Linux Hosting. Use fast SSH (`linux_ssh_fast` MCP tool or "
                f"`ts-remote ssh {linux_node.hostname} \"<cmd>\"`) instead, or use `--app moonlight|rdp|rustdesk|vnc` "
                "if desktop GUI is explicitly required."
            )

    write_audit_log("remote_gui_connect", {"app": app, "target": target})
    fam = _controller_family()
    cli_bin = _find_cli_binary(profile)

    # 1. Native CLI streaming / direct IP launchers
    if profile.key == "moonlight" and cli_bin:
        subprocess.Popen(
            [cli_bin, "stream", target, desktop_app_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return f"Launched Moonlight stream to {target} ({desktop_app_name})"

    if profile.key == "rustdesk" and cli_bin:
        subprocess.Popen(
            [cli_bin, "--connect", target],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return f"Launched RustDesk direct connection to {target}"

    if profile.key == "rdp":
        if fam == "windows":
            mstsc = cli_bin or "mstsc.exe"
            subprocess.Popen([mstsc, f"/v:{target}"])
            return f"Launched Windows mstsc.exe RDP connection to {target}"
        if fam == "linux" and cli_bin:
            subprocess.Popen(
                [cli_bin, f"/v:{target}", "/dynamic-resolution"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return f"Launched FreeRDP connection to {target}"

    if profile.key == "vnc" and cli_bin and fam in ("windows", "linux"):
        subprocess.Popen([cli_bin, target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return f"Launched VNC viewer to {target}"

    # 2. URI scheme openers (parsec://, rdp://, vnc://, rustdesk://, anydesk:)
    if profile.uri_template:
        uri = target if "://" in target or target.startswith("anydesk:") else profile.uri_template.format(target=target)
        if fam == "macos":
            subprocess.run(["open", uri], check=True, capture_output=True, text=True)
        elif fam == "windows":
            # Works on Win7, Win10, and Win11 without PowerShell version dependencies
            subprocess.Popen(["cmd.exe", "/c", "start", "", uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.Popen(["xdg-open", uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return f"Opened {profile.key} URI: {uri}"

    # 3. Direct executable / bundle launch
    if fam == "macos":
        installed_app = _find_installed_macos_app(profile)
        if installed_app:
            subprocess.run(["open", "-a", installed_app], check=True, capture_output=True, text=True)
            return f"Opened {installed_app} (connect to {target})"
    elif cli_bin:
        subprocess.Popen([cli_bin], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return f"Launched {cli_bin} (connect to {target})"

    raise RuntimeError(f"No launch method available for backend {profile.key!r} on {fam}.")


# ---------------------------------------------------------------------------
# Windows (Win7 PowerShell 2.0 / Win10 / Win11) Native Win32 GUI Engine
# ---------------------------------------------------------------------------

_WIN32_CSHARP_HELPER = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
if (-not ("TsDshWin32" -as [type])) {
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class TsDshWin32 {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);
}
"@
}
[TsDshWin32]::SetProcessDPIAware() | Out-Null
function Find-TargetHwnd([string[]]$names) {
    foreach ($n in $names) {
        $procs = Get-Process -Name $n -ErrorAction SilentlyContinue
        if ($procs) {
            foreach ($p in $procs) {
                if ($p.MainWindowHandle -ne [IntPtr]::Zero) { return $p.MainWindowHandle }
            }
        }
    }
    throw "No visible window found for processes: " + ($names -join ",")
}
"""


def _run_powershell(script: str) -> str:
    """Execute a PowerShell script compatible with Win7 PowerShell 2.0 through Win11."""
    ps_bin = shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    proc = subprocess.run(
        [
            ps_bin,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


def _win_names_literal(profile: RemoteAppProfile) -> str:
    quoted = ",".join(f"'{n}'" for n in profile.win_process_names)
    return f"@({quoted})"


def _escape_sendkeys(text: str) -> str:
    """Escape special characters for System.Windows.Forms.SendKeys.SendWait."""
    special = set("+^%~(){}[]")
    out: List[str] = []
    for ch in text:
        if ch in special:
            out.append("{" + ch + "}")
        else:
            out.append(ch)
    return "".join(out)


_SENDKEYS_MAP: Dict[str, str] = {
    "enter": "{ENTER}",
    "return": "{ENTER}",
    "esc": "{ESC}",
    "escape": "{ESC}",
    "tab": "{TAB}",
    "space": " ",
    "backspace": "{BACKSPACE}",
    "delete": "{DELETE}",
    "up": "{UP}",
    "down": "{DOWN}",
    "left": "{LEFT}",
    "right": "{RIGHT}",
    "home": "{HOME}",
    "end": "{END}",
    "pageup": "{PGUP}",
    "pagedown": "{PGDN}",
}


# ---------------------------------------------------------------------------
# Linux (X11 / Wayland) GUI Helpers
# ---------------------------------------------------------------------------


def _linux_find_window_id(profile: RemoteAppProfile) -> str:
    if not shutil.which("xdotool"):
        raise FileNotFoundError("xdotool is required on Linux X11 controllers (sudo apt install xdotool).")
    for name in profile.linux_process_names:
        for flag in ("--class", "--name"):
            proc = subprocess.run(
                ["xdotool", "search", "--onlyvisible", flag, name],
                capture_output=True,
                text=True,
            )
            ids = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            if ids:
                return ids[-1]
    raise RuntimeError(f"No visible X11 window found for {profile.key} ({profile.linux_process_names}).")


_XDOTOOL_KEY_MAP: Dict[str, str] = {
    "enter": "Return",
    "return": "Return",
    "esc": "Escape",
    "escape": "Escape",
    "tab": "Tab",
    "space": "space",
    "backspace": "BackSpace",
    "delete": "Delete",
    "up": "Up",
    "down": "Down",
    "left": "Left",
    "right": "Right",
}


# ---------------------------------------------------------------------------
# Unified Public GUI Operations (macOS + Win7/10/11 + Linux)
# ---------------------------------------------------------------------------


def focus_remote_app(app: str = DEFAULT_REMOTE_APP, wait_sec: float = 0.25) -> str:
    """Bring the specified remote desktop application window to the foreground."""
    profile = get_app_profile(app)
    fam = _controller_family()

    if fam == "macos":
        app_name = _find_installed_macos_app(profile) or profile.macos_app_names[0]
        subprocess.run(
            ["osascript", "-e", f'tell application "{app_name}" to activate'],
            check=True,
            capture_output=True,
            text=True,
        )
        label = app_name
    elif fam == "windows":
        script = (
            _WIN32_CSHARP_HELPER
            + f"\n$h = Find-TargetHwnd {_win_names_literal(profile)}\n"
            + "if ([TsDshWin32]::IsIconic($h)) { [TsDshWin32]::ShowWindow($h, 9) | Out-Null }\n"
            + "[TsDshWin32]::SetForegroundWindow($h) | Out-Null\n"
            + "Write-Output 'ok'\n"
        )
        _run_powershell(script)
        label = profile.win_process_names[0]
    else:
        win_id = _linux_find_window_id(profile)
        subprocess.run(["xdotool", "windowactivate", "--sync", win_id], check=True, capture_output=True, text=True)
        label = f"{profile.key}({win_id})"

    if wait_sec > 0:
        time.sleep(wait_sec)
    return label


def get_remote_window_bounds(app: str = DEFAULT_REMOTE_APP) -> WindowBounds:
    """Query the front window position and size across macOS, Win7/10/11, and Linux."""
    profile = get_app_profile(app)
    fam = _controller_family()

    if fam == "macos":
        last_err = ""
        for proc_name in profile.macos_process_names:
            script = (
                'tell application "System Events"\n'
                f'  if exists process "{proc_name}" then\n'
                f'    tell process "{proc_name}"\n'
                '      set p to position of window 1\n'
                '      set s to size of window 1\n'
                '      return (item 1 of p as text) & "," & (item 2 of p as text) & "," '
                '& (item 1 of s as text) & "," & (item 2 of s as text)\n'
                '    end tell\n'
                '  end if\n'
                'end tell'
            )
            proc = subprocess.run(["osascript", "-e", script], capture_output=True, text=True)
            out = proc.stdout.strip()
            if proc.returncode == 0 and out:
                parts = [int(p.strip()) for p in out.split(",")]
                if len(parts) == 4:
                    return WindowBounds(x=parts[0], y=parts[1], width=parts[2], height=parts[3])
            last_err = (proc.stderr or out).strip()
        raise RuntimeError(
            f"Could not read macOS window bounds for {profile.key} ({profile.macos_process_names}). {last_err}"
        )

    if fam == "windows":
        # Pure comma-separated output so Win7 PowerShell 2.0 works without ConvertTo-Json
        script = (
            _WIN32_CSHARP_HELPER
            + f"\n$h = Find-TargetHwnd {_win_names_literal(profile)}\n"
            + "$r = New-Object TsDshWin32+RECT\n"
            + "[TsDshWin32]::GetWindowRect($h, [ref]$r) | Out-Null\n"
            + "$w = $r.Right - $r.Left\n"
            + "$ht = $r.Bottom - $r.Top\n"
            + 'Write-Output ("{0},{1},{2},{3}" -f $r.Left, $r.Top, $w, $ht)\n'
        )
        out = _run_powershell(script)
        parts = [int(p.strip()) for p in out.splitlines()[-1].split(",")]
        return WindowBounds(x=parts[0], y=parts[1], width=parts[2], height=parts[3])

    win_id = _linux_find_window_id(profile)
    proc = subprocess.run(
        ["xdotool", "getwindowgeometry", "--shell", win_id],
        capture_output=True,
        text=True,
        check=True,
    )
    kv: Dict[str, int] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
            if v.lstrip("-").isdigit():
                kv[k] = int(v)
    return WindowBounds(x=kv["X"], y=kv["Y"], width=kv["WIDTH"], height=kv["HEIGHT"])


def capture_remote_screen(
    output_path: Optional[Path] = None,
    *,
    app: str = DEFAULT_REMOTE_APP,
    window_only: bool = False,
    activate: bool = False,
    region: Optional[WindowBounds] = None,
) -> Path:
    """Capture full screen or remote desktop client window to PNG on macOS, Win7/10/11, or Linux."""
    out = output_path or _default_screenshot_path(f"{app}_screen.png")
    out.parent.mkdir(parents=True, exist_ok=True)
    fam = _controller_family()

    if activate:
        focus_remote_app(app)
    target_region = region or (get_remote_window_bounds(app) if window_only else None)

    if fam == "macos":
        argv = ["screencapture", "-x"]
        if target_region is not None:
            argv.extend(["-R", f"{target_region.x},{target_region.y},{target_region.width},{target_region.height}"])
        argv.append(str(out))
        subprocess.run(argv, check=True, capture_output=True, text=True)
        secure_file_chmod(out, 0o600)
        return out

    if fam == "windows":
        escaped_path = str(out).replace("'", "''")
        if target_region is not None:
            rx, ry, rw, rh = target_region.x, target_region.y, target_region.width, target_region.height
            rect_block = f"$x={rx}; $y={ry}; $w={rw}; $h={rh}\n"
        else:
            rect_block = (
                "$vs = [System.Windows.Forms.SystemInformation]::VirtualScreen\n"
                "$x=$vs.Left; $y=$vs.Top; $w=$vs.Width; $h=$vs.Height\n"
            )
        script = (
            "Add-Type -AssemblyName System.Windows.Forms\n"
            "Add-Type -AssemblyName System.Drawing\n"
            + rect_block
            + "$bmp = New-Object System.Drawing.Bitmap($w, $h)\n"
            + "$g = [System.Drawing.Graphics]::FromImage($bmp)\n"
            + "$g.CopyFromScreen($x, $y, 0, 0, $bmp.Size)\n"
            + f"$bmp.Save('{escaped_path}', [System.Drawing.Imaging.ImageFormat]::Png)\n"
            + "$g.Dispose(); $bmp.Dispose()\n"
        )
        _run_powershell(script)
        return out

    # Linux X11 / Wayland screenshot backends
    if shutil.which("grim"):
        argv = ["grim"]
        if target_region is not None:
            argv.extend(["-g", f"{target_region.x},{target_region.y} {target_region.width}x{target_region.height}"])
        argv.append(str(out))
        subprocess.run(argv, check=True, capture_output=True, text=True)
        return out
    if shutil.which("maim"):
        argv = ["maim"]
        if target_region is not None:
            argv.extend(["-g", f"{target_region.width}x{target_region.height}+{target_region.x}+{target_region.y}"])
        argv.append(str(out))
        subprocess.run(argv, check=True, capture_output=True, text=True)
        return out
    if shutil.which("scrot"):
        argv = ["scrot"]
        if target_region is not None:
            argv.extend(["-a", f"{target_region.x},{target_region.y},{target_region.width},{target_region.height}"])
        argv.append(str(out))
        subprocess.run(argv, check=True, capture_output=True, text=True)
        return out
    if shutil.which("import"):
        argv = ["import", "-window", "root"]
        if target_region is not None:
            argv.extend(["-crop", f"{target_region.width}x{target_region.height}+{target_region.x}+{target_region.y}"])
        argv.append(str(out))
        subprocess.run(argv, check=True, capture_output=True, text=True)
        return out
    if shutil.which("gnome-screenshot"):
        subprocess.run(["gnome-screenshot", "-f", str(out)], check=True, capture_output=True, text=True)
        secure_file_chmod(out, 0o600)
        return out

    raise FileNotFoundError(
        "No Linux screenshot utility found. Install one of: maim, scrot, imagemagick (import), grim, gnome-screenshot."
    )


def send_remote_click(
    x: float,
    y: float,
    *,
    app: str = DEFAULT_REMOTE_APP,
    button: str = "left",
    clicks: int = 1,
    relative: bool = False,
    normalized: bool = False,
    activate: bool = True,
) -> Tuple[int, int]:
    """Click inside the remote desktop window across macOS, Win7/10/11, and Linux controllers."""
    require_write_permission("remote_gui_click")
    write_audit_log("remote_gui_click", {"app": app, "x": x, "y": y, "button": button, "normalized": normalized})
    fam = _controller_family()
    if activate:
        focus_remote_app(app)
    if relative or normalized:
        bounds = get_remote_window_bounds(app)
        abs_x, abs_y = bounds.resolve_point(x, y, normalized=normalized)
    else:
        abs_x, abs_y = int(round(x)), int(round(y))

    if fam == "macos":
        cliclick = shutil.which("cliclick")
        if cliclick:
            xy = _fmt_cliclick_xy(abs_x, abs_y)
            if button == "right":
                action = f"rc:{xy}"
            elif clicks == 2:
                action = f"dc:{xy}"
            elif clicks == 3:
                action = f"tc:{xy}"
            else:
                action = f"c:{xy}"
            subprocess.run([cliclick, action], check=True, capture_output=True, text=True)
        elif shutil.which("swift"):
            # Built-in macOS CoreGraphics fallback when cliclick is absent
            down_t = "rightMouseDown" if button == "right" else "leftMouseDown"
            up_t = "rightMouseUp" if button == "right" else "leftMouseUp"
            btn_t = "right" if button == "right" else "left"
            swift_code = (
                "import CoreGraphics; import Foundation\n"
                f"let pt = CGPoint(x: {abs_x}, y: {abs_y})\n"
                f"for i in 1...{clicks} {{\n"
                f"  let d = CGEvent(mouseEventSource: nil, mouseType: .{down_t}, mouseCursorPosition: pt, mouseButton: .{btn_t})!\n"
                f"  let u = CGEvent(mouseEventSource: nil, mouseType: .{up_t}, mouseCursorPosition: pt, mouseButton: .{btn_t})!\n"
                "  d.setIntegerValueField(.mouseEventClickState, value: Int64(i))\n"
                "  u.setIntegerValueField(.mouseEventClickState, value: Int64(i))\n"
                "  d.post(tap: .cghidEventTap); usleep(30000); u.post(tap: .cghidEventTap)\n"
                "}\n"
            )
            subprocess.run(["swift", "-e", swift_code], check=True, capture_output=True, text=True)
        else:
            raise FileNotFoundError("Install cliclick (`brew install cliclick`) for macOS mouse injection.")
        return abs_x, abs_y

    if fam == "windows":
        # MOUSEEVENTF_LEFTDOWN=0x02, LEFTUP=0x04, RIGHTDOWN=0x08, RIGHTUP=0x10
        down_flag, up_flag = ("0x08", "0x10") if button == "right" else ("0x02", "0x04")
        script = (
            _WIN32_CSHARP_HELPER
            + f"\n[TsDshWin32]::SetCursorPos({abs_x}, {abs_y}) | Out-Null\n"
            + "Start-Sleep -Milliseconds 30\n"
            + f"for ($i = 0; $i -lt {clicks}; $i++) {{\n"
            + f"  [TsDshWin32]::mouse_event({down_flag}, 0, 0, 0, [UIntPtr]::Zero)\n"
            + "  Start-Sleep -Milliseconds 25\n"
            + f"  [TsDshWin32]::mouse_event({up_flag}, 0, 0, 0, [UIntPtr]::Zero)\n"
            + "  Start-Sleep -Milliseconds 40\n"
            + "}\n"
        )
        _run_powershell(script)
        return abs_x, abs_y

    btn_num = "3" if button == "right" else "1"
    if shutil.which("xdotool"):
        subprocess.run(
            [
                "xdotool",
                "mousemove",
                "--sync",
                "--",
                str(abs_x),
                str(abs_y),
                "click",
                "--repeat",
                str(clicks),
                btn_num,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return abs_x, abs_y
    if shutil.which("ydotool"):
        btn_hex = "0xC1" if button == "right" else "0xC0"
        subprocess.run(["ydotool", "mousemove", "--absolute", "-x", str(abs_x), "-y", str(abs_y)], check=True)
        for _ in range(clicks):
            subprocess.run(["ydotool", "click", btn_hex], check=True)
        return abs_x, abs_y
    raise FileNotFoundError("Install xdotool (X11) or ydotool (Wayland) on Linux controllers.")


def send_remote_drag(
    start_x: float,
    start_y: float,
    end_x: float,
    end_y: float,
    *,
    app: str = DEFAULT_REMOTE_APP,
    relative: bool = False,
    normalized: bool = False,
    activate: bool = True,
) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    """Drag from start point to end point across macOS, Win7/10/11, and Linux controllers."""
    require_write_permission("remote_gui_drag")
    write_audit_log("remote_gui_drag", {"app": app, "start": [start_x, start_y], "end": [end_x, end_y]})
    fam = _controller_family()
    if activate:
        focus_remote_app(app)
    if relative or normalized:
        bounds = get_remote_window_bounds(app)
        sx, sy = bounds.resolve_point(start_x, start_y, normalized=normalized)
        ex, ey = bounds.resolve_point(end_x, end_y, normalized=normalized)
    else:
        sx, sy = int(round(start_x)), int(round(start_y))
        ex, ey = int(round(end_x)), int(round(end_y))

    if fam == "macos":
        cliclick = shutil.which("cliclick")
        if not cliclick:
            raise FileNotFoundError("cliclick is required for drag on macOS (`brew install cliclick`).")
        subprocess.run(
            [cliclick, f"dd:{_fmt_cliclick_xy(sx, sy)}", f"du:{_fmt_cliclick_xy(ex, ey)}"],
            check=True,
            capture_output=True,
            text=True,
        )
    elif fam == "windows":
        script = (
            _WIN32_CSHARP_HELPER
            + f"\n[TsDshWin32]::SetCursorPos({sx}, {sy}) | Out-Null\n"
            + "Start-Sleep -Milliseconds 40\n"
            + "[TsDshWin32]::mouse_event(0x02, 0, 0, 0, [UIntPtr]::Zero)\n"
            + "Start-Sleep -Milliseconds 60\n"
            + f"[TsDshWin32]::SetCursorPos({ex}, {ey}) | Out-Null\n"
            + "Start-Sleep -Milliseconds 60\n"
            + "[TsDshWin32]::mouse_event(0x04, 0, 0, 0, [UIntPtr]::Zero)\n"
        )
        _run_powershell(script)
    else:
        if not shutil.which("xdotool"):
            raise FileNotFoundError("xdotool is required for drag on Linux (`sudo apt install xdotool`).")
        subprocess.run(
            [
                "xdotool",
                "mousemove",
                "--sync",
                "--",
                str(sx),
                str(sy),
                "mousedown",
                "1",
                "mousemove",
                "--sync",
                "--",
                str(ex),
                str(ey),
                "mouseup",
                "1",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    return (sx, sy), (ex, ey)


def send_remote_text(
    text: str,
    *,
    app: str = DEFAULT_REMOTE_APP,
    press_enter: bool = False,
    activate: bool = True,
) -> None:
    """Type text into the active remote desktop window across macOS, Win7/10/11, and Linux."""
    require_write_permission("remote_gui_type")
    write_audit_log("remote_gui_type", {"app": app, "length": len(text), "enter": press_enter})
    fam = _controller_family()
    if activate:
        focus_remote_app(app)

    if fam == "macos":
        cliclick = shutil.which("cliclick")
        if cliclick:
            args = [cliclick, f"t:{text}"]
            if press_enter:
                args.append("kp:enter")
            subprocess.run(args, check=True, capture_output=True, text=True)
        else:
            esc = text.replace("\\", "\\\\").replace('"', '\\"')
            script = f'tell application "System Events" to keystroke "{esc}"'
            if press_enter:
                script += "\ntell application \"System Events\" to key code 36"
            subprocess.run(["osascript", "-e", script], check=True, capture_output=True, text=True)
        return

    if fam == "windows":
        payload = _escape_sendkeys(text) + ("{ENTER}" if press_enter else "")
        escaped = payload.replace("'", "''")
        script = (
            "Add-Type -AssemblyName System.Windows.Forms\n"
            f"[System.Windows.Forms.SendKeys]::SendWait('{escaped}')\n"
        )
        _run_powershell(script)
        return

    if shutil.which("xdotool"):
        subprocess.run(["xdotool", "type", "--clearmodifiers", "--", text], check=True, capture_output=True, text=True)
        if press_enter:
            subprocess.run(["xdotool", "key", "Return"], check=True, capture_output=True, text=True)
        return
    if shutil.which("wtype"):
        subprocess.run(["wtype", "--", text], check=True)
        if press_enter:
            subprocess.run(["wtype", "-k", "Return"], check=True)
        return
    raise FileNotFoundError("Install xdotool (X11) or wtype (Wayland) on Linux controllers.")


def send_remote_key(
    key_spec: str,
    *,
    app: str = DEFAULT_REMOTE_APP,
    activate: bool = True,
) -> None:
    """Send a key press (e.g. 'enter', 'esc', 'tab') across macOS, Win7/10/11, and Linux."""
    require_write_permission("remote_gui_key")
    write_audit_log("remote_gui_key", {"app": app, "key": key_spec})
    fam = _controller_family()
    if activate:
        focus_remote_app(app)

    if fam == "macos":
        cliclick = shutil.which("cliclick")
        if cliclick:
            cmd = key_spec if ":" in key_spec else f"kp:{key_spec}"
            subprocess.run([cliclick, cmd], check=True, capture_output=True, text=True)
        else:
            code_map = {"enter": 36, "return": 36, "esc": 53, "escape": 53, "tab": 48, "space": 49}
            kc = code_map.get(key_spec.lower())
            if kc is None:
                raise ValueError(f"Install cliclick for arbitrary key spec {key_spec!r} on macOS.")
            subprocess.run(
                ["osascript", "-e", f'tell application "System Events" to key code {kc}'],
                check=True,
                capture_output=True,
                text=True,
            )
        return

    if fam == "windows":
        token = _SENDKEYS_MAP.get(key_spec.lower(), key_spec)
        escaped = token.replace("'", "''")
        script = (
            "Add-Type -AssemblyName System.Windows.Forms\n"
            f"[System.Windows.Forms.SendKeys]::SendWait('{escaped}')\n"
        )
        _run_powershell(script)
        return

    xkey = _XDOTOOL_KEY_MAP.get(key_spec.lower(), key_spec)
    if shutil.which("xdotool"):
        subprocess.run(["xdotool", "key", xkey], check=True, capture_output=True, text=True)
        return
    if shutil.which("wtype"):
        subprocess.run(["wtype", "-k", xkey], check=True)
        return
    raise FileNotFoundError("Install xdotool (X11) or wtype (Wayland) on Linux controllers.")


def run_remote_macro(
    steps: Sequence[Dict[str, Any]],
    *,
    default_app: str = DEFAULT_REMOTE_APP,
    dry_run: bool = False,
) -> List[str]:
    """Execute a declarative sequence of GUI actions across Parsec or any supported remote client."""
    log: List[str] = []
    for idx, step in enumerate(steps, start=1):
        action = step.get("action", "")
        app = str(step.get("app") or default_app)

        if action == "connect":
            target = str(step["target"])
            msg = f"[{idx}] connect ({app}) -> {target}"
            if not dry_run:
                connect_remote_session(target, app=app)
            log.append(msg)
        elif action == "focus":
            msg = f"[{idx}] focus {app}"
            if not dry_run:
                focus_remote_app(app, float(step.get("wait", 0.25)))
            log.append(msg)
        elif action == "sleep":
            sec = float(step.get("seconds", 0.5))
            msg = f"[{idx}] sleep {sec}s"
            if not dry_run:
                time.sleep(sec)
            log.append(msg)
        elif action == "click":
            x, y = float(step["x"]), float(step["y"])
            btn = str(step.get("button", "left"))
            clicks = int(step.get("clicks", 1))
            rel = bool(step.get("relative", False))
            norm = bool(step.get("normalized", False))
            msg = f"[{idx}] click ({app}) ({x}, {y}) button={btn} clicks={clicks} rel={rel} norm={norm}"
            if not dry_run:
                send_remote_click(
                    x,
                    y,
                    app=app,
                    button=btn,
                    clicks=clicks,
                    relative=rel,
                    normalized=norm,
                    activate=bool(step.get("activate", False)),
                )
            log.append(msg)
        elif action == "drag":
            sx, sy = float(step["start_x"]), float(step["start_y"])
            ex, ey = float(step["end_x"]), float(step["end_y"])
            rel = bool(step.get("relative", False))
            norm = bool(step.get("normalized", False))
            msg = f"[{idx}] drag ({app}) ({sx},{sy}) -> ({ex},{ey}) rel={rel} norm={norm}"
            if not dry_run:
                send_remote_drag(
                    sx,
                    sy,
                    ex,
                    ey,
                    app=app,
                    relative=rel,
                    normalized=norm,
                    activate=bool(step.get("activate", False)),
                )
            log.append(msg)
        elif action == "type":
            txt = str(step["text"])
            enter = bool(step.get("enter", False))
            msg = f"[{idx}] type ({app}) {txt!r} enter={enter}"
            if not dry_run:
                send_remote_text(txt, app=app, press_enter=enter, activate=bool(step.get("activate", False)))
            log.append(msg)
        elif action == "key":
            key = str(step["key"])
            msg = f"[{idx}] key ({app}) {key}"
            if not dry_run:
                send_remote_key(key, app=app, activate=bool(step.get("activate", False)))
            log.append(msg)
        elif action == "screenshot":
            out = Path(step["path"])
            window_only = bool(step.get("window_only", False))
            msg = f"[{idx}] screenshot ({app}) -> {out} (window_only={window_only})"
            if not dry_run:
                capture_remote_screen(out, app=app, window_only=window_only)
            log.append(msg)
        else:
            raise ValueError(f"Unsupported macro action at step {idx}: {action!r}")
    return log


def load_macro_file(path: Path) -> List[Dict[str, Any]]:
    """Load macro steps from a JSON file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("steps"), list):
        return data["steps"]
    raise ValueError("Macro JSON must be a list of steps or an object with a 'steps' array.")
