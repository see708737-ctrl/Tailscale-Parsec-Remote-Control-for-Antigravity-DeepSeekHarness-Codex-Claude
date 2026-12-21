"""Addon: Cross-platform explicit bi-directional clipboard sync (Win7/10/11, macOS, Linux).

Security by design:
  - Explicit on-demand push/pull only (no background clipboard polling daemon that could leak password managers).
  - UTF-8 Base64 transport over SSH avoids shell-quoting injection and CJK encoding corruption.
  - Strict payload size cap (default 256 KiB) prevents memory exhaustion.
"""

from __future__ import annotations

import base64
import json
import os
import platform
import shutil
import subprocess
from typing import Any, Dict, List, Optional

from ts_dsh.runner import HostTarget, execute_one, run_dsh
from ts_dsh.security import require_write_permission, write_audit_log


DEFAULT_MAX_CLIPBOARD_BYTES = 262_144  # 256 KiB


def _enforce_size(text: str, max_bytes: int = DEFAULT_MAX_CLIPBOARD_BYTES) -> bytes:
    raw = text.encode("utf-8")
    if len(raw) > max_bytes:
        raise ValueError(f"Clipboard payload ({len(raw)} bytes) exceeds safety limit ({max_bytes} bytes).")
    return raw


def get_local_clipboard(*, max_bytes: int = DEFAULT_MAX_CLIPBOARD_BYTES) -> str:
    """Read UTF-8 text from the local controller clipboard across macOS, Win7/10/11, and Linux."""
    sys_name = platform.system().lower()
    env = dict(os.environ, LANG="en_US.UTF-8", LC_CTYPE="UTF-8")

    if sys_name == "darwin":
        proc = subprocess.run(["pbpaste"], capture_output=True, env=env, check=True, timeout=5)
        raw = proc.stdout[: max_bytes + 1]
        if len(raw) > max_bytes:
            raise ValueError(f"Local clipboard exceeds {max_bytes} bytes cap.")
        return raw.decode("utf-8", errors="replace")

    if sys_name == "windows":
        # `-Sta` (Single-Threaded Apartment) is mandatory for .NET Clipboard on Win7 PowerShell 2.0 ~ Win11!
        ps_bin = shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        script = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            "$t = [System.Windows.Forms.Clipboard]::GetText(); "
            "$b = [System.Text.Encoding]::UTF8.GetBytes($t); "
            "[Console]::Out.Write([Convert]::ToBase64String($b))"
        )
        enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        proc = subprocess.run(
            [ps_bin, "-Sta", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
            capture_output=True,
            text=True,
            check=True,
            timeout=8,
        )
        decoded = base64.b64decode(proc.stdout.strip() or "")
        if len(decoded) > max_bytes:
            raise ValueError(f"Local clipboard exceeds {max_bytes} bytes cap.")
        return decoded.decode("utf-8", errors="replace")

    # Linux (Wayland -> X11 fallback)
    if shutil.which("wl-paste"):
        proc = subprocess.run(["wl-paste", "--no-newline"], capture_output=True, env=env, check=True, timeout=5)
    elif shutil.which("xclip"):
        proc = subprocess.run(["xclip", "-selection", "clipboard", "-o"], capture_output=True, env=env, check=True, timeout=5)
    elif shutil.which("xsel"):
        proc = subprocess.run(["xsel", "--clipboard", "--output"], capture_output=True, env=env, check=True, timeout=5)
    else:
        raise FileNotFoundError("Install wl-clipboard (Wayland) or xclip/xsel (X11) for Linux clipboard access.")

    if len(proc.stdout) > max_bytes:
        raise ValueError(f"Local clipboard exceeds {max_bytes} bytes cap.")
    return proc.stdout.decode("utf-8", errors="replace")


def set_local_clipboard(text: str, *, max_bytes: int = DEFAULT_MAX_CLIPBOARD_BYTES) -> int:
    """Write UTF-8 text into the local controller clipboard across macOS, Win7/10/11, and Linux."""
    require_write_permission("clipboard_set_local")
    raw = _enforce_size(text, max_bytes=max_bytes)
    sys_name = platform.system().lower()
    env = dict(os.environ, LANG="en_US.UTF-8", LC_CTYPE="UTF-8")

    if sys_name == "darwin":
        subprocess.run(["pbcopy"], input=raw, env=env, check=True, timeout=5)
        return len(raw)

    if sys_name == "windows":
        ps_bin = shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        b64_payload = base64.b64encode(raw).decode("ascii")
        script = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            f"$b = [Convert]::FromBase64String('{b64_payload}'); "
            "$t = [System.Text.Encoding]::UTF8.GetString($b); "
            "if ($t.Length -gt 0) { [System.Windows.Forms.Clipboard]::SetText($t) } "
            "else { [System.Windows.Forms.Clipboard]::Clear() }"
        )
        enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        subprocess.run(
            [ps_bin, "-Sta", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
            capture_output=True,
            check=True,
            timeout=8,
        )
        return len(raw)

    if shutil.which("wl-copy"):
        subprocess.run(["wl-copy"], input=raw, env=env, check=True, timeout=5)
    elif shutil.which("xclip"):
        subprocess.run(["xclip", "-selection", "clipboard", "-i"], input=raw, env=env, check=True, timeout=5)
    elif shutil.which("xsel"):
        subprocess.run(["xsel", "--clipboard", "--input"], input=raw, env=env, check=True, timeout=5)
    else:
        raise FileNotFoundError("Install wl-clipboard (Wayland) or xclip/xsel (X11) for Linux clipboard access.")
    return len(raw)


def _build_remote_set_cmd(b64_utf8: str, remote_os: str) -> tuple[str, str]:
    """Return (command, shell_mode) to write Base64-encoded UTF-8 text into remote clipboard safely."""
    ros = remote_os.lower()
    if ros in ("windows", "win7", "win10", "win11"):
        # Note: Invoke an inner powershell -Sta process so Win7/10/11 OpenSSH non-STA sessions succeed!
        inner = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            f"$s=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64_utf8}')); "
            "if($s.Length -gt 0){[System.Windows.Forms.Clipboard]::SetText($s)}else{[System.Windows.Forms.Clipboard]::Clear()}; "
            "Write-Output 'clipboard_updated'"
        )
        inner_enc = base64.b64encode(inner.encode("utf-16-le")).decode("ascii")
        return f"powershell -Sta -NoLogo -NoProfile -NonInteractive -EncodedCommand {inner_enc}", "cmd"

    if ros == "macos":
        return f"printf '%s' '{b64_utf8}' | base64 -D | LANG=en_US.UTF-8 pbcopy && echo clipboard_updated", "sh"

    # Linux (zero Python required on remote target: POSIX base64 + wl-copy/xclip/xsel)
    sh_cmd = (
        f"printf '%s' '{b64_utf8}' | base64 -d | ("
        "if [ -n \"${WAYLAND_DISPLAY:-}\" ] && command -v wl-copy >/dev/null 2>&1; then wl-copy; "
        "elif command -v xclip >/dev/null 2>&1; then DISPLAY=\"${DISPLAY:-:0}\" xclip -selection clipboard -i; "
        "else DISPLAY=\"${DISPLAY:-:0}\" xsel --clipboard --input; fi) && echo clipboard_updated"
    )
    return sh_cmd, "sh"


def _build_remote_get_cmd(remote_os: str) -> tuple[str, str]:
    """Return (command, shell_mode) that prints Base64-encoded UTF-8 clipboard from remote host."""
    ros = remote_os.lower()
    if ros in ("windows", "win7", "win10", "win11"):
        inner = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            "$t=[System.Windows.Forms.Clipboard]::GetText(); "
            "[Console]::Out.Write([Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($t)))"
        )
        inner_enc = base64.b64encode(inner.encode("utf-16-le")).decode("ascii")
        return f"powershell -Sta -NoLogo -NoProfile -NonInteractive -EncodedCommand {inner_enc}", "cmd"

    if ros == "macos":
        return "LANG=en_US.UTF-8 pbpaste | base64 | tr -d '\\r\\n'", "sh"

    sh_cmd = (
        "(if [ -n \"${WAYLAND_DISPLAY:-}\" ] && command -v wl-paste >/dev/null 2>&1; then wl-paste --no-newline; "
        "elif command -v xclip >/dev/null 2>&1; then DISPLAY=\"${DISPLAY:-:0}\" xclip -selection clipboard -o; "
        "else DISPLAY=\"${DISPLAY:-:0}\" xsel --clipboard --output; fi) | base64 | tr -d '\\r\\n'"
    )
    return sh_cmd, "sh"


def push_clipboard_to_remotes(
    targets: List[HostTarget],
    *,
    remote_os: str,
    text: Optional[str] = None,
    max_bytes: int = DEFAULT_MAX_CLIPBOARD_BYTES,
) -> Dict[str, Any]:
    """Push explicit text (or local clipboard when text is None) to one or multiple remote hosts."""
    require_write_permission("clipboard_push")
    content = text if text is not None else get_local_clipboard(max_bytes=max_bytes)
    raw = _enforce_size(content, max_bytes=max_bytes)
    b64 = base64.b64encode(raw).decode("ascii")
    cmd, shell_mode = _build_remote_set_cmd(b64, remote_os)
    results = run_dsh(targets, cmd, timeout=15, shell_mode=shell_mode)
    write_audit_log(
        "clipboard_push",
        {"targets": [t.address for t in targets], "remote_os": remote_os, "bytes": len(raw)},
    )
    return {
        "direction": "push",
        "bytes": len(raw),
        "remote_os": remote_os,
        "results": [r.to_dict() for r in results],
    }


def pull_clipboard_from_remote(
    target: HostTarget,
    *,
    remote_os: str,
    write_to_local: bool = False,
    max_bytes: int = DEFAULT_MAX_CLIPBOARD_BYTES,
) -> Dict[str, Any]:
    """Pull clipboard text from a remote host, optionally syncing it into the local clipboard."""
    cmd, shell_mode = _build_remote_get_cmd(remote_os)
    res = execute_one(target, cmd, timeout=15, shell_mode=shell_mode)
    if not res.ok:
        raise RuntimeError(f"Failed to read remote clipboard from {target.address}: {res.stderr.strip()}")
    raw = base64.b64decode(res.stdout.strip() or "")
    if len(raw) > max_bytes:
        raise ValueError(f"Remote clipboard ({len(raw)} bytes) exceeds safety limit ({max_bytes} bytes).")
    text = raw.decode("utf-8", errors="replace")
    if write_to_local:
        set_local_clipboard(text, max_bytes=max_bytes)
    write_audit_log(
        "clipboard_pull",
        {"source": target.address, "remote_os": remote_os, "bytes": len(raw), "synced_local": write_to_local},
    )
    return {
        "direction": "pull",
        "source": target.address,
        "bytes": len(raw),
        "synced_to_local": write_to_local,
        "text": text,
    }


CLIPBOARD_MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "addon_clipboard_sync",
        "description": (
            "[Optional Addon: clipboard] Explicit on-demand clipboard read/write/push/pull across "
            "Win7 (PS2.0 -Sta), Win10, Win11, macOS, and Linux over encrypted SSH."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["get_local", "set_local", "push", "pull"],
                },
                "text": {"type": "string", "description": "Explicit text for set_local or push."},
                "hosts": {"type": "array", "items": {"type": "string"}},
                "remote_os": {
                    "type": "string",
                    "enum": ["win11", "win10", "win7", "windows", "macos", "linux"],
                    "default": "win11",
                },
                "write_to_local": {"type": "boolean", "default": False},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    }
]


def execute_clipboard_mcp_tool(name: str, args: Dict[str, Any]) -> List[Dict[str, Any]]:
    if name != "addon_clipboard_sync":
        raise KeyError(name)
    act = str(args["action"])
    if act == "get_local":
        return [{"type": "text", "text": json.dumps({"text": get_local_clipboard()}, ensure_ascii=False)}]
    if act == "set_local":
        n = set_local_clipboard(str(args.get("text", "")))
        return [{"type": "text", "text": json.dumps({"updated_local_bytes": n})}]

    raw_hosts = args.get("hosts") or []
    if not raw_hosts:
        raise ValueError("`hosts` is required for clipboard push/pull.")
    targets: List[HostTarget] = []
    for h in raw_hosts:
        if "@" in h:
            u, addr = h.split("@", 1)
            targets.append(HostTarget(address=addr, user=u))
        else:
            targets.append(HostTarget(address=h))

    ros = str(args.get("remote_os", "win11"))
    if act == "push":
        out = push_clipboard_to_remotes(targets, remote_os=ros, text=args.get("text"))
        return [{"type": "text", "text": json.dumps(out, indent=2, ensure_ascii=False)}]
    if act == "pull":
        out = pull_clipboard_from_remote(
            targets[0],
            remote_os=ros,
            write_to_local=bool(args.get("write_to_local", False)),
        )
        return [{"type": "text", "text": json.dumps(out, indent=2, ensure_ascii=False)}]
    raise ValueError(f"Unsupported clipboard action: {act!r}")
