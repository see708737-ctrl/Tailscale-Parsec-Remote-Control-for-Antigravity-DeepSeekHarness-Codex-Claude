"""Cross-platform DSH concurrent SSH/SCP execution (supports Win7/10/11, macOS, Linux controllers & hosts)."""

from __future__ import annotations

import base64
import concurrent.futures
import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from ts_dsh.security import (
    enforce_target_policy,
    negotiate_ssh_host_key_policy,
    require_write_permission,
    secure_file_chmod,
    validate_command_safety,
    write_audit_log,
)


def get_mux_socket_dir() -> Optional[Path]:
    """Return a short, owner-only (0700) directory for OpenSSH ControlMaster sockets on POSIX.

    Returns None on Windows (where OpenSSH does not support Unix domain ControlMaster sockets).
    Uses literal `/tmp/tsd-<uid>` so macOS never exceeds the 104-byte UNIX_PATH_MAX limit.
    """
    if os.name == "nt" or not hasattr(os, "getuid"):
        return None
    base = Path("/tmp") if Path("/tmp").is_dir() else Path(tempfile.gettempdir())
    mux_dir = base / f"tsd-{os.getuid()}"
    try:
        mux_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = mux_dir.lstat()
        if st.st_uid != os.getuid():
            return None
        secure_file_chmod(mux_dir, 0o700)
        return mux_dir
    except OSError:
        return None


@dataclass
class HostTarget:
    """Resolved SSH target."""

    address: str
    name: str = ""
    user: Optional[str] = None
    port: int = 22
    identity_file: Optional[str] = None
    os_hint: str = ""

    @property
    def label(self) -> str:
        return self.name or self.address

    @property
    def ssh_destination(self) -> str:
        return f"{self.user}@{self.address}" if self.user else self.address


@dataclass
class CommandResult:
    """Outcome of executing a remote command or file copy on one host."""

    host: str
    address: str
    returncode: int
    stdout: str
    stderr: str
    duration_sec: float
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _locate_executable(candidates: Sequence[str]) -> Optional[str]:
    for cand in candidates:
        expanded = os.path.expandvars(os.path.expanduser(cand))
        found = shutil.which(expanded)
        if found:
            return found
        if os.path.isfile(expanded):
            return expanded
    return None


def find_ssh_binaries() -> Dict[str, str]:
    """Locate OpenSSH (macOS/Linux/Win10/Win11/Win7 Git/Win32-OpenSSH) or PuTTY plink/pscp on Win7."""
    ssh_bin = _locate_executable(
        [
            "ssh",
            "ssh.exe",
            r"%SystemRoot%\System32\OpenSSH\ssh.exe",
            r"%ProgramFiles%\OpenSSH\ssh.exe",
            r"%ProgramFiles%\OpenSSH-Win64\ssh.exe",
            r"%ProgramFiles(x86)%\OpenSSH-Win32\ssh.exe",
            r"%ProgramFiles%\Git\usr\bin\ssh.exe",
            r"%ProgramFiles(x86)%\Git\usr\bin\ssh.exe",
        ]
    )
    scp_bin = _locate_executable(
        [
            "scp",
            "scp.exe",
            r"%SystemRoot%\System32\OpenSSH\scp.exe",
            r"%ProgramFiles%\OpenSSH\scp.exe",
            r"%ProgramFiles%\OpenSSH-Win64\scp.exe",
            r"%ProgramFiles(x86)%\OpenSSH-Win32\scp.exe",
            r"%ProgramFiles%\Git\usr\bin\scp.exe",
            r"%ProgramFiles(x86)%\Git\usr\bin\scp.exe",
        ]
    )
    if ssh_bin:
        return {"flavor": "openssh", "ssh": ssh_bin, "scp": scp_bin or "scp"}

    plink_bin = _locate_executable(
        [
            "plink",
            "plink.exe",
            r"%ProgramFiles%\PuTTY\plink.exe",
            r"%ProgramFiles(x86)%\PuTTY\plink.exe",
        ]
    )
    pscp_bin = _locate_executable(
        [
            "pscp",
            "pscp.exe",
            r"%ProgramFiles%\PuTTY\pscp.exe",
            r"%ProgramFiles(x86)%\PuTTY\pscp.exe",
        ]
    )
    if plink_bin:
        return {"flavor": "putty", "ssh": plink_bin, "scp": pscp_bin or "pscp"}

    return {"flavor": "openssh", "ssh": "ssh", "scp": "scp"}


def wrap_remote_shell_command(command: str, shell_mode: str = "auto") -> str:
    """Optionally wrap a command for Windows PowerShell (Win7 PS 2.0+ safe) or CMD targets."""
    mode = (shell_mode or "auto").lower()
    if mode in ("auto", "sh", "default"):
        return command
    if mode == "powershell":
        encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
        return f"powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}"
    if mode == "cmd":
        escaped = command.replace('"', r'\"')
        return f'cmd.exe /d /s /c "{escaped}"'
    raise ValueError(f"Unsupported shell mode {shell_mode!r}. Choose from: auto, sh, powershell, cmd")


def load_host_groups(config_path: Path) -> Dict[str, List[HostTarget]]:
    """Load host groups from a JSON config file."""
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    groups: Dict[str, List[HostTarget]] = {}
    for group_name, entries in (raw.get("groups") or {}).items():
        targets: List[HostTarget] = []
        for entry in entries:
            if isinstance(entry, str):
                if "@" in entry:
                    user, addr = entry.split("@", 1)
                    targets.append(HostTarget(address=addr, user=user))
                else:
                    targets.append(HostTarget(address=entry))
            elif isinstance(entry, dict):
                targets.append(
                    HostTarget(
                        address=entry["address"],
                        name=entry.get("name", ""),
                        user=entry.get("user"),
                        port=int(entry.get("port", 22)),
                        identity_file=entry.get("identity_file"),
                        os_hint=str(entry.get("os", "")),
                    )
                )
        groups[group_name] = targets
    return groups


def build_ssh_command(
    target: HostTarget,
    command: str,
    *,
    connect_timeout: int = 8,
    strict_host_key: Optional[str] = None,
    extra_ssh_opts: Optional[Sequence[str]] = None,
    ssh_binary: Optional[str] = None,
    flavor: Optional[str] = None,
    shell_mode: str = "auto",
    multiplex: bool = False,
    control_persist_sec: int = 600,
) -> List[str]:
    """Construct an argv list for non-interactive SSH execution (OpenSSH TOFU or Win7 PuTTY plink)."""
    wrapped_cmd = wrap_remote_shell_command(command, shell_mode=shell_mode)
    detected = find_ssh_binaries() if (ssh_binary is None or flavor is None) else {}
    resolved_flavor = flavor or detected.get("flavor", "openssh")
    resolved_bin = ssh_binary or detected.get("ssh", "ssh")

    if resolved_flavor == "putty":
        argv = [resolved_bin, "-batch", "-P", str(target.port)]
        if target.identity_file:
            argv.extend(["-i", target.identity_file])
        argv.append(target.ssh_destination)
        argv.append(wrapped_cmd)
        return argv

    # Hardened host-key checking: negotiates `accept-new` (TOFU) on OpenSSH >= 7.6,
    # falling back to `no` only on legacy Win7/CentOS OpenSSH < 7.6 unless overridden.
    host_key_policy = negotiate_ssh_host_key_policy(resolved_bin, requested=strict_host_key)
    argv = [
        resolved_bin,
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={connect_timeout}",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        f"StrictHostKeyChecking={host_key_policy}",
        "-p",
        str(target.port),
    ]
    if multiplex:
        mux_dir = get_mux_socket_dir()
        if mux_dir is not None:
            argv.extend(
                [
                    "-o",
                    "ControlMaster=auto",
                    "-o",
                    f"ControlPath={mux_dir}/%C",
                    "-o",
                    f"ControlPersist={control_persist_sec}",
                ]
            )
    if target.identity_file:
        argv.extend(["-i", target.identity_file])
    if extra_ssh_opts:
        for opt in extra_ssh_opts:
            argv.extend(["-o", opt])
    argv.append(target.ssh_destination)
    argv.append(wrapped_cmd)
    return argv


def execute_one(
    target: HostTarget,
    command: str,
    *,
    timeout: int = 30,
    connect_timeout: int = 8,
    strict_host_key: Optional[str] = None,
    extra_ssh_opts: Optional[Sequence[str]] = None,
    shell_mode: str = "auto",
    multiplex: bool = False,
    allow_public_targets: Optional[bool] = None,
) -> CommandResult:
    """Execute a single remote command via SSH with CIDR & command safety validation."""
    validate_command_safety(command)
    enforce_target_policy(target.address, allow_public=allow_public_targets)
    write_audit_log("dsh_exec", {"host": target.address, "shell_mode": shell_mode, "mux": multiplex, "cmd_preview": command[:160]})

    argv = build_ssh_command(
        target,
        command,
        connect_timeout=connect_timeout,
        strict_host_key=strict_host_key,
        extra_ssh_opts=extra_ssh_opts,
        shell_mode=shell_mode,
        multiplex=multiplex,
    )
    start = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return CommandResult(
            host=target.label,
            address=target.address,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_sec=round(time.monotonic() - start, 3),
        )
    except subprocess.TimeoutExpired as exc:
        return CommandResult(
            host=target.label,
            address=target.address,
            returncode=124,
            stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
            stderr=(exc.stderr or f"Command timed out after {timeout}s")
            if isinstance(exc.stderr, str)
            else f"Command timed out after {timeout}s",
            duration_sec=round(time.monotonic() - start, 3),
            timed_out=True,
        )
    except OSError as exc:
        return CommandResult(
            host=target.label,
            address=target.address,
            returncode=127,
            stdout="",
            stderr=str(exc),
            duration_sec=round(time.monotonic() - start, 3),
        )


def run_dsh(
    targets: Sequence[HostTarget],
    command: str,
    *,
    concurrency: int = 10,
    timeout: int = 30,
    connect_timeout: int = 8,
    strict_host_key: Optional[str] = None,
    extra_ssh_opts: Optional[Sequence[str]] = None,
    shell_mode: str = "auto",
    allow_public_targets: Optional[bool] = None,
) -> List[CommandResult]:
    """Run a command concurrently across all targets (DSH semantics)."""
    if not targets:
        return []
    validate_command_safety(command)
    for t in targets:
        enforce_target_policy(t.address, allow_public=allow_public_targets)

    workers = max(1, min(concurrency, len(targets)))
    results: List[CommandResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(
                execute_one,
                target,
                command,
                timeout=timeout,
                connect_timeout=connect_timeout,
                strict_host_key=strict_host_key,
                extra_ssh_opts=extra_ssh_opts,
                shell_mode=shell_mode,
                allow_public_targets=allow_public_targets,
            ): idx
            for idx, target in enumerate(targets)
        }
        ordered: Dict[int, CommandResult] = {}
        for fut in concurrent.futures.as_completed(future_map):
            ordered[future_map[fut]] = fut.result()
        for idx in range(len(targets)):
            results.append(ordered[idx])
    return results


def copy_one(
    target: HostTarget,
    local_path: str,
    remote_path: str,
    *,
    recursive: bool = False,
    timeout: int = 60,
    connect_timeout: int = 8,
    strict_host_key: Optional[str] = None,
    allow_public_targets: Optional[bool] = None,
) -> CommandResult:
    """Copy a local file or directory to a remote host via scp (or pscp on Win7 PuTTY)."""
    require_write_permission("dsh_copy")
    enforce_target_policy(target.address, allow_public=allow_public_targets)
    write_audit_log("dsh_copy", {"host": target.address, "src": local_path, "dst": remote_path})

    bins = find_ssh_binaries()
    if bins["flavor"] == "putty":
        argv = [bins["scp"], "-batch", "-P", str(target.port)]
        if recursive:
            argv.append("-r")
        if target.identity_file:
            argv.extend(["-i", target.identity_file])
        argv.append(local_path)
        argv.append(f"{target.ssh_destination}:{remote_path}")
    else:
        policy = negotiate_ssh_host_key_policy(bins["ssh"], requested=strict_host_key)
        argv = [
            bins["scp"],
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            "-o",
            f"StrictHostKeyChecking={policy}",
            "-P",
            str(target.port),
        ]
        if recursive:
            argv.append("-r")
        if target.identity_file:
            argv.extend(["-i", target.identity_file])
        argv.append(local_path)
        argv.append(f"{target.ssh_destination}:{remote_path}")

    start = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return CommandResult(
            host=target.label,
            address=target.address,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_sec=round(time.monotonic() - start, 3),
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            host=target.label,
            address=target.address,
            returncode=124,
            stdout="",
            stderr=f"SCP timed out after {timeout}s",
            duration_sec=round(time.monotonic() - start, 3),
            timed_out=True,
        )


def run_dsh_copy(
    targets: Sequence[HostTarget],
    local_path: str,
    remote_path: str,
    *,
    recursive: bool = False,
    concurrency: int = 8,
    timeout: int = 60,
    strict_host_key: Optional[str] = None,
    allow_public_targets: Optional[bool] = None,
) -> List[CommandResult]:
    """Copy a file/directory concurrently to multiple targets."""
    if not targets:
        return []
    require_write_permission("dsh_copy")
    for t in targets:
        enforce_target_policy(t.address, allow_public=allow_public_targets)

    workers = max(1, min(concurrency, len(targets)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                copy_one,
                target,
                local_path,
                remote_path,
                recursive=recursive,
                timeout=timeout,
                strict_host_key=strict_host_key,
                allow_public_targets=allow_public_targets,
            )
            for target in targets
        ]
        return [f.result() for f in futures]
