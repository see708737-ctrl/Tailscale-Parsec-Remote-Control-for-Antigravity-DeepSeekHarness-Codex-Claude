"""Parsec-specific compatibility facade over `ts_dsh.remote_gui` (Parsec primary backend)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ts_dsh.remote_gui import (
    WindowBounds,
    capture_remote_screen,
    connect_remote_session,
    focus_remote_app,
    get_backend_status,
    get_remote_window_bounds,
    load_macro_file,
    run_remote_macro,
    send_remote_click,
    send_remote_drag,
    send_remote_key,
    send_remote_text,
)


def is_parsec_running() -> Dict[str, Any]:
    """Check whether Parsec client process (parsecd) is active."""
    return get_backend_status("parsec")


def focus_parsec(wait_sec: float = 0.25) -> None:
    """Bring Parsec client window to the foreground."""
    focus_remote_app("parsec", wait_sec=wait_sec)


def get_parsec_window_bounds() -> WindowBounds:
    """Query the front Parsec window position and size via System Events."""
    return get_remote_window_bounds("parsec")


def capture_screen(output_path: Path, *, region: Optional[WindowBounds] = None) -> Path:
    """Capture the full display or the Parsec window region to a PNG file."""
    return capture_remote_screen(output_path, app="parsec", region=region)


def connect_parsec(peer_id_or_uri: str) -> str:
    """Connect to a Parsec host by peer_id or `parsec://` URI."""
    return connect_remote_session(peer_id_or_uri, app="parsec")


def send_click(
    x: float,
    y: float,
    *,
    button: str = "left",
    clicks: int = 1,
    relative: bool = False,
    normalized: bool = False,
    activate: bool = True,
) -> Tuple[int, int]:
    """Click at absolute, window-relative, or normalized (0..1) Parsec coordinates."""
    return send_remote_click(
        x,
        y,
        app="parsec",
        button=button,
        clicks=clicks,
        relative=relative,
        normalized=normalized,
        activate=activate,
    )


def send_drag(
    start_x: float,
    start_y: float,
    end_x: float,
    end_y: float,
    *,
    relative: bool = False,
    normalized: bool = False,
    activate: bool = True,
) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    """Drag inside the Parsec window."""
    return send_remote_drag(
        start_x,
        start_y,
        end_x,
        end_y,
        app="parsec",
        relative=relative,
        normalized=normalized,
        activate=activate,
    )


def send_text(text: str, *, press_enter: bool = False, activate: bool = True) -> None:
    """Type ASCII/Unicode text into the active Parsec remote session."""
    send_remote_text(text, app="parsec", press_enter=press_enter, activate=activate)


def send_key(key_spec: str, *, activate: bool = True) -> None:
    """Send a key press (e.g. 'enter', 'esc', 'tab') or combo via cliclick."""
    send_remote_key(key_spec, app="parsec", activate=activate)


def run_macro_steps(steps: List[Dict[str, Any]], *, dry_run: bool = False) -> List[str]:
    """Execute a declarative sequence of Parsec GUI automation steps."""
    return run_remote_macro(steps, default_app="parsec", dry_run=dry_run)


__all__ = [
    "WindowBounds",
    "capture_screen",
    "connect_parsec",
    "focus_parsec",
    "get_parsec_window_bounds",
    "is_parsec_running",
    "load_macro_file",
    "run_macro_steps",
    "send_click",
    "send_drag",
    "send_key",
    "send_text",
]
