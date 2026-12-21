"""Addon: Hardened HTTP/SSE & Streamable HTTP Remote MCP Server for Claude & OpenAI Codex.

Endpoints supported simultaneously:
  1. `POST /mcp`                      : Modern MCP Streamable HTTP JSON-RPC endpoint (Codex `--url` & Claude).
  2. `GET  /sse` + `POST /messages`   : Classic MCP HTTP+SSE dual-channel transport (`session_id` queue).
  3. `GET  /health`                   : Liveness check (requires Bearer token unless /healthz public disabled).

Security Hardening Built-In:
  - Binds strictly to `127.0.0.1` or local Tailscale CGNAT IP (`--bind-tailscale`) by default; refuses `0.0.0.0`
    unless `--allow-public-bind` is explicitly passed.
  - Mandatory constant-time (`hmac.compare_digest`) Bearer Token authentication (auto-generates a 256-bit
    cryptographic token if none is supplied).
  - DNS-Rebinding & Browser CSRF protection via strict `Origin` header validation.
  - 1 MiB request body limit + optional TLS (`--tls-cert` / `--tls-key`) + audit logging.
"""

from __future__ import annotations

import hmac
import http.server
import json
import os
import queue
import secrets
import ssl
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ts_dsh import __version__
from ts_dsh.mcp_server import handle_jsonrpc_message
from ts_dsh.mesh import discover_mesh_nodes
from ts_dsh.security import is_allowed_target_address, write_audit_log


MAX_HTTP_BODY_BYTES = 1_048_576  # 1 MiB


def resolve_tailscale_self_ip() -> str:
    """Find the local machine's Tailscale IPv4 address for zero-exposure mesh binding."""
    nodes = discover_mesh_nodes(provider="tailscale", include_self=True)
    for n in nodes:
        if n.is_self and n.ipv4:
            return n.ipv4
    raise RuntimeError("Could not determine local Tailscale IPv4 address. Is Tailscale running?")


class SseSessionRegistry:
    """Thread-safe SSE session event queues for `GET /sse` + `POST /messages?session_id=...`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._queues: Dict[str, "queue.Queue[Optional[str]]"] = {}

    def create(self) -> Tuple[str, "queue.Queue[Optional[str]]"]:
        sid = secrets.token_urlsafe(18)
        q: "queue.Queue[Optional[str]]" = queue.Queue(maxsize=256)
        with self._lock:
            self._queues[sid] = q
        return sid, q

    def get(self, sid: str) -> Optional["queue.Queue[Optional[str]]"]:
        with self._lock:
            return self._queues.get(sid)

    def remove(self, sid: str) -> None:
        with self._lock:
            q = self._queues.pop(sid, None)
        if q is not None:
            try:
                q.put_nowait(None)
            except queue.Full:
                pass


class HardenedMcpHttpServer(http.server.ThreadingHTTPServer):
    """Threaded HTTP server carrying MCP auth token, allowed origins, and enabled addons."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Any,
        *,
        bearer_token: str,
        enabled_addons: Iterable[str] = (),
        allowed_origins: Iterable[str] = (),
    ) -> None:
        super().__init__(server_address, handler_cls)
        self.bearer_token = bearer_token
        self.enabled_addons = tuple(enabled_addons)
        self.allowed_origins = tuple(allowed_origins)
        self.sessions = SseSessionRegistry()


class McpHttpRequestHandler(http.server.BaseHTTPRequestHandler):
    """Handles Streamable HTTP (`POST /mcp`) and HTTP+SSE (`GET /sse`, `POST /messages`)."""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"[ts-dsh-http-mcp] {self.address_string()} - {fmt % args}\n")

    @property
    def mcp_server(self) -> HardenedMcpHttpServer:
        return self.server  # type: ignore[return-value]

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def _check_security(self) -> bool:
        # 1. Origin guard against browser CSRF / DNS rebinding
        origin = self.headers.get("Origin", "").strip()
        if origin:
            allowed = self.mcp_server.allowed_origins
            if not allowed or origin not in allowed:
                write_audit_log("http_mcp_blocked_origin", {"origin": origin, "client": self.client_address[0]})
                self._send_json(403, {"error": "Forbidden Origin"})
                return False

        # 2. Constant-time Bearer token check
        auth = self.headers.get("Authorization", "")
        expected = f"Bearer {self.mcp_server.bearer_token}"
        if not hmac.compare_digest(auth.encode("utf-8"), expected.encode("utf-8")):
            write_audit_log("http_mcp_unauthorized", {"path": self.path, "client": self.client_address[0]})
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer realm="ts-parsec-dsh-mcp"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False
        return True

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        length_str = self.headers.get("Content-Length", "0")
        try:
            length = int(length_str)
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return None
        if length <= 0 or length > MAX_HTTP_BODY_BYTES:
            self._send_json(413, {"error": f"Payload must be between 1 and {MAX_HTTP_BODY_BYTES} bytes"})
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            self._send_json(400, {"error": "Malformed JSON"})
            return None

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_security():
            return

        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "name": "ts-parsec-dsh",
                    "version": __version__,
                    "addons": list(self.mcp_server.enabled_addons),
                },
            )
            return

        if parsed.path == "/sse":
            sid, q = self.mcp_server.sessions.create()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            try:
                endpoint_evt = f"event: endpoint\ndata: /messages?session_id={sid}\n\n".encode("utf-8")
                self.wfile.write(endpoint_evt)
                self.wfile.flush()

                while True:
                    try:
                        item = q.get(timeout=15.0)
                    except queue.Empty:
                        # SSE keepalive comment
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        continue
                    if item is None:
                        break
                    frame = f"event: message\ndata: {item}\n\n".encode("utf-8")
                    self.wfile.write(frame)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                self.mcp_server.sessions.remove(sid)
            return

        self._send_json(404, {"error": "Not Found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_security():
            return

        parsed = urllib.parse.urlparse(self.path)

        # 1. Streamable HTTP MCP (`POST /mcp`)
        if parsed.path == "/mcp":
            msg = self._read_json_body()
            if msg is None:
                return
            write_audit_log("http_mcp_rpc", {"method": msg.get("method"), "client": self.client_address[0]})
            resp = handle_jsonrpc_message(msg, enabled_addons=self.mcp_server.enabled_addons)
            if resp is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send_json(200, resp)
            return

        # 2. Classic SSE companion endpoint (`POST /messages?session_id=...`)
        if parsed.path == "/messages":
            qs = urllib.parse.parse_qs(parsed.query)
            sid = (qs.get("session_id") or [""])[0]
            q = self.mcp_server.sessions.get(sid)
            if q is None:
                self._send_json(404, {"error": "Unknown or expired SSE session_id"})
                return
            msg = self._read_json_body()
            if msg is None:
                return
            write_audit_log("sse_mcp_rpc", {"method": msg.get("method"), "client": self.client_address[0]})
            resp = handle_jsonrpc_message(msg, enabled_addons=self.mcp_server.enabled_addons)
            if resp is not None:
                q.put(json.dumps(resp, ensure_ascii=False))
            self._send_json(202, {"accepted": True})
            return

        self._send_json(404, {"error": "Not Found"})


def create_http_mcp_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    bearer_token: Optional[str] = None,
    bind_tailscale: bool = False,
    allow_public_bind: bool = False,
    enabled_addons: Iterable[str] = (),
    allowed_origins: Iterable[str] = (),
    tls_cert: Optional[Path] = None,
    tls_key: Optional[Path] = None,
) -> Tuple[HardenedMcpHttpServer, str, str]:
    """Instantiate (without blocking) a hardened HTTP/SSE MCP server and return (server, bind_host, token)."""
    bind_host = resolve_tailscale_self_ip() if bind_tailscale else host

    if not allow_public_bind:
        if bind_host in ("0.0.0.0", "::", "") or not is_allowed_target_address(bind_host, allow_public=False):
            raise PermissionError(
                f"Refusing to bind remote MCP server to non-mesh/public address {bind_host!r}. "
                "Bind to 127.0.0.1, use --bind-tailscale (100.64.0.0/10), or pass --allow-public-bind with TLS."
            )

    token = bearer_token or os.environ.get("TS_DSH_MCP_TOKEN", "").strip() or secrets.token_urlsafe(32)
    if len(token) < 16:
        raise ValueError("MCP Bearer token must be at least 16 characters long.")

    srv = HardenedMcpHttpServer(
        (bind_host, port),
        McpHttpRequestHandler,
        bearer_token=token,
        enabled_addons=enabled_addons,
        allowed_origins=allowed_origins,
    )

    if tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key) if tls_key else None)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)

    return srv, bind_host, token


def run_http_mcp_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    bearer_token: Optional[str] = None,
    bind_tailscale: bool = False,
    allow_public_bind: bool = False,
    enabled_addons: Iterable[str] = (),
    tls_cert: Optional[Path] = None,
    tls_key: Optional[Path] = None,
) -> int:
    """Start the HTTP/SSE + Streamable HTTP MCP server and print Codex/Claude connection instructions."""
    srv, bind_host, token = create_http_mcp_server(
        host=host,
        port=port,
        bearer_token=bearer_token,
        bind_tailscale=bind_tailscale,
        allow_public_bind=allow_public_bind,
        enabled_addons=enabled_addons,
        tls_cert=tls_cert,
        tls_key=tls_key,
    )
    scheme = "https" if tls_cert else "http"
    actual_port = srv.server_address[1]
    streamable_url = f"{scheme}://{bind_host}:{actual_port}/mcp"
    sse_url = f"{scheme}://{bind_host}:{actual_port}/sse"

    sys.stderr.write(
        f"[+] ts-parsec-dsh Remote MCP Server listening on {scheme}://{bind_host}:{actual_port}\n"
        f"    Streamable HTTP (Codex / Claude): {streamable_url}\n"
        f"    HTTP + SSE Legacy               : {sse_url}\n"
        f"    Enabled Addons                  : {list(enabled_addons) or 'none (core only)'}\n"
        f"    Bearer Token (TS_DSH_MCP_TOKEN) : {token}\n\n"
        f"    Codex CLI connect:\n"
        f"      export TS_DSH_MCP_TOKEN='{token}'\n"
        f"      codex mcp add ts-dsh-remote --url {streamable_url} --bearer-token-env-var TS_DSH_MCP_TOKEN\n\n"
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
