"""Unit & integration tests for security guards and optional modular addons (vdd, wol, clipboard, http_mcp)."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from ts_dsh.agent_bridge import get_anthropic_tools, get_openai_tools
from ts_dsh.linux_fast import (
    fast_linux_exec,
    parse_ssh_config,
    resolve_linux_target,
)
from ts_dsh.mcp_server import execute_tool, get_effective_mcp_tools
from ts_dsh.mesh import MeshNode, parse_tailscale_json
from ts_dsh.remote_gui import connect_remote_session, _decode_console_bytes, _fmt_cliclick_xy
from ts_dsh.runner import HostTarget, build_ssh_command, execute_one
from ts_dsh.security import (
    enforce_target_policy,
    is_allowed_target_address,
    negotiate_ssh_host_key_policy,
    validate_command_safety,
)
from ts_dsh_addons import parse_enabled_addons
from ts_dsh_addons.clipboard import _build_remote_get_cmd, _build_remote_set_cmd, _enforce_size
from ts_dsh_addons.http_mcp import create_http_mcp_server
from ts_dsh_addons.vdd import (
    VddSpec,
    deploy_vdd_remote,
    generate_rdp_console_handoff_script,
    generate_vdd_script,
)
from ts_dsh_addons.wol import build_magic_packet, normalize_mac


class TestSecurityHardening(unittest.TestCase):
    def test_mesh_and_private_cidr_guard(self) -> None:
        self.assertTrue(is_allowed_target_address("100.64.0.10"))        # Tailscale CGNAT
        self.assertTrue(is_allowed_target_address("192.168.1.50"))       # RFC1918 LAN
        self.assertTrue(is_allowed_target_address("fd7a:115c:a1e0::1"))  # Tailscale IPv6 ULA
        self.assertTrue(is_allowed_target_address("win11.tailnet.ts.net"))
        self.assertFalse(is_allowed_target_address("8.8.8.8", allow_public=False))
        self.assertFalse(is_allowed_target_address("attacker.example.com", allow_public=False))

        with self.assertRaises(PermissionError):
            enforce_target_policy("8.8.8.8", allow_public=False)

    def test_destructive_command_guard_and_readonly_mode(self) -> None:
        with self.assertRaises(PermissionError):
            validate_command_safety("rm -rf /")
        with self.assertRaises(PermissionError):
            validate_command_safety("Format-Volume -DriveLetter C")

        with mock.patch.dict(os.environ, {"TS_DSH_READONLY": "1"}):
            with self.assertRaises(PermissionError):
                execute_one(HostTarget(address="100.82.0.2"), "hostname")

    def test_openssh_host_key_policy_negotiation(self) -> None:
        self.assertEqual(negotiate_ssh_host_key_policy("ssh", requested="yes"), "yes")
        cmd = build_ssh_command(
            HostTarget(address="100.82.0.2"),
            "whoami",
            ssh_binary="ssh",
            flavor="openssh",
            strict_host_key="accept-new",
        )
        self.assertIn("StrictHostKeyChecking=accept-new", cmd)


class TestAddonOptInArchitecture(unittest.TestCase):
    def test_addons_disabled_by_default(self) -> None:
        self.assertEqual(parse_enabled_addons(""), [])
        core_tools = get_effective_mcp_tools([])
        core_names = {t["name"] for t in core_tools}
        self.assertNotIn("addon_vdd_manage", core_names)
        self.assertNotIn("addon_wol_wake", core_names)
        self.assertNotIn("addon_clipboard_sync", core_names)

        # Calling an addon tool when disabled raises PermissionError
        with self.assertRaises(PermissionError):
            execute_tool("addon_vdd_manage", {"os_target": "win11"}, enabled_addons=[])

    def test_addons_opt_in_selective_and_all(self) -> None:
        self.assertEqual(parse_enabled_addons("vdd,wol"), ["vdd", "wol"])
        all_tools = get_effective_mcp_tools(parse_enabled_addons("all"))
        names = {t["name"] for t in all_tools}
        self.assertIn("addon_vdd_manage", names)
        self.assertIn("addon_wol_wake", names)
        self.assertIn("addon_clipboard_sync", names)

        self.assertEqual(len(get_openai_tools(addons=["vdd"])), len(get_anthropic_tools(addons=["vdd"])))


class TestVddWolClipboardAddons(unittest.TestCase):
    def test_vdd_generation_and_dry_run_safety(self) -> None:
        spec_w11 = VddSpec(os_target="win11", width=2560, height=1440, refresh_hz=120, backend="usbmmidd")
        script_w11 = generate_vdd_script(spec_w11)
        self.assertIn("deviceinstaller64.exe enableidd 1", script_w11)

        spec_lin = VddSpec(os_target="linux", width=1920, height=1080, refresh_hz=60)
        script_lin = generate_vdd_script(spec_lin)
        self.assertIn("20-ts-dsh-vdd.conf", script_lin)

        spec_w7 = VddSpec(os_target="win7")
        self.assertIn("IddCx", generate_vdd_script(spec_w7))

        # Remote deploy defaults to apply=False (no SSH execution)
        plan = deploy_vdd_remote([HostTarget(address="100.82.0.2")], spec_w11, apply=False)
        self.assertFalse(plan["applied"])

    def test_wol_magic_packet_construction(self) -> None:
        mac_bytes = normalize_mac("AA:BB:CC:11:22:33")
        self.assertEqual(len(mac_bytes), 6)
        pkt = build_magic_packet("AA-BB-CC-11-22-33")
        self.assertEqual(len(pkt), 102)
        self.assertTrue(pkt.startswith(b"\xff" * 6))
        pkt_sec = build_magic_packet("AABB.CC11.2233", secure_on_hex="010203040506")
        self.assertEqual(len(pkt_sec), 108)

    def test_clipboard_commands_and_size_cap(self) -> None:
        with self.assertRaises(ValueError):
            _enforce_size("x" * 1024, max_bytes=512)

        win_set, mode = _build_remote_set_cmd("aGVsbG8=", "win7")
        self.assertIn("-Sta", win_set)
        self.assertEqual(mode, "cmd")

        mac_get, mode_m = _build_remote_get_cmd("macos")
        self.assertIn("pbpaste", mac_get)
        self.assertEqual(mode_m, "sh")


class TestEnvironmentResilience(unittest.TestCase):
    def test_multimonitor_negative_coordinates_cliclick_format(self) -> None:
        self.assertEqual(_fmt_cliclick_xy(500, 300), "500,300")
        self.assertEqual(_fmt_cliclick_xy(-1280, -40), "=-1280,=-40")

    def test_gb18030_and_utf8_console_decoding(self) -> None:
        gbk_bytes = "中文进程名.exe".encode("gb18030")
        self.assertEqual(_decode_console_bytes(gbk_bytes), "中文进程名.exe")
        utf8_bytes = "正常UTF8".encode("utf-8")
        self.assertEqual(_decode_console_bytes(utf8_bytes), "正常UTF8")

    def test_tailscale_stopped_state_and_relay_detection(self) -> None:
        with self.assertRaises(RuntimeError):
            parse_tailscale_json({"BackendState": "Stopped"})

        nodes = parse_tailscale_json(
            {
                "BackendState": "Running",
                "Peer": {
                    "p1": {
                        "HostName": "relayed-win",
                        "TailscaleIPs": ["100.64.0.55"],
                        "OS": "windows",
                        "Online": True,
                        "Relay": "hkg",
                        "CurAddr": "",
                    }
                },
            }
        )
        self.assertEqual(nodes[0].link_mode, "relay:hkg")

    def test_rdp_console_handoff_script(self) -> None:
        self.assertIn("tscon.exe", generate_rdp_console_handoff_script())


class TestLinuxFastSshAndAntiParsecGuard(unittest.TestCase):
    def test_parse_ssh_config_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config"
            cfg.write_text(
                "Host home-linux\n"
                "    HostName 100.64.0.99\n"
                "    User ubuntu\n"
                "    Port 2222\n"
                "    IdentityFile ~/.ssh/id_ed25519\n"
                "\n"
                "Host *\n"
                "    ServerAliveInterval 15\n",
                encoding="utf-8",
            )
            parsed = parse_ssh_config(cfg)
            self.assertIn("home-linux", parsed)
            self.assertNotIn("*", parsed)
            target = resolve_linux_target("home-linux", ssh_config_path=cfg)
            self.assertEqual(target.address, "100.64.0.99")
            self.assertEqual(target.user, "ubuntu")
            self.assertEqual(target.port, 2222)

    def test_auto_and_substring_linux_resolution_and_multiplexing(self) -> None:
        fake_linux_nodes = [
            MeshNode(
                hostname="gpu-rig-ms-7e06",
                ipv4="100.64.0.77",
                os="linux",
                online=True,
                provider="tailscale",
            )
        ]
        with mock.patch("ts_dsh.linux_fast.discover_mesh_nodes", return_value=fake_linux_nodes), mock.patch(
            "ts_dsh.linux_fast.probe_tcp_port", return_value=True
        ), mock.patch("ts_dsh.linux_fast.parse_ssh_config", return_value={}):
            auto_t = resolve_linux_target("auto")
            self.assertEqual(auto_t.address, "100.64.0.77")
            sub_t = resolve_linux_target("ms-7e06", user="root")
            self.assertEqual(sub_t.address, "100.64.0.77")
            self.assertEqual(sub_t.user, "root")

            fake_proc = subprocess.CompletedProcess(args=["ssh"], returncode=0, stdout="Linux 6.8\n", stderr="")
            with mock.patch("ts_dsh.runner.subprocess.run", return_value=fake_proc) as mocked_run:
                res = fast_linux_exec("uname -sr", target="auto", cwd="/tmp", env={"FOO": "bar"})
                self.assertTrue(res["ok"])
                self.assertTrue(res["parsec_bypassed"])
                called_argv = mocked_run.call_args[0][0]
                if os.name != "nt":
                    self.assertIn("ControlMaster=auto", called_argv)
                self.assertIn("cd /tmp && export FOO=bar; uname -sr", called_argv[-1])

    def test_parsec_blocked_for_linux_host_unless_forced(self) -> None:
        fake_nodes = [
            MeshNode(hostname="ubuntu-srv", ipv4="100.64.0.88", os="linux", online=True, provider="tailscale")
        ]
        with mock.patch("ts_dsh.linux_fast.discover_mesh_nodes", return_value=fake_nodes):
            with self.assertRaises(RuntimeError) as ctx:
                connect_remote_session("100.64.0.88", app="parsec")
            self.assertIn("linux_ssh_fast", str(ctx.exception))
            self.assertIn("Parsec does not support Linux Hosting", str(ctx.exception))


class TestHardenedHttpSseMcpServer(unittest.TestCase):
    def test_public_bind_refused_without_explicit_flag(self) -> None:
        with self.assertRaises(PermissionError):
            create_http_mcp_server(host="0.0.0.0", port=0, allow_public_bind=False)

    def test_http_mcp_auth_origin_streamable_and_sse(self) -> None:
        token = "test-secret-bearer-token-1234567890"
        srv, host, _ = create_http_mcp_server(
            host="127.0.0.1",
            port=0,
            bearer_token=token,
            enabled_addons=["vdd", "wol"],
        )
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        try:
            base = f"http://{host}:{port}"

            # 1. Unauthenticated request -> 401
            req_unauth = urllib.request.Request(f"{base}/health")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_unauth, timeout=3)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            # 2. Cross-Origin request without allowlist -> 403 (DNS Rebinding / CSRF protection)
            req_origin = urllib.request.Request(
                f"{base}/health",
                headers={"Authorization": f"Bearer {token}", "Origin": "http://evil.example.com"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(req_origin, timeout=3)
            self.assertEqual(ctx2.exception.code, 403)
            ctx2.exception.close()

            # 3. Authenticated Streamable HTTP `POST /mcp` -> tools/list includes opt-in vdd & wol
            rpc_body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).encode("utf-8")
            req_mcp = urllib.request.Request(
                f"{base}/mcp",
                data=rpc_body,
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_mcp, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                tool_names = {x["name"] for x in data["result"]["tools"]}
                self.assertIn("addon_vdd_manage", tool_names)
                self.assertIn("addon_wol_wake", tool_names)
                self.assertNotIn("addon_clipboard_sync", tool_names)

            # 4. Authenticated SSE `GET /sse` + `POST /messages?session_id=...`
            req_sse = urllib.request.Request(
                f"{base}/sse",
                headers={"Authorization": f"Bearer {token}"},
            )
            with urllib.request.urlopen(req_sse, timeout=5) as sse_stream:
                evt_line = sse_stream.readline().decode("utf-8").strip()
                data_line = sse_stream.readline().decode("utf-8").strip()
                _blank = sse_stream.readline()
                self.assertEqual(evt_line, "event: endpoint")
                self.assertTrue(data_line.startswith("data: /messages?session_id="))
                msg_path = data_line.split("data: ", 1)[1]

                ping_body = json.dumps({"jsonrpc": "2.0", "id": 42, "method": "ping"}).encode("utf-8")
                req_post = urllib.request.Request(
                    f"{base}{msg_path}",
                    data=ping_body,
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_post, timeout=5) as post_resp:
                    self.assertEqual(post_resp.status, 202)

                msg_evt = sse_stream.readline().decode("utf-8").strip()
                msg_data = sse_stream.readline().decode("utf-8").strip()
                self.assertEqual(msg_evt, "event: message")
                parsed_rpc = json.loads(msg_data.split("data: ", 1)[1])
                self.assertEqual(parsed_rpc["id"], 42)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
