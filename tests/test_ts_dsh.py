"""Comprehensive unit tests for ts_dsh v0.3.0 (multi-mesh, multi-GUI, Win7/10/11/macOS/Linux, Claude/Codex MCP)."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ts_dsh.agent_bridge import (
    build_antigravity_snippet,
    build_claude_code_snippet,
    build_codex_config_snippet,
    build_deepseek_harness_snippet,
    get_anthropic_tools,
    get_openai_tools,
)
from ts_dsh.cli import build_parser
from ts_dsh.compat import detect_local_os, recommend_pair, run_controller_doctor
from ts_dsh.mcp_server import handle_jsonrpc_message, serve_stdio
from ts_dsh.mesh import (
    parse_easytier_json,
    parse_netbird_json,
    parse_tailscale_json,
    parse_wireguard_dump,
    parse_zerotier_cli,
    parse_zerotier_members_api,
)
from ts_dsh.parsec_bridge import WindowBounds, load_macro_file, run_macro_steps
from ts_dsh.remote_gui import REMOTE_APP_PROFILES, _escape_sendkeys, get_app_profile, run_remote_macro
from ts_dsh.runner import (
    HostTarget,
    build_ssh_command,
    load_host_groups,
    run_dsh,
    wrap_remote_shell_command,
)


SAMPLE_TS_JSON = {
    "ControlURL": "https://controlplane.tailscale.com",
    "Self": {
        "HostName": "mac-controller",
        "DNSName": "mac-controller.tailnet.ts.net.",
        "TailscaleIPs": ["100.97.0.1", "fd7a:115c:a1e0::1"],
        "OS": "macOS",
        "Online": True,
    },
    "Peer": {
        "node1": {
            "HostName": "win11-gpu",
            "DNSName": "win11-gpu.tailnet.ts.net.",
            "TailscaleIPs": ["100.82.0.2", "fd7a:115c:a1e0::2"],
            "OS": "windows",
            "Online": True,
            "Tags": ["tag:gpu"],
        },
        "node2": {
            "HostName": "linux-box",
            "DNSName": "linux-box.tailnet.ts.net.",
            "TailscaleIPs": ["100.115.0.3"],
            "OS": "linux",
            "Online": False,
        },
    },
}


class TestOSCompatibilityMatrix(unittest.TestCase):
    def test_detect_win7_win10_win11_macos_linux(self) -> None:
        win7 = detect_local_os(system_override="Windows", release_override="7", version_override="6.1.7601")
        self.assertEqual(win7.os_key, "win7")
        self.assertEqual(win7.family, "windows")

        win10 = detect_local_os(system_override="Windows", release_override="10", version_override="10.0.19045")
        self.assertEqual(win10.os_key, "win10")

        win11 = detect_local_os(system_override="Windows", release_override="10", version_override="10.0.22631")
        self.assertEqual(win11.os_key, "win11")

        mac = detect_local_os(system_override="Darwin", release_override="24.0.0", version_override="Darwin")
        self.assertEqual(mac.os_key, "macos")

        lin = detect_local_os(system_override="Linux", release_override="6.8.0", version_override="#1 SMP")
        self.assertEqual(lin.os_key, "linux")

    def test_recommend_pair_all_combinations(self) -> None:
        # macOS -> Win11: Tailscale + Parsec primary
        rec_w11 = recommend_pair("macos", "win11")
        self.assertIn("Parsec", rec_w11["primary_gui_stack"])

        # Win10 -> Win7: Win7 cannot host Parsec, recommends Tailscale 1.44.2 + Native RDP 3389 / RustDesk
        rec_w7 = recommend_pair("win10", "win7")
        self.assertIn("1.44.2", rec_w7["recommended_mesh"])
        self.assertIn("RDP", rec_w7["primary_gui_stack"])

        # Win7 controller -> Linux host
        rec_lin = recommend_pair("win7", "linux")
        self.assertIn("Sunshine", rec_lin["primary_gui_stack"])

    def test_controller_doctor_runs(self) -> None:
        report = run_controller_doctor()
        self.assertIn("local_os", report)
        self.assertIn("controller_checks", report)


class TestMultiMeshParsers(unittest.TestCase):
    def test_tailscale_and_headscale_detection(self) -> None:
        nodes = parse_tailscale_json(SAMPLE_TS_JSON)
        self.assertEqual(len(nodes), 3)
        self.assertEqual(nodes[0].provider, "tailscale")
        self.assertEqual(nodes[1].hostname, "win11-gpu")

        hs_payload = dict(SAMPLE_TS_JSON, ControlURL="https://hs.example.internal")
        hs_nodes = parse_tailscale_json(hs_payload)
        self.assertEqual(hs_nodes[0].provider, "headscale")

    def test_zerotier_parsers(self) -> None:
        api_nodes = parse_zerotier_members_api(
            [
                {
                    "nodeId": "abcdef0123",
                    "name": "win7-lab",
                    "online": True,
                    "physicalAddress": "203.0.113.5",
                    "config": {"ipAssignments": ["10.147.17.12"]},
                }
            ]
        )
        self.assertEqual(len(api_nodes), 1)
        self.assertEqual(api_nodes[0].provider, "zerotier")
        self.assertEqual(api_nodes[0].ipv4, "10.147.17.12")
        self.assertTrue(api_nodes[0].online)

        cli_nodes = parse_zerotier_cli(
            [{"nwid": "8056c2e21c000001", "name": "corp", "status": "OK", "assignedAddresses": ["10.147.17.1/24"]}],
            [{"address": "deadbeef01", "role": "LEAF", "latency": 22, "paths": [{"active": True, "address": "1.2.3.4/9993"}]}],
        )
        self.assertEqual(len(cli_nodes), 2)
        self.assertTrue(cli_nodes[0].is_self)
        self.assertEqual(cli_nodes[0].ipv4, "10.147.17.1")

    def test_netbird_parser(self) -> None:
        nb_nodes = parse_netbird_json(
            {
                "fqdn": "ctrl.netbird.cloud",
                "netbirdIp": "100.77.0.1/16",
                "peers": {
                    "details": [
                        {
                            "fqdn": "win10-render.netbird.cloud",
                            "netbirdIp": "100.77.0.9/16",
                            "status": "Connected",
                            "connectionType": "P2P",
                            "publicKey": "pk1",
                        }
                    ]
                },
            }
        )
        self.assertEqual(len(nb_nodes), 2)
        self.assertEqual(nb_nodes[1].hostname, "win10-render")
        self.assertEqual(nb_nodes[1].ipv4, "100.77.0.9")
        self.assertTrue(nb_nodes[1].online)

    def test_easytier_parser(self) -> None:
        et_nodes = parse_easytier_json(
            [
                {"ipv4": "10.126.126.1/24", "hostname": "local-node", "cost": "Local", "id": "1"},
                {"ipv4": "10.126.126.2/24", "hostname": "remote-win7", "cost": "p2p", "tunnel_proto": "udp", "id": "2"},
            ]
        )
        self.assertEqual(len(et_nodes), 2)
        self.assertTrue(et_nodes[0].is_self)
        self.assertEqual(et_nodes[1].hostname, "remote-win7")

    def test_wireguard_dump_parser(self) -> None:
        dump = (
            "wg0\tprivkey\tpubkey_self\t51820\toff\n"
            "wg0\tabcdef1234567890\t(none)\t198.51.100.8:51820\t10.99.0.2/32\t1700000100\t1024\t2048\t25\n"
        )
        wg_nodes = parse_wireguard_dump(dump, alias_map={"10.99.0.2": "office-win10"}, now_epoch=1700000150)
        self.assertEqual(len(wg_nodes), 1)
        self.assertEqual(wg_nodes[0].hostname, "office-win10")
        self.assertEqual(wg_nodes[0].ipv4, "10.99.0.2")
        self.assertTrue(wg_nodes[0].online)


class TestRunnerCrossPlatform(unittest.TestCase):
    def test_openssh_and_putty_plink_commands(self) -> None:
        target = HostTarget(
            address="100.82.0.2",
            name="win-gpu",
            user="admin",
            port=2222,
            identity_file="/tmp/id_ed25519",
        )
        cmd_ssh = build_ssh_command(target, "hostname", ssh_binary="ssh", flavor="openssh")
        self.assertIn("-p", cmd_ssh)
        self.assertIn("2222", cmd_ssh)
        self.assertTrue(
            any(opt.startswith("StrictHostKeyChecking=") for opt in cmd_ssh)
        )
        self.assertEqual(cmd_ssh[-1], "hostname")

        cmd_plink = build_ssh_command(target, "whoami", ssh_binary="plink.exe", flavor="putty")
        self.assertEqual(cmd_plink[:4], ["plink.exe", "-batch", "-P", "2222"])
        self.assertIn("admin@100.82.0.2", cmd_plink)

    def test_windows_shell_wrappers(self) -> None:
        ps_wrapped = wrap_remote_shell_command("Get-Process", shell_mode="powershell")
        self.assertIn("-EncodedCommand ", ps_wrapped)
        cmd_wrapped = wrap_remote_shell_command("ver", shell_mode="cmd")
        self.assertEqual(cmd_wrapped, 'cmd.exe /d /s /c "ver"')

    def test_load_host_groups_and_parallel_dsh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "hosts.json"
            cfg.write_text(
                json.dumps(
                    {
                        "groups": {
                            "mixed": [
                                "root@100.64.0.1",
                                {"name": "win7", "address": "100.64.0.2", "user": "admin", "os": "win7"},
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            groups = load_host_groups(cfg)
            self.assertEqual(len(groups["mixed"]), 2)
            self.assertEqual(groups["mixed"][1].os_hint, "win7")

        targets = [HostTarget(address="100.64.0.1", name="h1"), HostTarget(address="100.64.0.2", name="h2")]
        fake_proc = subprocess.CompletedProcess(args=["ssh"], returncode=0, stdout="ok\n", stderr="")
        with mock.patch("ts_dsh.runner.subprocess.run", return_value=fake_proc):
            results = run_dsh(targets, "echo ok", concurrency=2, shell_mode="powershell")
        self.assertTrue(all(r.ok for r in results))


class TestRemoteGuiBackends(unittest.TestCase):
    def test_all_8_remote_profiles_registered_with_parsec_primary(self) -> None:
        self.assertTrue(get_app_profile("parsec").primary)
        for key in ("parsec", "moonlight", "rustdesk", "rdp", "vnc", "anydesk", "todesk", "sunlogin"):
            self.assertIn(key, REMOTE_APP_PROFILES)

    def test_window_bounds_and_sendkeys_escape(self) -> None:
        bounds = WindowBounds(x=100, y=50, width=1000, height=600)
        self.assertEqual(bounds.resolve_point(0.5, 0.25, normalized=True), (600, 200))
        self.assertEqual(_escape_sendkeys("a+b(c){d}"), "a{+}b{(}c{)}{{}d{}}")

    def test_multi_app_macro_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            macro_path = Path(tmp) / "macro.json"
            macro_path.write_text(
                json.dumps(
                    {
                        "steps": [
                            {"action": "focus"},
                            {"action": "click", "x": 0.5, "y": 0.5, "normalized": True},
                            {"action": "drag", "start_x": 0.1, "start_y": 0.1, "end_x": 0.8, "end_y": 0.8, "normalized": True},
                            {"action": "type", "text": "whoami", "enter": True},
                            {"action": "key", "key": "esc", "app": "rdp"},
                            {"action": "screenshot", "path": "/tmp/out.png", "app": "rustdesk"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            steps = load_macro_file(macro_path)
            logs = run_macro_steps(steps, dry_run=True)
            self.assertEqual(len(logs), 6)
            self.assertIn("drag (parsec)", logs[2])
            self.assertIn("key (rdp)", logs[4])
            self.assertIn("screenshot (rustdesk)", logs[5])


class TestClaudeCodexMcpAndSdkBridge(unittest.TestCase):
    def test_mcp_initialize_list_and_call_ndjson(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "platform_doctor", "arguments": {"target_host_os": "win7"}}},
        ]
        in_buf = io.BytesIO(("\n".join(json.dumps(r) for r in requests) + "\n").encode("utf-8"))
        out_buf = io.BytesIO()
        rc = serve_stdio(stdin=in_buf, stdout=out_buf)
        self.assertEqual(rc, 0)

        responses = [json.loads(line) for line in out_buf.getvalue().decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(responses), 3)  # notification yields no response
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "ts-parsec-dsh")
        tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertIn("mesh_nodes", tool_names)
        self.assertIn("dsh_exec", tool_names)
        self.assertIn("remote_gui_action", tool_names)
        self.assertFalse(responses[2]["result"]["isError"])

    def test_mcp_content_length_framing(self) -> None:
        payload = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
        framed = f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload
        out_buf = io.BytesIO()
        serve_stdio(stdin=io.BytesIO(framed), stdout=out_buf)
        raw_out = out_buf.getvalue()
        self.assertTrue(raw_out.startswith(b"Content-Length:"))

    def test_codex_and_claude_snippets_and_sdk_schemas(self) -> None:
        agy_cfg = build_antigravity_snippet()
        self.assertIn("mcp_config.json", agy_cfg)
        self.assertIn('"ts-parsec-dsh"', agy_cfg)

        dsh_cfg = build_deepseek_harness_snippet()
        self.assertIn("@deepseek-ai/dsh-mcp-client", dsh_cfg)
        self.assertIn("streamable-http", dsh_cfg)

        codex_toml = build_codex_config_snippet()
        self.assertIn("[mcp_servers.ts-dsh]", codex_toml)
        self.assertIn("codex mcp add ts-dsh", codex_toml)

        claude_cfg = build_claude_code_snippet()
        self.assertIn('"mcpServers"', claude_cfg)
        self.assertIn("claude mcp add ts-dsh", claude_cfg)

        oa_tools = get_openai_tools()
        anth_tools = get_anthropic_tools()
        self.assertEqual(len(oa_tools), len(anth_tools))
        self.assertEqual(oa_tools[0]["type"], "function")
        self.assertIn("input_schema", anth_tools[0])


class TestCLIParserV3(unittest.TestCase):
    def test_new_cli_subcommands(self) -> None:
        parser = build_parser()
        a1 = parser.parse_args(["nodes", "-P", "auto", "--probe"])
        self.assertEqual(a1.provider, "auto")

        a2 = parser.parse_args(["gui", "--app", "rustdesk", "click", "0.5", "0.5", "--normalized"])
        self.assertEqual(a2.app, "rustdesk")
        self.assertTrue(a2.normalized)

        a3 = parser.parse_args(["init-script", "--os", "win7"])
        self.assertEqual(a3.os, "win7")

        a4 = parser.parse_args(["agent", "codex"])
        self.assertEqual(a4.target, "codex")


if __name__ == "__main__":
    unittest.main()
