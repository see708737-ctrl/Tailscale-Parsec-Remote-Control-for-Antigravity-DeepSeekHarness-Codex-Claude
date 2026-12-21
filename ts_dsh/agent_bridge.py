"""Unified Agent Harness & MCP integration bridge for:
  1. Google Antigravity (`~/.gemini/config/plugins/ts-parsec-dsh/` Plugin Bundle & `~/.gemini/config/mcp_config.json`)
  2. DeepSeekHarness / DSH (`@deepseek-ai/dsh-mcp-client` Cordis YAML + `.agents/mcp.json`)
  3. OpenAI Codex (`codex mcp add` / `~/.codex/config.toml` + OpenAI SDK tools)
  4. Anthropic Claude (`claude mcp add` / `.mcp.json` / `claude_desktop_config.json` + Anthropic SDK tools)
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ts_dsh.mcp_server import execute_tool, get_effective_mcp_tools
from ts_dsh_addons import parse_enabled_addons


SUPPORTED_AGENT_TARGETS = (
    "antigravity",
    "deepseek-harness",
    "dsh",
    "codex",
    "claude-code",
    "claude-desktop",
    "openai-tools",
    "anthropic-tools",
)


def resolve_mcp_command(
    repo_root: Optional[Path] = None,
    *,
    addons_spec: str = "",
) -> Tuple[str, List[str], Dict[str, str]]:
    """Determine the cleanest executable command to launch the MCP server."""
    extra_args = ["--addons", addons_spec] if addons_spec else []
    installed_cli = shutil.which("ts-remote") or shutil.which("ts-dsh")
    if installed_cli:
        return installed_cli, ["mcp", *extra_args], {}
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    return sys.executable, ["-m", "ts_dsh.cli", "mcp", *extra_args], {"PYTHONPATH": str(root)}


def build_antigravity_snippet(repo_root: Optional[Path] = None, *, addons_spec: str = "") -> str:
    """Generate Google Antigravity Plugin Bundle & `~/.gemini/config/mcp_config.json` instructions."""
    cmd, args, env = resolve_mcp_command(repo_root, addons_spec=addons_spec)
    cfg = {
        "mcpServers": {
            "ts-parsec-dsh": {
                "command": cmd,
                "args": args,
                **({"env": env} if env else {}),
            }
        }
    }
    lines = [
        "# Google Antigravity Integration (Live Hot-Reload Supported)",
        "# Option A (Recommended): Install as a self-contained Antigravity Plugin Bundle",
        "#   ts-remote agent antigravity --install",
        "#   (Creates ~/.gemini/config/plugins/ts-parsec-dsh/ with plugin.json, mcp_config.json, and SKILL.md)",
        "",
        "# Option B: Merge into global ~/.gemini/config/mcp_config.json (Stdio Mode):",
        json.dumps(cfg, indent=2),
        "",
        "# Option C: Remote Streamable HTTP in ~/.gemini/config/mcp_config.json:",
        '#   {"mcpServers": {"ts-parsec-dsh-remote": {"url": "http://100.64.0.10:8765/mcp"}}}',
    ]
    return "\n".join(lines)


def build_deepseek_harness_snippet(repo_root: Optional[Path] = None, *, addons_spec: str = "") -> str:
    """Generate DeepSeekHarness (DSH) `@deepseek-ai/dsh-mcp-client` YAML & `.agents/mcp.json` configs."""
    cmd, args, env = resolve_mcp_command(repo_root, addons_spec=addons_spec)
    args_yaml = ", ".join(json.dumps(a) for a in args)
    env_block = ""
    if env:
        env_lines = "\n".join(f"      {k}: {json.dumps(v)}" for k, v in env.items())
        env_block = f"\n    env:\n{env_lines}"

    dsh_mcp_json = {
        "mcpServers": {
            "ts_dsh": {
                "command": cmd,
                "args": args,
                **({"env": env} if env else {}),
            }
        }
    }

    return (
        "# DeepSeekHarness (DSH) Integration\n"
        "# Option A: Official `@deepseek-ai/dsh-mcp-client` plugin (cordis.yml / cordis.patch.yml) — Stdio Mode\n"
        "# Exposes normalized tools as `mcp__ts_dsh__mesh_nodes`, `mcp__ts_dsh__dsh_exec`, `mcp__ts_dsh__remote_gui_action`, etc.\n"
        "- id: mcp-ts-dsh\n"
        "  name: '@deepseek-ai/dsh-mcp-client'\n"
        "  config:\n"
        "    serverName: ts_dsh\n"
        "    transport: stdio\n"
        f"    command: {json.dumps(cmd)}\n"
        f"    args: [{args_yaml}]{env_block}\n\n"
        "# Option B: Official `@deepseek-ai/dsh-mcp-client` — Remote Streamable-HTTP Mode (over Tailscale)\n"
        "# Start server first: ts-dsh addon http-mcp --bind-tailscale --port 8765\n"
        "# - id: mcp-ts-dsh-remote\n"
        "#   name: '@deepseek-ai/dsh-mcp-client'\n"
        "#   config:\n"
        "#     serverName: ts_dsh\n"
        "#     transport: streamable-http\n"
        "#     url: 'http://100.64.0.10:8765/mcp'\n"
        "#     headers:\n"
        "#       Authorization: 'Bearer <TS_DSH_MCP_TOKEN>'\n\n"
        "# Option C: Directory-scoped `dsh-mcp` (`.agents/mcp.json` or `~/.agents/mcp.json`)\n"
        + json.dumps(dsh_mcp_json, indent=2)
    )


def build_codex_config_snippet(repo_root: Optional[Path] = None, *, addons_spec: str = "") -> str:
    """Generate `~/.codex/config.toml` snippet and `codex mcp add` command for OpenAI Codex CLI."""
    cmd, args, env = resolve_mcp_command(repo_root, addons_spec=addons_spec)
    args_toml = ", ".join(json.dumps(a) for a in args)
    lines = [
        "# Option A: One-command registration via Codex CLI",
    ]
    env_flags = " ".join(f"--env {k}={v}" for k, v in env.items())
    cli_parts = ["codex mcp add ts-dsh"]
    if env_flags:
        cli_parts.append(env_flags)
    cli_parts.append(f"-- {cmd} {' '.join(args)}")
    lines.append("# " + " ".join(cli_parts))
    lines.append("")
    lines.append("# Option B: Paste into ~/.codex/config.toml")
    lines.append("[mcp_servers.ts-dsh]")
    lines.append(f"command = {json.dumps(cmd)}")
    lines.append(f"args = [{args_toml}]")
    if env:
        env_inline = ", ".join(f"{k} = {json.dumps(v)}" for k, v in env.items())
        lines.append(f"env = {{ {env_inline} }}")
    return "\n".join(lines)


def build_claude_code_snippet(repo_root: Optional[Path] = None, *, addons_spec: str = "") -> str:
    """Generate `claude mcp add` command and `.mcp.json` config for Claude Code."""
    cmd, args, env = resolve_mcp_command(repo_root, addons_spec=addons_spec)
    mcp_json: Dict[str, Any] = {
        "mcpServers": {
            "ts-dsh": {
                "command": cmd,
                "args": args,
                **({"env": env} if env else {}),
            }
        }
    }
    env_flags = " ".join(f"-e {k}={v}" for k, v in env.items())
    add_cmd = f"claude mcp add ts-dsh {env_flags} -- {cmd} {' '.join(args)}".replace("  ", " ")
    return f"# Claude Code CLI registration:\n# {add_cmd}\n\n{json.dumps(mcp_json, indent=2)}"


def build_claude_desktop_snippet(repo_root: Optional[Path] = None, *, addons_spec: str = "") -> str:
    """Generate `claude_desktop_config.json` entry for Claude Desktop."""
    cmd, args, env = resolve_mcp_command(repo_root, addons_spec=addons_spec)
    cfg = {
        "mcpServers": {
            "ts-dsh": {
                "command": cmd,
                "args": args,
                **({"env": env} if env else {}),
            }
        }
    }
    return json.dumps(cfg, indent=2)


def register_with_agent_cli(
    target: str,
    repo_root: Optional[Path] = None,
    *,
    addons_spec: str = "",
) -> str:
    """Register `ts-dsh` directly into Antigravity, DeepSeekHarness, Codex CLI, or Claude Code."""
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    cmd, args, env = resolve_mcp_command(root, addons_spec=addons_spec)
    t = target.lower()

    if t == "antigravity":
        plugin_dir = Path.home() / ".gemini" / "config" / "plugins" / "ts-parsec-dsh"
        plugin_dir.mkdir(parents=True, exist_ok=True)

        manifest = {
            "name": "ts-parsec-dsh",
            "displayName": "Tailscale + Parsec Remote Control",
            "version": "1.0.1",
            "description": (
                "Orchestrate remote Win7, Win10, Win11, macOS, and Linux machines over Tailscale "
                "(and ZeroTier/NetBird/EasyTier/WireGuard) via parallel SSH and Parsec/RDP/Moonlight/RustDesk GUI control."
            ),
            "suggestedPrompts": [
                "List all online Tailscale peers and probe open SSH/RDP/VNC ports",
                "Capture a screenshot of my active Parsec window and inspect the remote desktop",
                "Check local OS readiness and recommend the optimal remote stack for a Win11 host",
            ],
        }
        (plugin_dir / "plugin.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

        entry: Dict[str, Any] = {"command": cmd, "args": args}
        if env:
            entry["env"] = env
        mcp_cfg = {"mcpServers": {"ts-parsec-dsh": entry}}
        (plugin_dir / "mcp_config.json").write_text(
            json.dumps(mcp_cfg, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

        skill_src = root / "skills" / "ts-parsec-dsh" / "SKILL.md"
        skill_dst = plugin_dir / "skills" / "ts-parsec-dsh" / "SKILL.md"
        if skill_src.is_file():
            skill_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(skill_src, skill_dst)

        return (
            f"Installed native Antigravity plugin bundle to {plugin_dir} "
            "(live hot-reloaded: manage via Customizations -> ts-parsec-dsh)."
        )

    if t in ("deepseek-harness", "dsh"):
        agents_mcp = Path.cwd() / ".agents" / "mcp.json"
        agents_mcp.parent.mkdir(parents=True, exist_ok=True)
        existing_dsh: Dict[str, Any] = {}
        if agents_mcp.is_file():
            existing_dsh = json.loads(agents_mcp.is_file() and agents_mcp.read_text(encoding="utf-8") or "{}")
        servers = existing_dsh.setdefault("mcpServers", {})
        entry = {"command": cmd, "args": args}
        if env:
            entry["env"] = env
        servers["ts_dsh"] = entry
        agents_mcp.write_text(json.dumps(existing_dsh, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return f"Wrote DeepSeekHarness directory MCP config to {agents_mcp}"

    if t == "codex":
        codex_bin = shutil.which("codex")
        if not codex_bin:
            raise FileNotFoundError("codex CLI not found in PATH.")
        argv = [codex_bin, "mcp", "add", "ts-dsh"]
        for k, v in env.items():
            argv.extend(["--env", f"{k}={v}"])
        argv.extend(["--", cmd, *args])
        subprocess.run(argv, check=True)
        return f"Registered ts-dsh MCP server in Codex CLI: {' '.join(argv)}"

    if t == "claude-code":
        claude_bin = shutil.which("claude")
        if not claude_bin:
            raise FileNotFoundError("claude CLI not found in PATH.")
        argv = [claude_bin, "mcp", "add", "ts-dsh"]
        for k, v in env.items():
            argv.extend(["-e", f"{k}={v}"])
        argv.extend(["--", cmd, *args])
        subprocess.run(argv, check=True)
        return f"Registered ts-dsh MCP server in Claude Code: {' '.join(argv)}"

    raise ValueError(
        f"Unsupported --install target {target!r}. Supported: antigravity, deepseek-harness (dsh), codex, claude-code"
    )


# ---------------------------------------------------------------------------
# Python SDK Tool Adapters (OpenAI/Codex/DeepSeek API & Anthropic Claude SDK)
# ---------------------------------------------------------------------------


def get_anthropic_tools(*, addons: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
    """Return tool schemas formatted for Anthropic Claude SDK (`messages.create(tools=...)`)."""
    tools = get_effective_mcp_tools(addons)
    return [
        {
            "name": tool["name"],
            "description": tool["description"],
            "input_schema": tool["inputSchema"],
        }
        for tool in tools
    ]


def get_openai_tools(*, addons: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
    """Return function tool schemas formatted for OpenAI / Codex SDK & DeepSeek Chat/Reasoner API."""
    tools = get_effective_mcp_tools(addons)
    return [
        {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool["inputSchema"],
            },
        }
        for tool in tools
    ]


def dispatch_sdk_tool_call(
    name: str,
    arguments: Optional[Dict[str, Any]] = None,
    *,
    addons: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """Direct in-process dispatcher for custom Python Antigravity / DeepSeek / Claude / Codex agent loops."""
    resolved = list(addons) if addons is not None else parse_enabled_addons()
    return execute_tool(name, arguments, enabled_addons=resolved)
