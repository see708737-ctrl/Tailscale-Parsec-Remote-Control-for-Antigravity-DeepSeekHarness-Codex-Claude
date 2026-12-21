# Security Assessment, Hardening & Compliance / Anti-Cheat Reference

## 1. Threat Model & Implemented Mitigations (`ts_dsh/security.py`)

| Threat Vector | Severity | Built-in Mitigation in `ts-parsec-dsh` v0.4.0 |
| :--- | :--- | :--- |
| **Indirect Prompt Injection -> SSRF / Data Exfiltration** (AI agent reads untrusted screen/text and executes SSH/SCP to an external attacker IP) | High | **Mesh/Private CIDR Guard (`enforce_target_policy`)**: By default, `dsh_exec` and `dsh_copy` only allow virtual mesh (`100.64.0.0/10`, `fc00::/7`), RFC1918 private subnets, or `.ts.net`/`.netbird.cloud` domains. Public IPs are rejected unless `TS_DSH_ALLOW_PUBLIC_TARGETS=1` or `--allow-public-targets` is set. |
| **Catastrophic Destructive Commands via Agent Hallucination / Injection** | High | **Command Safety Filter & Read-Only Mode**: Blocks root disk-wipe patterns (`rm -rf /`, `mkfs`, `dd of=/dev/...`, `Format-Volume`). Setting `TS_DSH_READONLY=1` disables all write/exec/GUI-injection operations while keeping discovery and screenshots active. |
| **Remote HTTP/SSE MCP Exposure & DNS Rebinding** | Critical | **Zero-Public-Bind + Bearer Auth + Origin Check (`ts_dsh_addons/http_mcp.py`)**: Refuses `0.0.0.0` binding unless `--allow-public-bind` is set; supports `--bind-tailscale` (`100.x.y.z`). Enforces constant-time (`hmac.compare_digest`) 256-bit Bearer Token auth, strict `Origin` header validation, 1 MiB body limit, and optional TLS 1.2+. |
| **SSH MITM on Legacy Fallback** | Medium | **Host-Key Policy Negotiation**: Automatically negotiates `StrictHostKeyChecking=accept-new` (TOFU) on OpenSSH `>= 7.6`, downgrading only on legacy Win7/CentOS OpenSSH `< 7.6`. Production deployments can enforce `TS_DSH_SSH_HOST_KEY_POLICY=yes`. |
| **Clipboard & Screenshot Leakage** | Medium | **On-Demand Push/Pull & `0600` Permissions**: Clipboard sync has **no background polling daemon** (preventing accidental leakage of password-manager copies), enforces a 256 KiB cap, and chmods temporary screenshots/audit logs to `0600` on POSIX. |
| **High-Privilege Addon Attack Surface** | Medium | **Opt-In Addon Isolation (`ts_dsh_addons`)**: `vdd`, `wol`, `clipboard`, and `http_mcp` are disabled in MCP by default unless explicitly enabled via `--addons` or `TS_DSH_ADDONS`. `vdd` defaults to `apply=False` (dry-run preview) and supports `--sha256` verification. |

## 2. Audit Logging

Set `TS_DSH_AUDIT_LOG=~/.config/ts-dsh/audit.jsonl` to record structured JSONL logs (`0600` permissions) for every SSH execution, file transfer, GUI click/type action, WoL packet, VDD deployment, and HTTP MCP request.

## 3. Enterprise Endpoint Compliance (EDR / MDM / NAC) & Game Anti-Cheat Notice

- **Enterprise Compliance / EDR**: Virtual mesh agents (Tailscale/ZeroTier/WireGuard) create virtual TUN/Wintun adapters and routing entries; VDD installs signed UMDF2 display drivers (`Event ID 7045`); SSH servers open TCP `22` on the virtual interface. Obtain IT authorization before deploying on corporate-managed MDM/EDR endpoints.
- **Kernel Game Anti-Cheat (Vanguard, ACE, EAC, BattlEye)**: While `ts-dsh` runs its GUI automation on the **Controller** machine rather than the **Target Host**, remote desktop hosts (Parsec, Sunshine, RustDesk, RDP) inject remote mouse/keyboard input on Windows via `SendInput()` or virtual HID drivers, which sets `LLMHF_INJECTED` / `LLKHF_INJECTED` kernel flags. Strict kernel anti-cheats may ignore injected input or block active streaming/virtual-display drivers during competitive multiplayer sessions. Do not use automated input macros in anti-cheat-protected online games.
