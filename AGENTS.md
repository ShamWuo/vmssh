# Connecting AI Agents to VMs with `vmssh`

`vmssh` includes a **built-in, zero-dependency MCP server** (`vmssh mcp`), a **1-command agent client installer** (`vmssh agent setup`), a **portable Agent Skill**, and **structured non-interactive VM primitives** so AI agents can safely and reliably work inside local or remote VMs (VMware, Docker, VirtualBox, Multipass, UTM, Tailscale, and any SSH host).

---

## 1-Command Setup (Connect Your AI Agent)

Once your VM is reachable via `vmssh` (check with `vmssh ls`), run:

```bash
# Auto-detect & wire installed AI agent clients + install portable Agent Skill
vmssh agent setup

# Recommended: restrict the agent so it can ONLY touch your local VMs or @lab hosts
vmssh agent setup --hosts source:vmware
vmssh agent setup --hosts @lab,ub22

# Optional: also enable SSH ControlMaster multiplexing (~10x faster repeated commands)
vmssh agent setup --hosts source:vmware --defaults

# Read-only mode (agent can inspect, read files, and grep, but cannot exec/write/edit/power)
vmssh agent setup --hosts @prod --readonly
```

### Target a Specific Client

```bash
vmssh agent setup claude-code      # ~/.claude.json
vmssh agent setup claude-desktop   # Claude Desktop config
vmssh agent setup cursor           # ~/.cursor/mcp.json
vmssh agent setup windsurf         # ~/.codeium/windsurf/mcp_config.json
vmssh agent setup vscode           # .vscode/mcp.json (current workspace)
vmssh agent setup codex            # ~/.codex/config.toml
vmssh agent setup gemini           # ~/.gemini/settings.json
vmssh agent setup antigravity      # ~/.gemini/antigravity/mcp_config.json
vmssh agent setup print            # Print copy-pasteable configs without editing files
```

> **Why it works reliably in GUI apps:** `vmssh agent setup` writes absolute paths to your Python interpreter and `vmssh.py`, so desktop apps like Claude Desktop, Cursor, and Windsurf launch the MCP server even when `~/.local/bin` isn't in their GUI `PATH`.

Check everything that's wired up at any time:

```bash
vmssh agent status
```

---

## Hand Off a VM to Any Agent (Copy-Paste Prompt)

Need to point an agent at a specific VM right away? Generate and auto-copy a tailored handoff prompt:

```bash
# MCP mode (default)
vmssh agent prompt ub22 --task "Audit SSH config and firewall rules"

# CLI-only mode (for agents that run terminal commands instead of MCP)
vmssh agent prompt ub22 --cli --task "Set up Docker and run the test suite"
```

---

## What Tools Agents Get (Built-In MCP Server)

Running `vmssh mcp` exposes **20 structured tools** (plus `vmssh://hosts` & `vmssh://guide` resources and a `work-in-vm` prompt) over standard MCP JSON-RPC 2.0 stdio:

| Category | MCP Tools | CLI Equivalents |
| --- | --- | --- |
| **Discovery & Context** | `vm_list`, `vm_sync`, `vm_inspect` | `vmssh ls --json`, `vmssh sync`, `vmssh inspect <host> --json` |
| **Command Execution** | `vm_exec` (`cwd`, `env`, `stdin`, `timeout`, `shell`, auto non-interactive env, output truncation) | `vmssh exec <host> --json --cwd <dir> -- <cmd>` |
| **Safe File I/O** | `vm_read_file`, `vm_write_file`, `vm_edit_file` (unified diff + `.bak`), `vm_list_dir`, `vm_grep` | `vmssh read`, `vmssh write`, `vmssh edit` |
| **File Transfers** | `vm_push`, `vm_pull` | `vmssh push`, `vmssh pull` |
| **Background Jobs** | `vm_bg_start`, `vm_bg_status`, `vm_bg_logs`, `vm_bg_stop` | `vmssh bg start\|status\|logs\|stop` |
| **Port Forwarding** | `vm_tunnel_start`, `vm_tunnel_list`, `vm_tunnel_stop` | `vmssh tunnel` |
| **Safety & Recovery** | `vm_power` (start/stop/snapshot/revert), `vm_fix` (diagnose & auto-fix SSH) | `vmssh power`, `vmssh fix --fix` |

Both **Linux/POSIX** and **Windows OpenSSH** VMs are supported automatically (`vm_inspect` detects the guest OS in one round-trip and caches it for subsequent commands and file tools).

---

## Safety Guardrails & Audit Trail

1. **Host Allowlist Scoping (`--hosts` / `VMSSH_AGENT_HOSTS`)**
   - Restrict an agent to only specific aliases, `@tag` groups, or discovery sources (e.g., `--hosts source:vmware,@lab`).
   - When an allowlist is active, `vm_list` hides all other hosts and **ad-hoc `user@ip` targets are rejected**, so an agent cannot accidentally reach unrelated servers in `~/.ssh/config`.
2. **Read-Only Mode (`--readonly` / `VMSSH_AGENT_READONLY=1`)**
   - Exposes only read/inspection tools (`vm_list`, `vm_inspect`, `vm_read_file`, `vm_list_dir`, `vm_grep`, `vm_bg_status`, `vm_bg_logs`, `vm_tunnel_list`, dry-run `vm_fix`).
3. **VMware Checkpoints Before Risky Edits**
   - Agents can call `vm_power(host="<vm>", action="snapshot", snapshot_name="before-agent")` before modifying system configs and revert cleanly if needed.
4. **Full Audit Log (`vmssh agent audit`)**
   - Every MCP tool call is logged to `~/.config/vmssh/agent-audit.jsonl` (timestamp, tool, host, status, duration, summary). Inspect or clear it anytime:
     ```bash
     vmssh agent audit --tail 50
     vmssh agent audit --host ub22 --json
     vmssh agent audit --clear
     ```
5. **Non-Interactive by Design**
   - Enforces `BatchMode=yes`, `ConnectTimeout`, `NumberOfPasswordPrompts=0`, `DEBIAN_FRONTEND=noninteractive`, `GIT_TERMINAL_PROMPT=0`, `PAGER=cat`, hard command timeouts, and output byte caps so agents never hang on TTY prompts or blow up their context window.

---

## Using `vmssh` from CLI-Only Agents (No MCP Required)

If your agent runs shell commands directly instead of MCP, install the portable skill (`vmssh agent skill install` -> `~/.agents/skills/vmssh/SKILL.md`) and use the structured JSON CLI commands:

```bash
# 1. See available VMs
vmssh ls --json

# 2. Orient in 1 round-trip (OS, user, sudo, CPU/RAM/disk, installed tools)
vmssh inspect ub22 --json

# 3. Run non-interactive commands (with cwd, env, timeout, or local script)
vmssh exec ub22 --json --cwd /opt/app --env NODE_ENV=test -- 'npm test'
vmssh exec ub22 --raw -- 'hostname'
vmssh exec ub22 --json --script ./check.sh

# 4. Read, edit (with unified diff), and write files without shell-quoting bugs
vmssh read ub22:/etc/ssh/sshd_config --start 1 --end 80 --json
vmssh edit ub22:/etc/ssh/sshd_config --find '#PermitRootLogin prohibit-password' --replace 'PermitRootLogin no' --sudo --json
vmssh write ub22:/tmp/config.yaml --from-file ./config.yaml --backup --json

# 5. Manage long-running dev servers / builds inside the VM
vmssh bg start ub22 --job web --cwd /opt/app -- 'python3 -m http.server 8000'
vmssh bg status ub22 --job web --json
vmssh tunnel ub22 8000:8000 -d
vmssh bg stop ub22 --job web
```

---

## Uninstall Agent Integration

```bash
vmssh agent uninstall                 # removes vmssh from all configured MCP clients
vmssh agent uninstall cursor          # removes only from Cursor
vmssh agent uninstall --remove-skill  # also removes ~/.agents/skills/vmssh/SKILL.md
```
