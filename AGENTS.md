# AI VM Setup & Usage Guide (`vmssh`)

`vmssh` is built to make **setting up VMs for AI agents** and **letting AI agents work inside VMs** effortless, fast, and safe — with **zero runtime dependencies**, a **built-in MCP server** (`vmssh mcp`), **1-command sandbox & VM prep**, **1-command MCP client wiring**, and **structured non-interactive VM tools**.

---

## Path A: Spin Up a Fresh Isolated AI VM Sandbox (2 Commands)

Need a clean, disposable Linux environment where your AI agent can install packages, run untrusted code, or execute full test suites without touching your host machine?

```bash
# 1. Create an SSH-ready Linux VM/sandbox (auto-picks Multipass VM or Docker container, tags @ai)
vmssh sandbox create ai-box --workspace /workspace --mount ./my-project

# 2. Wire your installed AI agent clients (Claude, Cursor, Codex, Windsurf, VS Code, Gemini, Antigravity)
vmssh agent setup --hosts @ai --defaults
```

Manage sandboxes anytime:
```bash
vmssh sandbox ls
vmssh sandbox rm ai-box
```

---

## Path B: Prepare Any Existing VM for AI Agents (2 Commands)

Already running a **VMware, VirtualBox, UTM, Multipass, Docker, Tailscale, or remote SSH VM**?

```bash
# 1. Auto-fix SSH, enable fast ControlMaster multiplexing, inspect OS/tools,
#    take a VMware baseline snapshot, set default workspace, and tag @ai
vmssh agent prep ub22 --workspace /opt/app --install-tools

# 2. Connect your AI agents scoped ONLY to @ai VMs
vmssh agent setup --hosts @ai
```

### Target a Specific AI Agent Client

```bash
vmssh agent setup                  # Auto-detect & wire all installed clients + install Skill
vmssh agent setup claude-code      # ~/.claude.json
vmssh agent setup claude-desktop   # Claude Desktop config
vmssh agent setup cursor           # ~/.cursor/mcp.json
vmssh agent setup windsurf         # ~/.codeium/windsurf/mcp_config.json
vmssh agent setup vscode           # .vscode/mcp.json (current workspace)
vmssh agent setup codex            # ~/.codex/config.toml
vmssh agent setup gemini           # ~/.gemini/settings.json
vmssh agent setup antigravity      # ~/.gemini/antigravity/mcp_config.json
vmssh agent setup print            # Print copy-pasteable snippets without editing files
```

> **Works reliably in GUI apps:** `vmssh agent setup` writes absolute paths to your Python interpreter and `vmssh.py`, so desktop apps like Claude Desktop, Cursor, and Windsurf launch the MCP server even when `~/.local/bin` isn't on their GUI `PATH`.

Check everything that's wired up:
```bash
vmssh agent status
```

---

## Hand Off a VM to Any Agent (Copy-Paste Prompt)

```bash
# MCP mode (default)
vmssh agent prompt ub22 --task "Audit SSH config and firewall rules"

# CLI-only mode (for agents that run terminal commands instead of MCP)
vmssh agent prompt ub22 --cli --task "Set up Docker and run the test suite"
```

---

## What Tools Agents Get (22 Built-In MCP Tools)

Running `vmssh mcp` exposes **22 structured tools** (plus `vmssh://hosts` & `vmssh://guide` resources and a `work-in-vm` prompt) over standard MCP JSON-RPC 2.0 stdio:

| Category | MCP Tools | CLI Equivalents |
| --- | --- | --- |
| **Discovery & Readiness** | `vm_list`, `vm_sync`, `vm_inspect`, `vm_wait_ready` | `vmssh ls --json`, `vmssh sync`, `vmssh inspect`, `vmssh wait` |
| **Command Execution** | `vm_exec` (saved workspace `cwd`, `env`, `stdin`, timeout, auto non-interactive env, output cap, self-healing hints) | `vmssh exec <host> --json --cwd <dir> -- <cmd>` |
| **Safe File & Project Sync** | `vm_read_file`, `vm_write_file`, `vm_edit_file` (unified diff + `.bak`), `vm_list_dir`, `vm_grep`, `vm_sync_dir` | `vmssh read`, `vmssh write`, `vmssh edit`, `vmssh sync-dir` |
| **File Transfers** | `vm_push`, `vm_pull` | `vmssh push`, `vmssh pull` |
| **Background Jobs** | `vm_bg_start`, `vm_bg_status`, `vm_bg_logs`, `vm_bg_stop` | `vmssh bg start\|status\|logs\|stop` |
| **Port Forwarding** | `vm_tunnel_start`, `vm_tunnel_list`, `vm_tunnel_stop` | `vmssh tunnel` |
| **Checkpoints & Recovery** | `vm_power` (start/stop/snapshot/revert), `vm_fix` (diagnose & auto-fix SSH) | `vmssh power`, `vmssh fix --fix` |

Both **Linux/POSIX** and **Windows OpenSSH** VMs are supported automatically (`vm_inspect` detects the guest OS in one round-trip and caches it for subsequent commands and file tools).

---

## Safety Guardrails & Audit Trail

1. **Host Allowlist Scoping (`--hosts` / `VMSSH_AGENT_HOSTS`)**
   - Restrict an agent to only `@ai` sandboxes, specific aliases, `@tag` groups, or sources (`--hosts @ai`, `--hosts source:vmware`).
   - When an allowlist is active, `vm_list` hides all other hosts and **ad-hoc `user@ip` targets are rejected**, so an agent can never reach production servers in `~/.ssh/config`.
2. **Read-Only Mode (`--readonly` / `VMSSH_AGENT_READONLY=1`)**
   - Exposes only read/inspection tools (`vm_list`, `vm_inspect`, `vm_wait_ready`, `vm_read_file`, `vm_list_dir`, `vm_grep`, `vm_bg_status`, `vm_bg_logs`, `vm_tunnel_list`, dry-run `vm_fix`).
3. **VMware Checkpoints Before Risky Edits**
   - `vmssh agent prep <vm>` automatically creates a baseline `vmssh-ai-baseline` snapshot, and agents can call `vm_power(host="<vm>", action="snapshot"|"revert")`.
4. **Full Audit Log (`vmssh agent audit`)**
   - Every MCP tool call is logged to `~/.config/vmssh/agent-audit.jsonl` (timestamp, tool, host, status, duration, summary).
   ```bash
   vmssh agent audit --tail 50
   vmssh agent audit --host ub22 --json
   vmssh agent audit --clear
   ```
5. **Non-Interactive & Fast by Design**
   - Enforces `BatchMode=yes`, `ConnectTimeout`, `NumberOfPasswordPrompts=0`, `DEBIAN_FRONTEND=noninteractive`, `GIT_TERMINAL_PROMPT=0`, `PAGER=cat`, SSH `ControlMaster` multiplexing (~30ms repeated commands), hard command timeouts, and output byte caps.

---

## CLI-Only Agents (No MCP Required)

Install the portable skill (`vmssh agent skill install` or `npx skills add ShamWuo/vmssh`) and use the structured JSON CLI commands:

```bash
vmssh inspect ai-box --json
vmssh sync-dir ./my-app ai-box:/workspace --json
vmssh exec ai-box --json --cwd /workspace -- 'pytest -q'
vmssh read ai-box:/etc/ssh/sshd_config --start 1 --end 80 --json
vmssh edit ai-box:/workspace/config.toml --find 'debug = true' --replace 'debug = false' --json
vmssh bg start ai-box --job web --cwd /workspace -- 'python3 -m http.server 8000'
vmssh tunnel ai-box 8000:8000 -d
```

---

## Uninstall Agent Integration

```bash
vmssh agent uninstall                 # removes vmssh from all configured MCP clients
vmssh agent uninstall cursor          # removes only from Cursor
vmssh agent uninstall --remove-skill  # also removes ~/.agents/skills/vmssh/SKILL.md
```
