# `vmssh` — Set Up VMs for AI Agents & Work Inside VMs Safely

A single-file, **zero-dependency** CLI and **built-in MCP server** for macOS, Linux, and Windows focused on **AI VM setup** and **AI VM usage** — backed by a rock-solid cross-platform SSH auto-fixer, tunnel manager, and local VM auto-discovery engine.

Give **Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, OpenAI Codex, Gemini CLI, Antigravity**, or any shell agent fast, scoped, non-interactive access to local or remote VMs (**VMware, Multipass, Docker, VirtualBox, UTM, Tailscale, and any SSH host**) in under 30 seconds:

- **1-Command AI VM Sandboxes (`vmssh sandbox create`)** — Launch an isolated, SSH-ready Linux VM/sandbox via **Multipass** or **Docker** (with key auth, workspace, optional local folder mount, and `@ai` tagging) in one command.
- **1-Command Existing VM Prep (`vmssh agent prep <host>`)** — Prepare any VMware, VirtualBox, UTM, Tailscale, or SSH VM for AI work: auto-fixes SSH, enables fast `ControlMaster` multiplexing (~30ms repeated calls), inspects OS/user/sudo/tools, creates a baseline VMware safety snapshot, sets a default workspace, and tags `@ai`.
- **1-Command MCP Client Setup (`vmssh agent setup`)** — Auto-detects and wires **Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, OpenAI Codex, Gemini CLI, and Antigravity** with absolute paths (so GUI apps never hit missing `PATH` errors) and installs the portable Agent Skill (`SKILL.md`).
- **Built-In Zero-Dependency MCP Server (`vmssh mcp`)** — Speaks MCP JSON-RPC 2.0 over stdio with **22 VM tools**: `vm_list`, `vm_sync`, `vm_inspect`, `vm_wait_ready`, `vm_exec`, `vm_read_file`, `vm_write_file`, `vm_edit_file` (unified diff + `.bak`), `vm_list_dir`, `vm_grep`, `vm_sync_dir` (filtered tar-over-SSH), `vm_push`, `vm_pull`, `vm_bg_start/status/logs/stop`, `vm_tunnel_*`, `vm_power` (VMware checkpoints/reverts), and `vm_fix`.
- **Guardrails & Audit Trail** — Scope agents strictly with `--hosts @ai` / `--hosts source:vmware` (blocks all other hosts AND ad-hoc `user@ip` escapes), lock down with `--readonly`, and inspect every action via `vmssh agent audit`.
- **Self-Healing SSH Foundation (`vmssh fix`, `vmssh tunnel`, `vmssh sync`, `vmssh tailscale`)** — Plain-English `ssh -vvv` diagnostics & auto-repair, managed background port forwards, cross-platform `copy-id`, key audits, and automatic local VM/Tailscale discovery.

---

## Install

### macOS / Linux (One-Line)
```bash
curl -fsSL https://raw.githubusercontent.com/ShamWuo/vmssh/main/install.sh | bash
```

### Homebrew (macOS / Linux)
```bash
brew install ShamWuo/tap/vmssh
```

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/ShamWuo/vmssh/main/install.ps1 | iex
```

### Python (`uv` / `pip`)
```bash
uv tool install git+https://github.com/ShamWuo/vmssh.git
# or: pip install git+https://github.com/ShamWuo/vmssh.git
```

### Portable Agent Skill Only (for CLI-only Agents)
```bash
vmssh agent skill install
# or: npx skills add ShamWuo/vmssh
```

Requires only Python 3.8+ (standard library only — zero third-party packages; Windows also includes a built-in pure PowerShell 5.1 fallback). Re-run the installer anytime to update, or pass `--uninstall` to remove.

---

## 30-Second AI VM Quick Start
> **Full AI VM guide (all clients, scoping, snapshots, CLI-only agents, audit trail):** see **[AGENTS.md](./AGENTS.md)**

### Option 1 — Spin Up a Fresh Isolated AI Linux Sandbox
```bash
# 1. Create an SSH-ready Linux sandbox (Multipass VM or Docker container, auto-tagged @ai)
vmssh sandbox create ai-box --workspace /workspace --mount .

# 2. Wire your installed AI agent clients scoped strictly to @ai VMs
vmssh agent setup --hosts @ai --defaults
```

### Option 2 — Connect Agents to an Existing VM (VMware, VirtualBox, UTM, Tailscale, Cloud)
```bash
# 1. Auto-discover running local VMs (or add a remote host with `vmssh add`)
vmssh sync

# 2. Prepare the VM for AI (fix SSH, fast mux, VMware baseline snapshot, workspace, @ai tag)
vmssh agent prep ub22 --workspace /opt/app --install-tools

# 3. Connect your AI agent(s) scoped ONLY to @ai VMs
vmssh agent setup --hosts @ai
```

### Manage, Inspect & Audit Agent Access
```bash
vmssh agent status                                        # see wired clients, skill, scope & audit stats
vmssh agent prompt ub22 --task "Run tests and fix bugs"   # copy-paste VM handoff prompt for any agent
vmssh agent audit --tail 50                               # review every command/edit the agent ran
```

---

## Agent-First VM Primitives (MCP & CLI)

Every MCP tool also works as a fast, non-interactive JSON CLI command — no quoting bugs, no interactive hangs, Linux & Windows guests supported automatically:

```bash
# 1. Orient in 1 round-trip (OS, distro, user, sudo, RAM/disk, workspace, installed tools)
vmssh inspect ai-box --json

# 2. Fast filtered project sync (automatically skips .git, node_modules, __pycache__, .venv)
vmssh sync-dir ./my-app ai-box:/workspace --json

# 3. Non-interactive command execution (with cwd, env, timeout, or local script)
vmssh exec ai-box --json --cwd /workspace --env NODE_ENV=test -- 'npm test'
vmssh exec ai-box --raw -- 'hostname'

# 4. Safe file inspection & exact-match edits with .bak backup + unified diff
vmssh read ai-box:/etc/ssh/sshd_config --start 1 --end 80 --json
vmssh edit ai-box:/workspace/app.conf --find 'debug=true' --replace 'debug=false' --json
vmssh write ai-box:/workspace/run.sh --from-file ./run.sh --mode 0755 --json

# 5. Detached background servers/builds + managed localhost port forwarding
vmssh bg start ai-box --job web --cwd /workspace -- 'python3 -m http.server 8000'
vmssh bg status ai-box --job web --json
vmssh tunnel ai-box 8000:8000 -d
vmssh bg stop ai-box --job web

# 6. Wait for boot/reboot/snapshot revert to accept real SSH commands
vmssh power ub22 revert vmssh-ai-baseline && vmssh wait ub22
```

---

## Rock-Solid SSH & VM Foundation

### 1. Diagnose & Auto-Fix Broken SSH (`vmssh fix`)
Stop scrolling through 200 lines of `ssh -vvv` output — both humans and AI agents (`vm_fix`) get plain-English root causes and automatic local repairs:

```bash
vmssh fix                    # audit local ~/.ssh permissions, keys, ssh-agent bloat, config syntax
vmssh fix --defaults         # install keepalive, AddKeysToAgent, macOS UseKeychain, ControlMaster
vmssh fix prod-web --fix     # auto-fix permissions, stale known_hosts, IdentitiesOnly, legacy algos & re-test
```

### 2. Local VM & Tailscale Auto-Discovery (`vmssh sync`, `vmssh tailscale`)
Automatically discovers IPs and syncs `~/.ssh/config.d/vmssh.conf` for **VMware Fusion/Workstation/Player** (3-tier `vmrun` + DHCP + ARP + power/snapshots/bootstrap), **Docker**, **VirtualBox**, **Multipass**, **UTM**, and **Tailscale** — silently skipping any provider not installed:

```bash
vmssh sync                          # discover local VMs/containers & sync SSH aliases
vmssh ls --source vmware            # view VMware VMs with live SSH reachability & latency
vmssh bootstrap <vm-alias>          # install OpenSSH Server, open firewall, push SSH key
vmssh power ub22 snapshot clean     # create/revert VMware checkpoints
vmssh tailscale                     # install Tailscale, start daemon, log in & sync peers
```

### 3. Unified Host Picker, Tunnels, Keys & Fleet Ops
```bash
vmssh                                             # interactive fuzzy picker across all hosts & VMs
vmssh add dev ubuntu@10.0.1.50 -t ai,dev          # add managed host to ~/.ssh/config.d/vmssh-hosts.conf
vmssh tunnel dev 15432:5432 -d                    # managed background auto-reconnecting port forward
vmssh copy-id admin@win-vm --windows              # cross-platform ssh-copy-id (Linux & Windows)
vmssh key audit --fix                             # audit key strength, permissions & missing .pub files
vmssh forget <host>                               # clean stale host keys after rebuild/snapshot revert
vmssh exec @ai -- 'hostname && uptime'            # parallel commands across @tag groups or `all`
```

---

## Command Reference

| Command | Description |
| --- | --- |
| `vmssh sandbox <create\|ls\|rm>` (`sb`) | Create, list, or destroy isolated SSH-ready AI VM sandboxes (Multipass / Docker) |
| `vmssh agent prep <host>` | Prepare any VM for AI (auto-fix SSH, fast mux, VMware snapshot, workspace, `@ai` tag, optional tools) |
| `vmssh agent setup [client]` | 1-command MCP wiring for Claude Code/Desktop, Cursor, Windsurf, VS Code, Codex, Gemini, Antigravity |
| `vmssh agent <status\|prompt\|skill\|audit\|uninstall>` | Inspect AI wiring, copy VM handoff prompts, install `SKILL.md`, review audit log, or uninstall |
| `vmssh mcp` | Run the built-in zero-dependency MCP stdio server (22 tools, `--hosts`, `--readonly`, `--audit-log`) |
| `vmssh inspect <host>` | Single-round-trip OS, distro, user, sudo, hardware, workspace, and installed-tools summary (`--json`) |
| `vmssh exec <target> -- <cmd>` | Non-interactive command execution (`--json`, `--raw`, `--cwd`, `--env`, `--script`, `--timeout`) |
| `vmssh read` / `write` / `edit` | Safe remote text file read, write/append, and exact-match edit with unified diff (`<host>:<path>`) |
| `vmssh sync-dir <local> <host>:<remote>` | Fast filtered directory sync over SSH (skips `.git`, `node_modules`, `__pycache__`, `.venv`) |
| `vmssh bg <start\|status\|logs\|stop>` | Launch and manage detached background servers/builds inside a VM |
| `vmssh wait <host>` | Wait until a booting, rebooted, or snapshot-reverted VM accepts real SSH commands |
| `vmssh` / `vmssh <host>` | Interactive fuzzy picker or resilient SSH connect (`--reconnect`, `--tmux [name]`) |
| `vmssh ls` / `add` / `rm` / `show` / `tag` | Unified host inventory & tagging across `~/.ssh/config`, managed hosts, and discovered VMs |
| `vmssh fix [host]` / `doctor` | Diagnose & auto-fix broken SSH (`--fix`, `--defaults`, `-v`, `--json`) |
| `vmssh tunnel ...` (`tun`, `t`) | Managed `local`, `remote`, `socks` tunnels (`ls`, `stop`, `logs`, `-d` auto-reconnect) |
| `vmssh copy-id` / `key` / `forget` | Cross-platform key installer (Linux & Windows), key audits, and `known_hosts` cleanup |
| `vmssh push` / `pull` | Parallel upload / download via `scp` across any host or `@tag` group |
| `vmssh sync` / `alias` / `bootstrap` / `power` | Local VM/container auto-discovery, SSH bootstrapping, and VMware power/snapshots |
| `vmssh tailscale` (`ts`) | Guided Tailscale installer, daemon recovery, login helper, peer sync, and guest one-liners |
| `vmssh path` | Add `vmssh`'s install directory to your shell rc or Windows User `PATH` |

---

## Configuration & Environment Variables

- **Config**: `~/.config/vmssh/config.json` (Windows: `%APPDATA%\vmssh\config.json`)
- **Agent audit log**: `~/.config/vmssh/agent-audit.jsonl`
- **Managed hosts (`vmssh add`, `vmssh sandbox`)**: `~/.ssh/config.d/vmssh-hosts.conf`
- **Auto-discovered hosts (`vmssh sync`)**: `~/.ssh/config.d/vmssh.conf`
- **Fast SSH multiplexing defaults (`vmssh fix --defaults`)**: `~/.ssh/config.d/zz-vmssh-defaults.conf`
- **Env overrides**:
  - `VMSSH_AGENT_HOSTS` / `VMSSH_AGENT_READONLY=1` / `VMSSH_AGENT_AUDIT_LOG` / `VMSSH_AGENT_NO_AUDIT=1` — Control built-in MCP server host scoping, read-only mode, and audit logging
  - `VMSSH_PROVIDERS` — Comma-separated discovery providers (default: `vmware,docker,vbox,multipass,utm`; set `none` to disable local discovery, or include `tailscale`)
  - `VMSSH_VMRUN` / `VMSSH_PROVIDER` (`fusion`|`ws`|`player`)
  - `VMSSH_HOME` / `VMSSH_CONFIG_DIR` — Override home/config paths (useful for testing or isolated profiles)
  - `VMSSH_NO_MUX=1` — Disable SSH ControlMaster multiplexing for agent commands
  - `VMSSH_NO_PYTHON=1` — Force pure PowerShell 5.1 fallback on Windows

## License

MIT — see [LICENSE](./LICENSE).
