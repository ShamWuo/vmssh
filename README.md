# `vmssh` — The Practical SSH Toolkit & Auto-Fixer

A single-file, **zero-dependency** SSH CLI for macOS, Linux, and Windows that fixes the everyday SSH annoyances everyone actually runs into:

- **Diagnose & auto-fix broken SSH (`vmssh fix <host> --fix`)** — Runs DNS, TCP/banner, `ssh -G`, and `ssh -vvv` trace analysis to tell you in plain English *why* SSH failed (`Permission denied`, `REMOTE HOST IDENTIFICATION HAS CHANGED`, `Too many authentication failures`, `Bad permissions`, OpenSSH 8.8+ legacy `ssh-rsa` / KEX mismatches, `ProxyJump` failures, `fail2ban` resets) and repairs safe local issues automatically.
- **Unified host manager & fuzzy picker (`vmssh`, `vmssh add/rm/show/tag/ls`)** — Reads your existing `~/.ssh/config` (with recursive `Include` support), lets you cleanly add/tag/manage hosts in `~/.ssh/config.d/vmssh-hosts.conf` without touching hand-written config, and opens an interactive picker (`fzf` or built-in) with live latency and reachability.
- **Managed port forwarding & tunnels (`vmssh tunnel`)** — Human-friendly local, remote, and SOCKS5 tunnels (`vmssh tunnel prod-db 15432:5432 -d`) with local port-conflict checks, PID/status tracking, logs, and a background auto-reconnect watchdog.
- **Cross-platform key management & `copy-id` (`vmssh copy-id`, `vmssh key`)** — Native `ssh-copy-id` replacement that works on **Windows**, macOS, and Linux (including Windows OpenSSH Server `administrators_authorized_keys` + `icacls`), plus key listing, Ed25519 generation, and security/permission audits.
- **Resilient sessions (`vmssh <host> --reconnect --tmux`)** — Automatic reconnect on Wi-Fi drops / laptop sleep, optional remote `tmux` auto-attach, and one-command global keepalive/multiplexing defaults (`vmssh fix --defaults`).
- **Multi-host fleet ops (`vmssh exec`, `vmssh push`, `vmssh pull`)** — Parallel command execution and file transfers across individual hosts, comma-separated lists, `@tag` groups, or `all`.
- **Optional local VM & container auto-discovery (`vmssh sync` / `vmssh discover`)** — Automatically discovers IPs and syncs aliases for **VMware Fusion/Workstation/Player** (3-tier `vmrun` + DHCP + ARP + power/snapshots/bootstrap), **Docker** (containers exposing port 22), **VirtualBox**, **Multipass**, **UTM**, and **Tailscale** — silently skipped if not installed.

---

## One-Line Install

### macOS / Linux
```bash
curl -fsSL https://raw.githubusercontent.com/ShamWuo/vmssh/main/install.sh | bash
```

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/ShamWuo/vmssh/main/install.ps1 | iex
```

Requires only Python 3.8+ (standard library only — zero `pip` packages; Windows also includes a built-in pure PowerShell 5.1 fallback). Both installers automatically add `vmssh` to your `PATH` (your shell rc file on macOS/Linux, or User `PATH` on Windows). Re-run anytime to update, or pass `--uninstall` to remove.

If `vmssh` isn't recognized in your current terminal yet, copy-paste one of these:

```bash
# macOS / Linux
~/.local/bin/vmssh path && export PATH="$HOME/.local/bin:$PATH"
```

```powershell
# Windows (PowerShell)
& "$env:LOCALAPPDATA\vmssh\vmssh.cmd" path; $env:Path += ";$env:LOCALAPPDATA\vmssh"
```

---

## CyberPatriot / VMware Quick Start (1 Command)
> **Full step-by-step CyberPatriot guide (same PC & Mac → Windows VMware NAT):** see **[CYBERPATRIOT.md](./CYBERPATRIOT.md)**

CyberPatriot VMs are often unzipped into `Downloads`/`Desktop` and ship with SSH disabled. Run **one guided command** to find the VM, boot it if stopped, install/enable OpenSSH Server + firewall rules, and connect:

```bash
vmssh cpat
```

Useful shortcuts:
```bash
# Point directly at a CyberPatriot folder or .vmx file (saved for future runs)
vmssh cpat --scan ~/Downloads/CyberPatriot
vmssh cpat "C:\Users\You\Downloads\Ubuntu22_CP17\Ubuntu22.vmx"

# Fastest fallback when VMware Tools / vmrun isn't working:
# Generates & copies a 1-line command to paste inside the VM (installs SSH + prints user@ip)
vmssh cpat --oneliner --linux
vmssh cpat --oneliner --windows

# Connecting from another computer (e.g. Mac -> Windows PC running VMware NAT):
# Generates a 1-line Windows Admin PowerShell port-forward command (works on Wi-Fi, no Bridged mode needed!)
vmssh cpat --relay 192.168.26.139
```

`vmssh cpat` (also `vmssh cyberpatriot`) automatically scans VMware's recent VMs list (`preferences.ini`), `Desktop`, `Downloads`, `Documents\Virtual Machines`, `C:\CyberPatriot`, and `~/CyberPatriot`, and auto-falls back between VMware Workstation Pro (`-T ws`) and Player (`-T player`).

---

## Real-World SSH Problems It Solves

### 1. "Why won't SSH connect?" (`vmssh fix`)
Stop scrolling through 200 lines of `ssh -vvv` output:

```bash
# Audit & auto-fix local ~/.ssh permissions, missing .pub files, ssh-agent bloat, config syntax
vmssh fix
vmssh fix --fix

# Install safe global defaults (ServerAliveInterval, AddKeysToAgent, macOS UseKeychain, ControlMaster)
vmssh fix --defaults

# Diagnose a specific broken host (DNS -> TCP + latency + SSH banner -> ssh -vvv parser)
vmssh fix prod-web
vmssh fix prod-web --fix     # repairs permissions, stale known_hosts, IdentitiesOnly, or legacy algos & re-tests
```

Automatically diagnoses:
- **`REMOTE HOST IDENTIFICATION HAS CHANGED`** — Pinpoints offending `known_hosts` file/line, backs it up, and removes stale host/IP/`[host]:port` entries.
- **`Permissions 0644 are too open` / `Bad owner or permissions`** — Fixes POSIX modes (`700`/`600`) or Windows NTFS ACLs (`icacls`).
- **`Too many authentication failures`** — Detects `ssh-agent` bloat (>5 keys) and enables `IdentitiesOnly yes`.
- **`Permission denied (publickey)`** — Lists every key tried, shows which auth methods the server accepts, catches missing `IdentityFile`s, flags common cloud username mismatches (`ubuntu`/`ec2-user`/`admin`/`root`), and suggests `vmssh copy-id` or remote permission fixes.
- **OpenSSH 8.8+ legacy algorithm failures** — Parses `no matching host key type / KEX / cipher` and `no mutual signature algorithm` (`ssh-rsa`) right from the trace and writes a scoped per-host compatibility stanza.
- **`ProxyJump` & `fail2ban` resets** — Identifies failing bastion hops and immediate handshake resets.

### 2. Clean Host Management & Fuzzy Picker (`vmssh`, `add`, `ls`, `show`, `tag`)
Works seamlessly with your existing `~/.ssh/config` AND lets you add/tag hosts without hand-editing indentation:

```bash
# Open interactive fuzzy picker across ALL ~/.ssh/config hosts + managed hosts + local VMs/containers
vmssh

# Add hosts cleanly (written to ~/.ssh/config.d/vmssh-hosts.conf, auto-included by ~/.ssh/config)
vmssh add prod-web ubuntu@203.0.113.10 -t prod,web -i ~/.ssh/id_ed25519 --identities-only
vmssh add internal-db admin@10.0.1.50:2222 -J prod-web -t prod,db
vmssh add old-switch admin@192.168.1.1 --legacy

# Tag ANY existing ~/.ssh/config host for group commands
vmssh tag my-existing-server prod

# List all hosts with live reachability & latency (filter by tag or source)
vmssh ls
vmssh ls --tag prod
vmssh ls --source vmware

# Inspect effective resolved OpenSSH config (ssh -G), tags, and live SSH banner
vmssh show prod-web
```

### 3. Human-Friendly Managed Tunnels (`vmssh tunnel`)
No more memorizing `-L`/`-R`/`-D`/`-N`/`-f` or wondering if a background tunnel silently died:

```bash
# Shorthand local port forward: localhost:15432 -> remote localhost:5432 (background + auto-reconnect)
vmssh tunnel prod-db 15432:5432 -d

# Forward through a bastion to an internal RDS/host
vmssh tunnel local bastion 15432:rds.internal:5432 -n prod-rds -d

# Expose local dev server (port 3000) on remote port 8080
vmssh tunnel remote dev-box 8080:3000 -d

# Start a SOCKS5 proxy on localhost:1080
vmssh tunnel socks bastion 1080 -d

# Manage active tunnels
vmssh tunnel ls
vmssh tunnel logs prod-rds
vmssh tunnel stop prod-rds    # or `vmssh tunnel stop all`
```

### 4. Resilient Connections, Cross-Platform Keys & Fleet Ops
```bash
# Auto-reconnect on Wi-Fi drops / laptop sleep + attach/create a remote tmux session
vmssh prod-web --reconnect --tmux work

# Cross-platform ssh-copy-id (works on Windows too! Supports Linux & Windows OpenSSH remotes)
vmssh copy-id ubuntu@10.0.0.5
vmssh copy-id admin@win-server --windows

# List, generate, and audit SSH keys (flags DSA, weak RSA < 3072, bad perms, missing .pub)
vmssh key ls
vmssh key gen work_ed25519 --add
vmssh key audit --fix

# Remove stale host keys from BOTH ~/.ssh/known_hosts and ~/.ssh/known_hosts_vmssh
vmssh forget prod-web

# Parallel commands & file transfers across hosts, @tag groups, or all
vmssh exec @prod -- 'hostname && uptime -p'
vmssh push ./deploy.sh @prod /tmp
vmssh pull prod-web:/var/log/nginx/error.log ./
```

### 5. Local VM & Container Auto-Discovery (VMware, Docker, VirtualBox, Multipass, UTM, Tailscale)

#### VMware Fusion / Workstation / Player — Step-by-Step
Install `vmssh` on your **host machine** (Windows, Linux, or macOS) to auto-discover and connect to your VMware guests:

1. **Install on the host** (see [One-Line Install](#one-line-install) above) and verify `vmrun` is detected:
   ```bash
   vmssh doctor
   ```
   - **VMware Workstation (Windows/Linux):** Auto-detects `vmrun` (including Windows Registry & default install paths) and uses `-T ws`.
   - **VMware Fusion (macOS):** Auto-detects `vmrun` inside `VMware Fusion.app` and uses `-T fusion`.
   - *(Optional)* Force a provider or custom `vmrun` path with `VMSSH_PROVIDER=ws|fusion|player` or `VMSSH_VMRUN=/path/to/vmrun`.
2. **Start your VM and sync SSH aliases:**
   ```bash
   vmssh sync                    # discovers running VMs (vmrun -> DHCP -> ARP) and writes ~/.ssh/config.d/vmssh.conf
   vmssh ls --source vmware      # view discovered VMware VMs & live SSH reachability
   ```
   *Tip: Install VMware Tools (`open-vm-tools` on Linux guests) so `vmrun` can read the guest IP and run bootstrap commands directly.*
3. **Bootstrap SSH on a fresh VM (installs OpenSSH Server, opens firewall, adds your key):**
   ```bash
   vmssh bootstrap <vm-alias>                 # auto-uses ssh, vmrun runProgramInGuest, or oneliner
   vmssh bootstrap <vm-alias> --mode oneliner # generates a Bash/PowerShell command to paste into the VM console
   ```
4. **Pin a short alias, connect, and manage power/snapshots:**
   ```bash
   vmssh alias "Ubuntu 22.04 Server" ub22 -u sysadmin
   vmssh ub22                                 # or: ssh ub22
   vmssh power ub22 start --nogui             # also: stop, snapshot <name>, revert <name>
   ```

> **Using `vmssh` *inside* a VMware guest VM?** Install it directly inside the guest with the same one-line installer. All SSH features (`add`, `fix`, `tunnel`, `copy-id`, `exec`) work normally, and local hypervisor discovery is skipped automatically (or set `VMSSH_PROVIDERS=none`).

#### Other Local Providers (Docker, VirtualBox, Multipass, UTM, Tailscale)
```bash
# Discover running local VMs & SSH-enabled containers and sync ~/.ssh/config.d/vmssh.conf
vmssh sync
vmssh sync --tailscale
```

---

## Command Reference

| Command | Description |
| --- | --- |
| `vmssh` | Unified fuzzy picker across `~/.ssh/config`, managed hosts, and discovered VMs/containers |
| `vmssh <host>` | Connect to any host (supports fuzzy match, `user@host`, `--reconnect`, `--tmux [name]`) |
| `vmssh fix [host]` | Diagnose local `~/.ssh` hygiene or a specific host (`--fix`, `--defaults`, `-v`, `--json`) |
| `vmssh doctor [--fix]` | Full environment audit: `ssh`, keys, `ssh-agent`, config syntax, providers, tunnels, hosts |
| `vmssh ls` | Unified host list with live latency & source (`--tag`, `--source`, `-a/--all`, `--json`) |
| `vmssh add <alias> <target>` | Add/update a managed host in `~/.ssh/config.d/vmssh-hosts.conf` |
| `vmssh rm <alias>` | Remove a managed host cleanly |
| `vmssh show <host>` | Inspect resolved `ssh -G` config, tags, latency, and live SSH banner |
| `vmssh tag <host> <tags...>` | Add or remove (`--rm`) tags on any host |
| `vmssh tunnel ...` | Managed `local`, `remote`, `socks` tunnels (`ls`, `stop`, `logs`, `-d` auto-reconnect) |
| `vmssh copy-id <host>` | Cross-platform public key installer (Linux & Windows remotes) |
| `vmssh key <ls\|gen\|audit>` | List, generate Ed25519 keys, and audit key security/permissions |
| `vmssh forget <host\|all>` | Clean stale host keys from `~/.ssh/known_hosts` & `known_hosts_vmssh` |
| `vmssh exec <target> -- <cmd>` | Parallel command execution across hosts, `@tag` groups, `source:<src>`, or `all` |
| `vmssh push` / `vmssh pull` | Parallel upload / download via `scp` across any host or `@tag` group |
| `vmssh sync` / `discover` | Auto-discover VMware, Docker, VirtualBox, Multipass, UTM, Tailscale & sync SSH config |
| `vmssh alias` / `bootstrap` / `power` | Pin VMware aliases, bootstrap SSH on fresh VMs, and control VM power/snapshots |
| `vmssh cyberpatriot` (`cpat`) | Guided 1-command CyberPatriot VMware wizard (find `.vmx`, boot, enable SSH, connect) |
| `vmssh path` | Add `vmssh`'s install directory to your shell rc (`~/.zshrc`, `~/.bashrc`, etc.) or Windows User `PATH` |

---

## Configuration & Environment Variables

- **Config**: `~/.config/vmssh/config.json` (Windows: `%APPDATA%\vmssh\config.json`)
- **Managed hosts (`vmssh add`)**: `~/.ssh/config.d/vmssh-hosts.conf`
- **Auto-discovered hosts (`vmssh sync`)**: `~/.ssh/config.d/vmssh.conf`
- **Resilient global defaults (`vmssh fix --defaults`)**: `~/.ssh/config.d/zz-vmssh-defaults.conf`
- **Env overrides**:
  - `VMSSH_PROVIDERS` — Comma-separated discovery providers (default: `vmware,docker,vbox,multipass,utm`; set `none` to disable local discovery, or include `tailscale`)
  - `VMSSH_VMRUN` / `VMSSH_PROVIDER` (`fusion`|`ws`|`player`)
  - `VMSSH_HOME` / `VMSSH_CONFIG_DIR` — Override home/config paths (useful for testing or isolated profiles)
  - `VMSSH_NO_PYTHON=1` — Force pure PowerShell 5.1 fallback on Windows

## License

MIT — see [LICENSE](./LICENSE).
