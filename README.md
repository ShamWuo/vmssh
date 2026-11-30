# `vmssh` — Effortless SSH for Local VMware VMs

Auto-discover local VMware VMs, sync `~/.ssh/config` aliases, connect with an interactive picker, bootstrap SSH on fresh Linux/Windows VMs in one command, and run parallel commands or file transfers across your VMs — with **zero third-party dependencies**.

Works across:
- **macOS** — VMware Fusion & VMware Workstation
- **Windows** — VMware Workstation & VMware Player (Python 3 engine + built-in pure PowerShell 5.1 fallback)
- **Linux** — VMware Workstation & VMware Player
- **Guest VMs** — Linux (Ubuntu, Linux Mint, Debian, Fedora, Arch) & Windows (Windows 10/11, Server with OpenSSH Server)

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

What the installer does automatically:
1. Installs `vmssh` onto your `PATH` (`~/.local/bin/vmssh` on macOS/Linux, `%LOCALAPPDATA%\vmssh\vmssh.cmd` on Windows).
2. Generates a dedicated Ed25519 keypair at `~/.ssh/vmssh_ed25519` (never touches existing keys).
3. Backs up `~/.ssh/config` and prepends `Include config.d/*.conf` so native `ssh`, `scp`, `rsync`, and VS Code Remote-SSH pick up every VM alias automatically.
4. Auto-detects `vmrun`, discovers running VMs, resolves their IPs, and syncs `~/.ssh/config.d/vmssh.conf`.

*(Re-run the same one-liner anytime to update `vmssh`, or pass `--uninstall` to remove it.)*

---

## Commands

| Command | What it does |
| --- | --- |
| `vmssh` | Auto-discovers running VMs, syncs aliases, and opens an interactive picker (`fzf` if installed, otherwise numbered menu) |
| `vmssh ls` / `vmssh ls --all` | Lists running VMs (`--all` includes stopped VMs from VMware inventory) with IP, OS, and live SSH port status |
| `vmssh <alias>` | Fuzzy-matches `<alias>` (or list number like `vmssh 1`), syncs IP, and connects immediately |
| `vmssh sync` | Re-discovers all running VMs and updates `~/.ssh/config.d/vmssh.conf` so native `ssh <alias>` just works |
| `vmssh bootstrap <alias>` | Installs/enables OpenSSH Server, opens TCP 22 in the guest firewall, and installs your SSH public key |
| `vmssh alias <vm> <short> -u <user>` | Pins a short friendly alias (e.g., `ub22`, `mint`, `dc01`), default user, port, or static IP |
| `vmssh exec <alias\|all> -- <cmd>` | Runs `<cmd>` in parallel across one, comma-separated (`ub22,mint`), or `all` running VMs |
| `vmssh push <file> <alias\|all> [dir]` | Copies a local file or directory to one or `all` VMs in parallel |
| `vmssh pull <alias>:<remote> [local]` | Downloads a file or directory (`-r`) from a VM back to your host |
| `vmssh power <alias> <action>` | Controls VM power & snapshots: `start` (`--nogui`), `stop` (`--hard`), `suspend`, `reset`, `snapshot`, `revert`, `snapshots` |
| `vmssh forget <alias\|all>` | Clears cached VM host keys from `~/.ssh/known_hosts_vmssh` (handy after snapshot reverts) |
| `vmssh doctor` | Diagnoses `vmrun`, provider, SSH client, keypair, `~/.ssh/config` include, DHCP/ARP resolvers, and VMs |

---

## Bootstrapping a Fresh VM (`vmssh bootstrap`)

When a brand-new VM doesn't have SSH enabled or doesn't have your key yet:

```bash
vmssh bootstrap <alias>
```

Supports three modes (`--mode auto|vmrun|ssh|oneliner`):
1. **`--mode vmrun` (zero-touch via VMware Tools)** — Prompts once for guest credentials (hidden, never saved), runs inside the guest via `vmrun runProgramInGuest`, installs `openssh-server` (Linux) or `OpenSSH.Server` (Windows), enables the service, opens TCP 22, and adds `~/.ssh/vmssh_ed25519.pub` to `authorized_keys`.
2. **`--mode ssh`** — Connects via password SSH, installs your public key (Linux or Windows), remembers your username, and re-syncs aliases.
3. **`--mode oneliner` (no VMware Tools needed)** — Generates a self-contained copy-paste command (Bash for Linux, PowerShell for Windows) with your public key embedded and copies it straight to your clipboard. Paste it once in the VM terminal, then run `vmssh sync`.

---

## How IP Resolution Works (Even Without VMware Tools)

For each running VM, `vmssh` resolves the guest IP through a 3-tier pipeline:
1. **Static IP override** (if configured via `vmssh alias <vm> <name> --ip <ip>`).
2. **`vmrun getGuestIPAddress`** (instant when VMware Tools / `open-vm-tools` is running).
3. **VMware DHCP leases + Host ARP table** — Reads MAC addresses from the `.vmx` file (`ethernet*.generatedAddress` / `ethernet*.address`) and matches them against VMware's `vmnet-dhcpd-*.leases` / `vmnetdhcp.leases` and the host ARP/neighbor cache.

---

## Examples

```bash
# Pin short names & default users once
vmssh alias "Ubuntu 22.04 Server" ub22 --user sysadmin
vmssh alias "Linux Mint 22" mint --user student

# Sync once and use native SSH / scp / VS Code Remote-SSH anywhere
vmssh sync
ssh ub22

# Copy a script to every running VM and inspect status in parallel
vmssh push ./setup.sh all /tmp
vmssh exec all -- 'hostname && uptime -p'

# Snapshot workflow for testing in local labs
vmssh power ub22 snapshot clean-state
vmssh power ub22 revert clean-state
vmssh forget ub22
```

---

## Competition / Lab Note

`vmssh` is built for **personal homelabs, VMware dev environments, and practice/training VMs**. If you participate in competitions like CyberPatriot, do **not** use `vmssh power snapshot`/`revert` on live scored images (which can violate image-integrity rules) and do **not** install/enable SSH (`vmssh bootstrap`) on images where SSH is not a required service. Always follow your competition's official Rules Book.

## Configuration & Environment Overrides

- Config: `~/.config/vmssh/config.json` (Windows: `%APPDATA%\vmssh\config.json`)
- Managed SSH aliases: `~/.ssh/config.d/vmssh.conf`
- Isolated known hosts: `~/.ssh/known_hosts_vmssh`
- Env overrides: `VMSSH_VMRUN`, `VMSSH_PROVIDER` (`fusion`|`ws`|`player`), `VMSSH_NO_PYTHON=1` (Windows PS 5.1 fallback)

## License

MIT — see [LICENSE](./LICENSE).
