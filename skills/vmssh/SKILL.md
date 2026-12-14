---
name: vmssh
description: Connect to and work inside local or remote VMs (VMware, Docker, VirtualBox, Multipass, UTM, Tailscale, and SSH hosts) via vmssh MCP tools or CLI. Use whenever asked to inspect, configure, debug, harden, deploy, or run commands inside a VM or remote server.
---

# Working Inside VMs with `vmssh`

Use `vmssh` to spin up isolated AI sandboxes, prepare VMs for agent use, inspect OS/tooling, execute non-interactive commands, read/edit files safely, sync project directories, manage background jobs, open port forwards, and create VMware safety snapshots.

## Preferred Workflow

1. **Discover & Orient First**
   - Call `vm_list` (CLI: `vmssh ls --json`) to see available VMs and aliases. If a newly booted local VM is missing, call `vm_sync` (CLI: `vmssh sync`).
   - Call `vm_inspect` (CLI: `vmssh inspect <host> --json`) **once** before doing work. This returns OS/distro, user, sudo access, hardware, saved `workspace`, CWD, and installed tools in a single round-trip.

2. **Take a Safety Snapshot Before Risky Changes (VMware)**
   - If `can_snapshot` is true and you are about to modify firewall rules, SSH config, packages, or system files, create a checkpoint first:
     - MCP: `vm_power(host="<vm>", action="snapshot", snapshot_name="before-agent")`
     - CLI: `vmssh power <vm> snapshot before-agent`
   - After booting, rebooting, or reverting a VM, wait cleanly with `vm_wait_ready(host="<vm>")` (CLI: `vmssh wait <vm>`) instead of polling `vm_exec`.

3. **Prefer Structured File & Directory Sync Tools Over Shell Quoting**
   - Read files with `vm_read_file` (CLI: `vmssh read <host>:<path> --start 1 --end 200 --json`).
   - Edit existing files with `vm_edit_file` (CLI: `vmssh edit <host>:<path> --find ... --replace ... --json`) — it verifies exact matches, creates a `.bak` backup, and returns a unified diff. Avoid brittle `sed` one-liners.
   - Create or overwrite files with `vm_write_file` (CLI: `vmssh write <host>:<path> --from-file ...`) — streams UTF-8 safely with zero escaping bugs.
   - Sync whole project directories cleanly (skipping `.git`, `node_modules`, `__pycache__`, `.venv`) with `vm_sync_dir` (CLI: `vmssh sync-dir ./app <host>:/workspace/app`).
   - Explore directories and code with `vm_list_dir` and `vm_grep`.

4. **Run Non-Interactive Commands**
   - Use `vm_exec` (CLI: `vmssh exec <host> --json --cwd <dir> -- <command>`).
   - Never run interactive prompts, pagers (`less`, `vim`, `nano`, `top`), or commands waiting on stdin. Always pass `-y` / `--yes` for package managers and keep timeouts reasonable.
   - For long-running servers, builds, or scans, use `vm_bg_start` / `vm_bg_status` / `vm_bg_logs` / `vm_bg_stop` (CLI: `vmssh bg start|status|logs|stop`) instead of blocking `vm_exec`.

5. **Expose Services & Transfer Files**
   - Forward VM ports to localhost with `vm_tunnel_start` (CLI: `vmssh tunnel <host> <local>:<remote> -d`).
   - Copy individual binaries or archives with `vm_push` / `vm_pull` (CLI: `vmssh push` / `vmssh pull`).

6. **Recover Automatically If SSH Breaks**
   - If a connection fails (e.g., host key changed after snapshot revert, stale key, permission error), run `vm_fix(host="<vm>", apply_fix=true)` (CLI: `vmssh fix <vm> --fix`).
   - Never break your own SSH access when modifying a VM: validate `sshd -t` before restarting `sshd`, and keep port 22 (or the active SSH port) allowed in firewall rules.
