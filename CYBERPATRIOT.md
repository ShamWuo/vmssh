# CyberPatriot VMware SSH Guide (`vmssh`)

This guide walks you through SSHing into a **VMware CyberPatriot VM** (Linux or Windows) with zero guesswork — whether you are connecting from the **same computer** or from a **separate laptop (e.g., MacBook → Windows PC running VMware)**.

---

## Before You Start: Where Do Commands Run?

- **Connecting Machine (Host / Laptop):** The computer you want to SSH **from**. Install `vmssh` here.
- **VMware PC (only if using 2 computers):** The Windows PC running VMware Workstation/Player.
- **Inside the VM:** Only used once to paste the one-liner that turns on OpenSSH Server and installs your SSH key.

---

## Step 1: Install `vmssh` on Your Connecting Machine

### macOS / Linux
```bash
curl -fsSL https://raw.githubusercontent.com/ShamWuo/vmssh/main/install.sh | bash && export PATH="$HOME/.local/bin:$PATH"
```

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/ShamWuo/vmssh/main/install.ps1 | iex
```

---

## Step 2: Enable SSH Inside the CyberPatriot VM (Once per VM)

CyberPatriot VMs usually ship with OpenSSH Server disabled and `root` password login locked.

1. **On your connecting machine**, generate and copy the setup one-liner:
   ```bash
   # For Linux CyberPatriot VMs (Ubuntu / Debian / Mint)
   vmssh cpat --oneliner --linux

   # For Windows CyberPatriot VMs
   vmssh cpat --oneliner --windows
   ```
2. **Inside the VMware VM**, open Terminal (Linux) or **PowerShell as Administrator** (Windows), paste the command, and press **Enter**.
   - On Linux, if `sudo` asks for a password, enter the normal logged-in user's password (not `root`).
3. When it finishes, note the last line it prints:
   ```text
   VMSSH_BOOTSTRAP_OK
   VMSSH_CONNECT: <user>@<vm-ip>
   ```
   *(Example: `root@192.168.26.139` or `cyberpatriot@192.168.26.139`)*

---

## Step 3: Connect

### Option A — Same Computer (VMware is on the same machine)
Run this on your host computer using the `user@ip` printed in Step 2:
```bash
vmssh add cpat1 <user>@<vm-ip> -i ~/.ssh/vmssh_ed25519 --identities-only
vmssh cpat1
```

*(You can also just run `vmssh cpat` for an interactive wizard that finds `.vmx` files in `Downloads`, `Desktop`, `Documents\Virtual Machines`, `C:\CyberPatriot`, and VMware's recent VMs list.)*

---

### Option B — Two Computers (e.g., MacBook → Windows PC Running VMware)

VMware's default **NAT** network (`192.168.26.x`, etc.) is private to the Windows PC, so another laptop on your Wi-Fi cannot reach it directly. **Do not switch to Bridged on Wi-Fi** (DHCP often hangs on Wi-Fi bridges). Keep the VM on **NAT** and forward port `2222` in one command instead:

1. **Make sure the VM's Network Adapter is set to `NAT`** in VMware (`VM → Settings → Network Adapter → NAT`).
2. **On the Windows PC running VMware**, open **PowerShell as Administrator** and run (replacing `192.168.26.139` with your VM's IP from Step 2):
   ```powershell
   netsh interface portproxy delete v4tov4 listenport=2222 listenaddress=0.0.0.0 2>$null
   netsh interface portproxy add v4tov4 listenport=2222 listenaddress=0.0.0.0 connectport=22 connectaddress=192.168.26.139
   New-NetFirewallRule -DisplayName "vmssh-relay-2222" -Direction Inbound -Protocol TCP -LocalPort 2222 -Action Allow -ErrorAction SilentlyContinue | Out-Null
   Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' -and $_.InterfaceAlias -notlike '*VMware*' } | Select-Object InterfaceAlias, IPAddress
   ```
   *(Or generate this command automatically from your MacBook with `vmssh cpat --relay <vm-ip>`.)*
3. Note the Windows PC's Wi-Fi/Ethernet `192.168.x.x` IP (on the **same subnet** as your laptop, e.g. `192.168.0.8` — ignore any `10.x` VPN or `169.254.x` addresses).
4. **On your MacBook / connecting laptop**, save and connect:
   ```bash
   vmssh add cpat1 <user>@<windows-lan-ip>:2222 -i ~/.ssh/vmssh_ed25519 --identities-only
   vmssh cpat1
   ```

After that, connect anytime with:
```bash
vmssh cpat1
# or standard OpenSSH:
ssh cpat1
```

---

### Option C — Remote / Isolated Networks (Tailscale Inside the VM)

If you are connecting from a second computer on a network with **Wi-Fi client isolation** or **without Administrator rights on the VMware PC** (for example, a lab/practice setup where LAN port forwarding isn't available), you can use **Tailscale** inside the VM so both machines share a private `100.x.y.z` overlay network:

1. **On your connecting machine**, make sure [Tailscale](https://tailscale.com) is installed and signed in, then generate the SSH + Tailscale one-liner:
   ```bash
   # Linux VM
   vmssh cpat --tailscale --linux

   # Windows VM
   vmssh cpat --tailscale --windows
   ```
2. **Inside the VM**, paste the command, follow the Tailscale login URL it prints, and note the final line:
   ```text
   VMSSH_TAILSCALE_CONNECT: <user>@100.x.y.z
   ```
3. **On your connecting machine**, connect directly over Tailscale:
   ```bash
   vmssh add cpat1 <user>@<100.x.y.z> -i ~/.ssh/vmssh_ed25519 --identities-only
   vmssh cpat1
   ```
   *(You can also run `vmssh sync --tailscale` to auto-discover Tailscale peers.)*

> **Note:** Always follow your school/organization IT policies and official CyberPatriot competition rules (only install extra software like Tailscale on practice/training VMs where permitted).

---

## Useful CyberPatriot Commands Once Connected

```bash
# Run a command without opening an interactive shell
vmssh exec cpat1 -- 'whoami && hostname && uname -a'

# Upload a hardening checklist / script to the VM
vmssh push ./my-script.sh cpat1 /tmp

# Download logs or reports from the VM
vmssh pull cpat1:/var/log/auth.log ./

# Auto-reconnect if Wi-Fi drops or laptop sleeps
vmssh cpat1 --reconnect

# Diagnose any SSH failure in plain English
vmssh fix cpat1
```

---

## Troubleshooting Quick Reference

| Problem | Cause | Fix |
| --- | --- | --- |
| **`ssh` hangs / times out** | Trying to reach a VMware NAT IP (`192.168.26.x`) from a different computer, or used a `10.x` VPN IP instead of the Windows PC's `192.168.0.x` LAN IP | Use **Option B** above and verify the Windows PC IP shares the same `192.168.x.*` subnet as your laptop. |
| **`Permission denied (publickey,password)`** | Missing `-i ~/.ssh/vmssh_ed25519`, or `PermitRootLogin no` is set in `/etc/ssh/sshd_config` | Re-add with `-i ~/.ssh/vmssh_ed25519 --identities-only`. If logging in as `root` still fails, use your normal non-root VM username instead. |
| **`vmssh cp` gives a `push` error** | `cp` is a built-in `vmssh` shortcut for `push` (copy) | Name your host `cpat1` (not `cp`), or connect with `ssh cp` / `vmssh ssh cp`. |
| **`hostname -I` returns nothing after switching to Bridged** | Wi-Fi adapters often block Bridged DHCP | Switch the VM back to **NAT** and use **Option B** (port `2222` relay). |
| **`REMOTE HOST IDENTIFICATION HAS CHANGED`** | Happens after reverting a CyberPatriot VM snapshot or switching images | Run `vmssh forget cpat1` (or `vmssh fix cpat1 --fix`). |
| **`root` password doesn't work in `vmrun`** | Ubuntu/CyberPatriot locks `root` password login by default | Use `vmssh cpat --oneliner --linux` (Step 2) instead of `vmrun`. |
