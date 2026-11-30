#!/usr/bin/env python3
"""
vmssh — Cross-platform VMware SSH Framework
===========================================
Auto-discovers local VMware Fusion / Workstation / Player VMs on macOS, Linux,
and Windows, resolves their IP addresses (via vmrun, VMware DHCP leases, or ARP),
keeps ~/.ssh/config.d/vmssh.conf in sync so native `ssh <alias>` always works,
provides an interactive picker, parallel `exec`/`push`, power controls, and
one-command guest SSH bootstrapping (Linux and Windows guests).

Zero third-party dependencies — Python 3.8+ standard library only.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import getpass
import json
import os
import platform
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"

IS_WINDOWS = platform.system() == "Windows"
IS_MACOS = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"

# ANSI color support (disabled if not a TTY or NO_COLOR is set)
USE_COLOR = (
    sys.stdout.isatty()
    and not os.environ.get("NO_COLOR")
    and (not IS_WINDOWS or bool(os.environ.get("WT_SESSION") or os.environ.get("ANSICON") or os.environ.get("TERM")))
)


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def c_green(t: str) -> str:
    return _c("32", t)


def c_yellow(t: str) -> str:
    return _c("33", t)


def c_red(t: str) -> str:
    return _c("31", t)


def c_cyan(t: str) -> str:
    return _c("36", t)


def c_bold(t: str) -> str:
    return _c("1", t)


def c_dim(t: str) -> str:
    return _c("2", t)


def log_ok(msg: str) -> None:
    print(f"{c_green('[ OK ]')} {msg}")


def log_info(msg: str) -> None:
    print(f"{c_cyan('[ *  ]')} {msg}")


def log_warn(msg: str) -> None:
    print(f"{c_yellow('[WARN]')} {msg}", file=sys.stderr)


def log_fail(msg: str) -> None:
    print(f"{c_red('[FAIL]')} {msg}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Paths & Configuration
# ---------------------------------------------------------------------------


def home_dir() -> Path:
    return Path(os.environ.get("VMSSH_HOME", str(Path.home()))).expanduser()


def ssh_dir() -> Path:
    return home_dir() / ".ssh"


def ssh_config_path() -> Path:
    return ssh_dir() / "config"


def ssh_config_d_dir() -> Path:
    return ssh_dir() / "config.d"


def ssh_managed_conf_path() -> Path:
    return ssh_config_d_dir() / "vmssh.conf"


def ssh_known_hosts_path() -> Path:
    return ssh_dir() / "known_hosts_vmssh"


def default_key_path() -> Path:
    return ssh_dir() / "vmssh_ed25519"


def vmssh_config_dir() -> Path:
    override = os.environ.get("VMSSH_CONFIG_DIR")
    if override:
        return Path(override).expanduser()
    if IS_WINDOWS:
        base = os.environ.get("APPDATA") or str(home_dir() / "AppData" / "Roaming")
        return Path(base) / "vmssh"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg).expanduser() / "vmssh"
    return home_dir() / ".config" / "vmssh"


def vmssh_config_path() -> Path:
    return vmssh_config_dir() / "config.json"


DEFAULT_CONFIG: Dict[str, Any] = {
    "default_user": "",
    "default_port": 22,
    "identity_file": "",
    "provider": "auto",
    "vmrun_path": "",
    "strict_host_key_checking": "accept-new",
    "control_master": True,
    "ssh_timeout": 1.0,
    "vm_dirs": [],
    "vms": {},
}


def load_config() -> Dict[str, Any]:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    path = vmssh_config_path()
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                for k, v in loaded.items():
                    if k == "vms" and isinstance(v, dict):
                        cfg["vms"] = v
                    else:
                        cfg[k] = v
        except Exception as exc:
            log_warn(f"Could not parse {path}: {exc} (using defaults)")
    if not cfg.get("identity_file"):
        cfg["identity_file"] = str(default_key_path())
    return cfg


def save_config(cfg: Dict[str, Any]) -> None:
    cdir = vmssh_config_dir()
    cdir.mkdir(parents=True, exist_ok=True)
    path = vmssh_config_path()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# VMware Product & vmrun Detection
# ---------------------------------------------------------------------------


def find_vmrun(cfg: Optional[Dict[str, Any]] = None) -> Optional[str]:
    env_override = os.environ.get("VMSSH_VMRUN", "").strip()
    if env_override and Path(env_override).is_file():
        return env_override

    if cfg and cfg.get("vmrun_path"):
        p = Path(str(cfg["vmrun_path"])).expanduser()
        if p.is_file():
            return str(p)

    candidates: List[str] = []
    which_hit = shutil.which("vmrun")
    if which_hit:
        candidates.append(which_hit)

    if IS_MACOS:
        candidates.extend([
            "/Applications/VMware Fusion.app/Contents/Public/vmrun",
            "/Applications/VMware Fusion.app/Contents/Library/vmrun",
            str(home_dir() / "Applications/VMware Fusion.app/Contents/Public/vmrun"),
            str(home_dir() / "Applications/VMware Fusion.app/Contents/Library/vmrun"),
            "/Applications/VMware Workstation.app/Contents/Public/vmrun",
            "/Applications/VMware Workstation.app/Contents/Library/vmrun",
            "/usr/local/bin/vmrun",
        ])
    elif IS_WINDOWS:
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        candidates.extend([
            os.path.join(pf86, "VMware", "VMware Workstation", "vmrun.exe"),
            os.path.join(pf, "VMware", "VMware Workstation", "vmrun.exe"),
            os.path.join(pf86, "VMware", "VMware VIX", "vmrun.exe"),
            os.path.join(pf, "VMware", "VMware VIX", "vmrun.exe"),
            os.path.join(pf86, "VMware", "VMware Player", "vmrun.exe"),
            os.path.join(pf, "VMware", "VMware Player", "vmrun.exe"),
        ])
        # Registry lookup on Windows if standard paths don't match
        try:
            import winreg  # type: ignore

            for subkey in (
                r"SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation",
                r"SOFTWARE\VMware, Inc.\VMware Workstation",
                r"SOFTWARE\WOW6432Node\VMware, Inc.\VMware Player",
                r"SOFTWARE\VMware, Inc.\VMware Player",
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as k:
                        install_path, _ = winreg.QueryValueEx(k, "InstallPath")
                        if install_path:
                            candidates.append(os.path.join(str(install_path), "vmrun.exe"))
                except OSError:
                    pass
        except ImportError:
            pass
    else:
        candidates.extend([
            "/usr/bin/vmrun",
            "/usr/local/bin/vmrun",
            "/opt/vmware/bin/vmrun",
        ])

    for cand in candidates:
        if cand and Path(cand).is_file():
            return cand
    return None


def detect_provider(vmrun_path: Optional[str], cfg: Optional[Dict[str, Any]] = None) -> str:
    env_prov = os.environ.get("VMSSH_PROVIDER", "").strip()
    if env_prov and env_prov != "auto":
        return env_prov
    if cfg and cfg.get("provider") and cfg["provider"] != "auto":
        return str(cfg["provider"])
    if vmrun_path:
        low = vmrun_path.lower()
        if "fusion" in low:
            return "fusion"
        if "player" in low:
            return "player"
        if "workstation" in low:
            return "ws"
    if IS_MACOS:
        return "fusion"
    return "ws"


def run_vmrun(
    vmrun_path: str,
    provider: str,
    args: Sequence[str],
    timeout: float = 15.0,
    guest_user: Optional[str] = None,
    guest_pass: Optional[str] = None,
) -> subprocess.CompletedProcess:
    cmd: List[str] = [vmrun_path]
    if provider:
        cmd.extend(["-T", provider])
    if guest_user is not None:
        cmd.extend(["-gu", guest_user])
    if guest_pass is not None:
        cmd.extend(["-gp", guest_pass])
    cmd.extend(args)
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


# ---------------------------------------------------------------------------
# VMX Metadata, MAC Normalization, DHCP Leases, and ARP Fallback
# ---------------------------------------------------------------------------


def normalize_mac(mac: str) -> Optional[str]:
    cleaned = mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        return None
    norm: List[str] = []
    for p in parts:
        if not re.fullmatch(r"[0-9a-f]{1,2}", p):
            return None
        norm.append(p.zfill(2))
    return ":".join(norm)


def sanitize_alias(raw: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", raw.strip().lower())
    slug = re.sub(r"-{2,}", "-", slug).strip("-_")
    if not slug or not re.match(r"^[a-z0-9]", slug):
        slug = f"vm-{slug}" if slug else "vm"
    return slug


def parse_vmx(vmx_path: Path) -> Dict[str, Any]:
    data: Dict[str, str] = {}
    macs: List[str] = []
    if vmx_path.is_file():
        try:
            for line in vmx_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip().lower()
                v = v.strip().strip('"').strip("'")
                data[k] = v
                if re.fullmatch(r"ethernet\d+\.(generatedaddress|address)", k):
                    m = normalize_mac(v)
                    if m and m not in macs:
                        macs.append(m)
        except OSError:
            pass

    display_name = data.get("displayname") or vmx_path.stem
    guest_os = data.get("guestos", "unknown")
    gl = guest_os.lower()
    is_win = any(
        tok in gl
        for tok in ("win", "longhorn", "vista", "hyperv")
    ) or bool(re.search(r"(^|-)nt($|-|[0-9])", gl))
    return {
        "display_name": display_name,
        "guest_os": guest_os,
        "is_windows": is_win,
        "macs": macs,
    }


def is_usable_ip(ip_str: str) -> bool:
    s = ip_str.strip()
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", s):
        return False
    octets = [int(x) for x in s.split(".")]
    if any(o > 255 for o in octets):
        return False
    if octets[0] in (0, 127):
        return False
    if octets[0] == 169 and octets[1] == 254:
        return False
    return True


def read_vmware_dhcp_leases() -> Dict[str, str]:
    """Return mapping of normalized MAC -> most recent leased IPv4 address."""
    lease_files: List[Path] = []
    override = os.environ.get("VMSSH_DHCP_LEASES", "").strip()
    if override:
        for p in override.split(os.pathsep):
            if p:
                lease_files.append(Path(p))
    elif IS_MACOS:
        db = Path("/var/db/vmware")
        if db.is_dir():
            lease_files.extend(sorted(db.glob("vmnet-dhcpd-*.leases")))
    elif IS_WINDOWS:
        progdata = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "VMware"
        if progdata.is_dir():
            lease_files.extend(sorted(progdata.glob("*dhcp*.leases")))
    else:
        etc_vmware = Path("/etc/vmware")
        if etc_vmware.is_dir():
            lease_files.extend(sorted(etc_vmware.glob("vmnet*/dhcpd/dhcpd.leases")))

    mac_to_ip: Dict[str, str] = {}
    lease_block_re = re.compile(
        r"lease\s+(\d{1,3}(?:\.\d{1,3}){3})\s*\{([^}]*)\}", re.IGNORECASE | re.DOTALL
    )
    mac_re = re.compile(r"hardware\s+ethernet\s+([0-9a-fA-F:-]{11,17})\s*;", re.IGNORECASE)

    for lf in lease_files:
        try:
            text = lf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in lease_block_re.finditer(text):
            ip = m.group(1)
            body = m.group(2)
            if not is_usable_ip(ip):
                continue
            mm = mac_re.search(body)
            if mm:
                mac = normalize_mac(mm.group(1))
                if mac:
                    # Later lease entries in dhcpd.leases override earlier ones
                    mac_to_ip[mac] = ip
    return mac_to_ip


def read_arp_table() -> Dict[str, str]:
    """Return mapping of normalized MAC -> IPv4 address from OS ARP/neighbor cache."""
    override = os.environ.get("VMSSH_ARP_FILE", "").strip()
    outputs: List[str] = []
    if override and Path(override).is_file():
        outputs.append(Path(override).read_text(encoding="utf-8", errors="replace"))
    else:
        cmds: List[List[str]] = []
        if IS_WINDOWS:
            cmds.append(["arp", "-a"])
        elif IS_LINUX:
            if shutil.which("ip"):
                cmds.append(["ip", "-4", "neigh"])
            if shutil.which("arp"):
                cmds.append(["arp", "-an"])
        else:
            if shutil.which("arp"):
                cmds.append(["arp", "-an"])

        for cmd in cmds:
            try:
                res = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=3.0,
                )
                if res.returncode == 0 and res.stdout:
                    outputs.append(res.stdout)
            except Exception:
                pass

    mac_to_ip: Dict[str, str] = {}
    ip_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    mac_re = re.compile(r"\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b")

    for text in outputs:
        for line in text.splitlines():
            ip_m = ip_re.search(line)
            mac_m = mac_re.search(line)
            if ip_m and mac_m:
                ip = ip_m.group(1)
                mac = normalize_mac(mac_m.group(1))
                if mac and is_usable_ip(ip):
                    mac_to_ip[mac] = ip
    return mac_to_ip


def discover_inventory_vmx(cfg: Dict[str, Any]) -> List[Path]:
    """Find registered / known .vmx paths (including stopped VMs)."""
    found: List[Path] = []
    seen: set = set()

    def _add(p: Path) -> None:
        try:
            rp = str(p.expanduser())
            if rp not in seen and Path(rp).is_file():
                seen.add(rp)
                found.append(Path(rp))
        except OSError:
            pass

    # 1. VMware inventory files
    inv_files: List[Path] = []
    if IS_MACOS:
        inv_files.append(home_dir() / "Library/Application Support/VMware Fusion/vmInventory")
    elif IS_WINDOWS:
        appdata = os.environ.get("APPDATA")
        if appdata:
            inv_files.append(Path(appdata) / "VMware" / "inventory.vmls")
    else:
        inv_files.append(home_dir() / ".vmware" / "inventory.vmls")

    cfg_re = re.compile(r'\.config\s*=\s*"([^"]+\.vmx)"', re.IGNORECASE)
    for inv in inv_files:
        if inv.is_file():
            try:
                for line in inv.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = cfg_re.search(line)
                    if m:
                        _add(Path(m.group(1)))
            except OSError:
                pass

    # 2. User-configured VM directories + standard default VM folders (shallow search)
    search_dirs: List[Path] = [Path(d).expanduser() for d in cfg.get("vm_dirs", [])]
    if IS_MACOS:
        search_dirs.extend([
            home_dir() / "Virtual Machines.localized",
            home_dir() / "Virtual Machines",
        ])
    elif IS_WINDOWS:
        search_dirs.append(home_dir() / "Documents" / "Virtual Machines")
    else:
        search_dirs.append(home_dir() / "vmware")

    for sdir in search_dirs:
        if not sdir.is_dir():
            continue
        try:
            for root, dirs, files in os.walk(sdir):
                depth = len(Path(root).relative_to(sdir).parts)
                if depth > 2:
                    dirs[:] = []
                    continue
                for fname in files:
                    if fname.lower().endswith(".vmx"):
                        _add(Path(root) / fname)
        except OSError:
            pass

    # 3. Any VMX explicitly saved in vmssh config.json
    for _, meta in cfg.get("vms", {}).items():
        if isinstance(meta, dict) and meta.get("vmx"):
            _add(Path(str(meta["vmx"])))

    return found


# ---------------------------------------------------------------------------
# VM Model & Discovery
# ---------------------------------------------------------------------------


@dataclass
class VMInfo:
    vmx_path: str
    display_name: str
    alias: str
    guest_os: str
    is_windows: bool
    running: bool
    macs: List[str] = field(default_factory=list)
    ip: Optional[str] = None
    ip_source: str = ""
    user: str = ""
    port: int = 22
    identity_file: str = ""
    ssh_open: Optional[bool] = None
    extra_aliases: List[str] = field(default_factory=list)


def probe_tcp(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def get_running_vmx_list(vmrun_path: Optional[str], provider: str) -> List[str]:
    if not vmrun_path:
        return []
    try:
        res = run_vmrun(vmrun_path, provider, ["list"], timeout=10.0)
    except Exception as exc:
        log_warn(f"vmrun list failed: {exc}")
        return []
    if res.returncode != 0:
        return []
    vmxs: List[str] = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("total running vms"):
            continue
        if line.lower().endswith(".vmx"):
            vmxs.append(line)
    return vmxs


def lookup_vm_override(cfg: Dict[str, Any], vmx_path: str, display_name: str, default_alias: str) -> Tuple[Optional[str], Dict[str, Any]]:
    """Find matching saved VM metadata by vmx path, display name, or alias."""
    vms_cfg = cfg.get("vms", {})
    if not isinstance(vms_cfg, dict):
        return None, {}
    norm_vmx = os.path.normcase(os.path.normpath(vmx_path))
    for key, val in vms_cfg.items():
        if not isinstance(val, dict):
            continue
        saved_vmx = val.get("vmx", "")
        if saved_vmx and os.path.normcase(os.path.normpath(str(saved_vmx))) == norm_vmx:
            return key, val
    for key, val in vms_cfg.items():
        if not isinstance(val, dict):
            continue
        if val.get("display_name") and val["display_name"].lower() == display_name.lower():
            return key, val
        if key.lower() == default_alias.lower():
            return key, val
    return None, {}


def resolve_ip_for_vm(
    vm: VMInfo,
    vmrun_path: Optional[str],
    provider: str,
    dhcp_map: Dict[str, str],
    arp_map: Dict[str, str],
    override_ip: Optional[str],
    wait_ip: bool = False,
) -> None:
    if override_ip and is_usable_ip(override_ip):
        vm.ip = override_ip
        vm.ip_source = "static"
        return

    if not vm.running:
        return

    # Tier 1: vmrun getGuestIPAddress
    if vmrun_path:
        args = ["getGuestIPAddress", vm.vmx_path]
        if wait_ip:
            args.append("-wait")
        try:
            res = run_vmrun(vmrun_path, provider, args, timeout=20.0 if wait_ip else 4.0)
            if res.returncode == 0:
                cand = res.stdout.strip().splitlines()[-1].strip() if res.stdout.strip() else ""
                if is_usable_ip(cand):
                    vm.ip = cand
                    vm.ip_source = "vmrun"
                    return
        except Exception:
            pass

    # Tier 2: VMware DHCP leases by MAC
    for mac in vm.macs:
        if mac in dhcp_map:
            vm.ip = dhcp_map[mac]
            vm.ip_source = "dhcp"
            return

    # Tier 3: OS ARP / neighbor cache by MAC
    for mac in vm.macs:
        if mac in arp_map:
            vm.ip = arp_map[mac]
            vm.ip_source = "arp"
            return


def discover_vms(
    cfg: Dict[str, Any],
    include_stopped: bool = False,
    probe_ssh: bool = True,
    wait_ip: bool = False,
) -> List[VMInfo]:
    vmrun_path = find_vmrun(cfg)
    provider = detect_provider(vmrun_path, cfg)

    running_vmxs = get_running_vmx_list(vmrun_path, provider)
    running_norm = {os.path.normcase(os.path.normpath(p)) for p in running_vmxs}

    all_vmxs: List[Tuple[str, bool]] = [(p, True) for p in running_vmxs]
    if include_stopped:
        for inv_p in discover_inventory_vmx(cfg):
            s = str(inv_p)
            if os.path.normcase(os.path.normpath(s)) not in running_norm:
                all_vmxs.append((s, False))

    dhcp_map = read_vmware_dhcp_leases()
    arp_map = read_arp_table()

    vms: List[VMInfo] = []
    used_aliases: Dict[str, int] = {}

    for vmx_str, is_running in all_vmxs:
        meta = parse_vmx(Path(vmx_str))
        base_alias = sanitize_alias(meta["display_name"])
        override_key, override = lookup_vm_override(cfg, vmx_str, meta["display_name"], base_alias)

        alias = sanitize_alias(override_key) if override_key else base_alias
        if alias in used_aliases:
            used_aliases[alias] += 1
            alias = f"{alias}-{used_aliases[alias]}"
        else:
            used_aliases[alias] = 1

        extra_aliases: List[str] = []
        if override_key and base_alias != alias and base_alias not in used_aliases:
            extra_aliases.append(base_alias)

        user = str(override.get("user") or cfg.get("default_user") or "")
        port = int(override.get("port") or cfg.get("default_port") or 22)
        id_file = str(override.get("identity_file") or cfg.get("identity_file") or default_key_path())

        vm = VMInfo(
            vmx_path=vmx_str,
            display_name=meta["display_name"],
            alias=alias,
            guest_os=meta["guest_os"],
            is_windows=meta["is_windows"],
            running=is_running,
            macs=meta["macs"],
            user=user,
            port=port,
            identity_file=id_file,
            extra_aliases=extra_aliases,
        )
        vms.append((vm, override.get("ip")))  # type: ignore

    # Resolve IPs and probe SSH concurrently
    timeout = float(cfg.get("ssh_timeout", 1.0))

    def _hydrate(item: Tuple[VMInfo, Optional[str]]) -> VMInfo:
        vm, static_ip = item
        resolve_ip_for_vm(vm, vmrun_path, provider, dhcp_map, arp_map, static_ip, wait_ip=wait_ip)
        if probe_ssh and vm.ip:
            vm.ssh_open = probe_tcp(vm.ip, vm.port, timeout=timeout)
        return vm

    hydrated: List[VMInfo] = []
    if vms:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, len(vms))) as pool:
            hydrated = list(pool.map(_hydrate, vms))
    return hydrated


# ---------------------------------------------------------------------------
# SSH Key & Config Management
# ---------------------------------------------------------------------------


def chmod_safe(path: Path, mode: int) -> None:
    if not IS_WINDOWS:
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def ensure_ssh_key(key_path: Path) -> Path:
    pub_path = Path(f"{key_path}.pub")
    if key_path.is_file() and pub_path.is_file():
        return key_path

    key_path.parent.mkdir(parents=True, exist_ok=True)
    chmod_safe(key_path.parent, 0o700)

    keygen = shutil.which("ssh-keygen")
    if not keygen:
        raise RuntimeError("ssh-keygen not found on PATH. Install OpenSSH Client first.")

    comment = f"vmssh@{socket.gethostname()}"
    res = subprocess.run(
        [keygen, "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"ssh-keygen failed: {res.stderr.strip() or res.stdout.strip()}")

    chmod_safe(key_path, 0o600)
    chmod_safe(pub_path, 0o644)
    log_ok(f"Generated dedicated SSH keypair: {key_path}")
    return key_path


def ensure_ssh_config_include() -> bool:
    """Safely ensure `Include config.d/*.conf` appears at the top of ~/.ssh/config."""
    sdir = ssh_dir()
    cdir = ssh_config_d_dir()
    sdir.mkdir(parents=True, exist_ok=True)
    cdir.mkdir(parents=True, exist_ok=True)
    chmod_safe(sdir, 0o700)
    chmod_safe(cdir, 0o700)

    cfg_path = ssh_config_path()
    include_line = "Include config.d/*.conf"

    existing = ""
    if cfg_path.is_file():
        existing = cfg_path.read_text(encoding="utf-8", errors="replace")
        # Check if an equivalent Include already exists before any Host/Match block
        for raw_line in existing.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            low = stripped.lower()
            if low.startswith("include ") and ("config.d/*.conf" in low or "config.d/*" in low or "vmssh.conf" in low):
                return False
            if low.startswith("host ") or low.startswith("match "):
                break

        # Backup before editing
        ts = time.strftime("%Y%m%d-%H%M%S")
        backup = cfg_path.with_name(f"config.vmssh.bak.{ts}")
        shutil.copy2(cfg_path, backup)
        chmod_safe(backup, 0o600)

    header = f"# Managed include added by vmssh\n{include_line}\n\n"
    new_content = header + existing.lstrip("\n") if existing else header
    tmp = cfg_path.with_suffix(".tmp")
    tmp.write_text(new_content, encoding="utf-8")
    chmod_safe(tmp, 0o600)
    os.replace(tmp, cfg_path)
    return True


def _format_ssh_path(p: str) -> str:
    if IS_WINDOWS:
        # OpenSSH on Windows handles forward slashes cleanly without quoting issues
        p = p.replace("\\", "/")
    if " " in p:
        return f'"{p}"'
    return p


def sync_ssh_config(vms: Sequence[VMInfo], cfg: Dict[str, Any], quiet: bool = False) -> Path:
    """Regenerate ~/.ssh/config.d/vmssh.conf from discovered VMs."""
    ensure_ssh_config_include()
    managed = ssh_managed_conf_path()
    kh_path = _format_ssh_path(str(ssh_known_hosts_path()))
    strict_mode = str(cfg.get("strict_host_key_checking") or "accept-new")
    use_cm = bool(cfg.get("control_master", True)) and not IS_WINDOWS

    lines: List[str] = [
        "# =============================================================================",
        "#  Auto-generated by vmssh — DO NOT EDIT BY HAND (rebuilt on `vmssh sync`)",
        f"#  Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "# =============================================================================",
        "",
    ]

    synced_count = 0
    for vm in vms:
        if not vm.ip:
            continue
        synced_count += 1
        host_patterns = " ".join([vm.alias] + vm.extra_aliases)
        lines.append(f"# VM: {vm.display_name} ({vm.guest_os}) [ip via {vm.ip_source}]")
        lines.append(f"Host {host_patterns}")
        lines.append(f"    HostName {vm.ip}")
        if vm.user:
            lines.append(f"    User {vm.user}")
        if vm.port != 22:
            lines.append(f"    Port {vm.port}")
        if vm.identity_file and Path(vm.identity_file).expanduser().is_file():
            lines.append(f"    IdentityFile {_format_ssh_path(str(Path(vm.identity_file).expanduser()))}")
            lines.append("    IdentitiesOnly no")
        lines.append(f"    StrictHostKeyChecking {strict_mode}")
        lines.append(f"    UserKnownHostsFile {kh_path}")
        lines.append("    ServerAliveInterval 30")
        lines.append("    ServerAliveCountMax 3")
        if use_cm:
            # %C expands to a 40-char hash of %l%h%p%r, staying well under macOS's 104-byte Unix socket limit
            lines.append("    ControlMaster auto")
            lines.append("    ControlPath /tmp/vmssh-%C")
            lines.append("    ControlPersist 5m")
        lines.append("")

    if synced_count == 0:
        lines.append("# No running VMware VMs with resolved IPs found during last sync.")
        lines.append("")

    tmp = managed.with_suffix(".conf.tmp")
    tmp.write_text("\n".join(lines), encoding="utf-8")
    chmod_safe(tmp, 0o600)
    os.replace(tmp, managed)

    if not quiet:
        log_ok(f"Synced {synced_count} VM alias(es) to {managed}")
    return managed


# ---------------------------------------------------------------------------
# Target Resolution & Interactive Picker
# ---------------------------------------------------------------------------


def format_status(vm: VMInfo) -> str:
    if not vm.running:
        return c_dim("STOPPED")
    if not vm.ip:
        return c_yellow("NO IP")
    if vm.ssh_open is True:
        return c_green("SSH OK")
    if vm.ssh_open is False:
        return c_red("SSH CLOSED")
    return c_cyan("RUNNING")


def print_vm_table(vms: Sequence[VMInfo]) -> None:
    if not vms:
        log_warn("No VMware VMs found. Start a VM in VMware or run `vmssh ls --all`.")
        return

    headers = ["#", "ALIAS", "IP", "STATUS", "OS", "USER", "DISPLAY NAME"]
    rows: List[List[str]] = []
    for idx, vm in enumerate(vms, 1):
        rows.append([
            str(idx),
            vm.alias,
            vm.ip or "-",
            format_status(vm),
            "Windows" if vm.is_windows else vm.guest_os[:14],
            vm.user or "-",
            vm.display_name,
        ])

    # Compute visible widths (strip ANSI for alignment)
    ansi_re = re.compile(r"\033\[[0-9;]*m")

    def vis_len(s: str) -> int:
        return len(ansi_re.sub("", s))

    widths = [len(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], vis_len(cell))

    def fmt_row(cols: Sequence[str], bold: bool = False) -> str:
        parts = []
        for i, cell in enumerate(cols):
            pad = widths[i] - vis_len(cell)
            txt = c_bold(cell) if bold else cell
            parts.append(txt + (" " * pad))
        return "  ".join(parts)

    print(fmt_row(headers, bold=True))
    print(c_dim("  ".join("-" * w for w in widths)))
    for r in rows:
        print(fmt_row(r))


def pick_vm_interactive(vms: Sequence[VMInfo], prompt: str = "Select a VM to connect") -> Optional[VMInfo]:
    if not vms:
        log_warn("No running VMware VMs found.")
        return None
    if len(vms) == 1 and not sys.stdin.isatty():
        return vms[0]

    # Prefer fzf if available and interactive
    fzf = shutil.which("fzf")
    if fzf and sys.stdin.isatty() and sys.stdout.isatty():
        lines = []
        for idx, vm in enumerate(vms, 1):
            status = "SSH OK" if vm.ssh_open else ("SSH CLOSED" if vm.ip else ("STOPPED" if not vm.running else "NO IP"))
            lines.append(f"{idx}\t{vm.alias}\t{vm.ip or '-'}\t{status}\t{vm.display_name}")
        try:
            proc = subprocess.run(
                [fzf, "--height=40%", "--reverse", "--border", f"--prompt={prompt} > ", "--with-nth=2.."],
                input="\n".join(lines),
                stdout=subprocess.PIPE,
                text=True,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                chosen_idx = int(proc.stdout.strip().split("\t", 1)[0]) - 1
                return vms[chosen_idx]
            return None
        except Exception:
            pass

    # Built-in numbered picker
    print()
    print_vm_table(vms)
    print()
    if not sys.stdin.isatty():
        return None
    while True:
        try:
            choice = input(f"{prompt} [1-{len(vms)}, alias, or q]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if not choice or choice.lower() in ("q", "quit", "exit"):
            return None
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(vms):
                return vms[idx]
        matches = match_vms(vms, choice)
        if len(matches) == 1:
            return matches[0]
        print(c_yellow("Invalid selection. Enter a number from the list, an alias, or 'q'."))


def match_vms(vms: Sequence[VMInfo], query: str) -> List[VMInfo]:
    q = query.strip()
    if q.isdigit():
        idx = int(q) - 1
        if 0 <= idx < len(vms):
            return [vms[idx]]
    ql = q.lower()
    # 1. Exact alias or extra alias match
    exact = [v for v in vms if v.alias.lower() == ql or ql in [a.lower() for a in v.extra_aliases]]
    if exact:
        return exact
    # 2. Exact display name match
    disp = [v for v in vms if v.display_name.lower() == ql]
    if disp:
        return disp
    # 3. Prefix match on alias
    pref = [v for v in vms if v.alias.lower().startswith(ql)]
    if pref:
        return pref
    # 4. Substring match on alias or display name
    return [v for v in vms if ql in v.alias.lower() or ql in v.display_name.lower()]


def resolve_single_vm(vms: Sequence[VMInfo], query: Optional[str]) -> Optional[VMInfo]:
    if not query:
        return pick_vm_interactive(vms)
    matches = match_vms(vms, query)
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        log_info(f"Multiple VMs match '{query}':")
        return pick_vm_interactive(matches, prompt=f"Disambiguate '{query}'")
    log_fail(f"No VM matching '{query}'. Run `vmssh ls` to see available VMs.")
    return None


def resolve_target_list(vms: Sequence[VMInfo], target_spec: str) -> List[VMInfo]:
    if target_spec.lower() == "all":
        return [v for v in vms if v.running and v.ip]
    selected: List[VMInfo] = []
    seen: set = set()
    for part in target_spec.split(","):
        part = part.strip()
        if not part:
            continue
        m = match_vms(vms, part)
        if not m:
            log_warn(f"No VM matched '{part}'")
            continue
        if len(m) > 1:
            log_warn(f"Ambiguous target '{part}' matched {[x.alias for x in m]}; picking all matches")
        for vm in m:
            if vm.alias not in seen:
                seen.add(vm.alias)
                selected.append(vm)
    return selected


# ---------------------------------------------------------------------------
# Clipboard & Guest Bootstrap Scripts
# ---------------------------------------------------------------------------


def copy_to_clipboard(text: str) -> bool:
    cmds: List[List[str]] = []
    if IS_MACOS:
        cmds.append(["pbcopy"])
    elif IS_WINDOWS:
        cmds.append(["clip"])
    else:
        if shutil.which("wl-copy"):
            cmds.append(["wl-copy"])
        if shutil.which("xclip"):
            cmds.append(["xclip", "-selection", "clipboard"])
        if shutil.which("xsel"):
            cmds.append(["xsel", "--clipboard", "--input"])
    for cmd in cmds:
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text, text=True, check=True, timeout=3.0)
                return True
            except Exception:
                pass
    return False


def build_linux_bootstrap_script(pubkey: str, sudo_pass: Optional[str] = None) -> str:
    pub_b64 = base64.b64encode(pubkey.strip().encode("utf-8")).decode("ascii")
    # Builds an idempotent bash script that installs sshd, opens firewall, and adds the key.
    sudo_prefix = 'run_root() { "$@"; }'
    if sudo_pass is not None:
        pass_b64 = base64.b64encode(sudo_pass.encode("utf-8")).decode("ascii")
        sudo_prefix = (
            'run_root() {\n'
            '  if [ "$(id -u)" -eq 0 ]; then "$@"; else\n'
            f'    printf "%s\\n" "$(printf %s "{pass_b64}" | base64 -d)" | sudo -S -p "" "$@"\n'
            '  fi\n'
            '}'
        )
    else:
        sudo_prefix = (
            'run_root() {\n'
            '  if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi\n'
            '}'
        )

    return f"""set -e
{sudo_prefix}
if ! command -v sshd >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    run_root apt-get update -qq && run_root DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server
  elif command -v dnf >/dev/null 2>&1; then
    run_root dnf install -y -q openssh-server
  elif command -v yum >/dev/null 2>&1; then
    run_root yum install -y -q openssh-server
  elif command -v pacman >/dev/null 2>&1; then
    run_root pacman -Sy --noconfirm openssh
  fi
fi
if command -v systemctl >/dev/null 2>&1; then
  run_root systemctl enable --now ssh 2>/dev/null || run_root systemctl enable --now sshd 2>/dev/null || true
elif command -v service >/dev/null 2>&1; then
  run_root service ssh start 2>/dev/null || run_root service sshd start 2>/dev/null || true
fi
if command -v ufw >/dev/null 2>&1 && run_root ufw status 2>/dev/null | grep -qi "status: active"; then
  run_root ufw allow 22/tcp >/dev/null 2>&1 || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && run_root firewall-cmd --state >/dev/null 2>&1; then
  run_root firewall-cmd --permanent --add-service=ssh >/dev/null 2>&1 || true
  run_root firewall-cmd --reload >/dev/null 2>&1 || true
fi
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
PUBKEY="$(printf %s "{pub_b64}" | base64 -d)"
touch "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
grep -qxF "$PUBKEY" "$HOME/.ssh/authorized_keys" || printf '%s\\n' "$PUBKEY" >> "$HOME/.ssh/authorized_keys"
echo "VMSSH_BOOTSTRAP_OK"
"""


def build_windows_bootstrap_ps(pubkey: str) -> str:
    pub_b64 = base64.b64encode(pubkey.strip().encode("utf-8")).decode("ascii")
    return f"""$ErrorActionPreference = 'SilentlyContinue'
$cap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*' | Select-Object -First 1
if ($cap -and $cap.State -ne 'Installed') {{
    Add-WindowsCapability -Online -Name $cap.Name | Out-Null
}}
Set-Service -Name sshd -StartupType Automatic
Start-Service sshd
if (-not (Get-NetFirewallRule -Name 'vmssh-OpenSSH-In-TCP' -ErrorAction SilentlyContinue)) {{
    New-NetFirewallRule -Name 'vmssh-OpenSSH-In-TCP' -DisplayName 'OpenSSH Server (vmssh)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
}}
$pub = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{pub_b64}'))
$userSsh = Join-Path $env:USERPROFILE '.ssh'
New-Item -ItemType Directory -Force -Path $userSsh | Out-Null
$userAk = Join-Path $userSsh 'authorized_keys'
if (-not (Test-Path $userAk) -or -not ((Get-Content $userAk -ErrorAction SilentlyContinue) -contains $pub)) {{
    Add-Content -Path $userAk -Value $pub -Encoding ascii
}}
$adminAk = 'C:\\ProgramData\\ssh\\administrators_authorized_keys'
if (Test-Path 'C:\\ProgramData\\ssh') {{
    if (-not (Test-Path $adminAk) -or -not ((Get-Content $adminAk -ErrorAction SilentlyContinue) -contains $pub)) {{
        Add-Content -Path $adminAk -Value $pub -Encoding ascii
    }}
    & icacls.exe $adminAk /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
}}
Write-Output 'VMSSH_BOOTSTRAP_OK'
"""


def build_oneliner(pubkey: str, is_windows: bool) -> str:
    if is_windows:
        ps = build_windows_bootstrap_ps(pubkey)
        encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
        return f"powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}"
    script = build_linux_bootstrap_script(pubkey, sudo_pass=None)
    encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return f"echo '{encoded}' | base64 -d | bash"


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------


def cmd_init(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    key_path = Path(args.key or cfg.get("identity_file") or default_key_path()).expanduser()
    ensure_ssh_key(key_path)
    added = ensure_ssh_config_include()
    if added:
        log_ok(f"Added `Include config.d/*.conf` to {ssh_config_path()}")
    else:
        log_ok(f"{ssh_config_path()} already includes config.d/*.conf")

    cfg["identity_file"] = str(key_path)
    if args.user:
        cfg["default_user"] = args.user
    save_config(cfg)
    log_ok(f"Saved vmssh config to {vmssh_config_path()}")

    vmrun = find_vmrun(cfg)
    if vmrun:
        prov = detect_provider(vmrun, cfg)
        log_ok(f"Detected vmrun: {vmrun} (provider: {prov})")
        vms = discover_vms(cfg, include_stopped=False, probe_ssh=True)
        sync_ssh_config(vms, cfg)
        if vms:
            print()
            print_vm_table(vms)
    else:
        log_warn("vmrun was not auto-detected. Install VMware Fusion/Workstation or set VMSSH_VMRUN.")
    return 0


def cmd_list(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    vms = discover_vms(cfg, include_stopped=args.all, probe_ssh=not args.no_probe)
    if args.sync:
        sync_ssh_config(vms, cfg, quiet=args.json)
    if args.json:
        out = [
            {
                "alias": v.alias,
                "extra_aliases": v.extra_aliases,
                "display_name": v.display_name,
                "vmx_path": v.vmx_path,
                "guest_os": v.guest_os,
                "is_windows": v.is_windows,
                "running": v.running,
                "ip": v.ip,
                "ip_source": v.ip_source,
                "user": v.user,
                "port": v.port,
                "ssh_open": v.ssh_open,
                "macs": v.macs,
            }
            for v in vms
        ]
        print(json.dumps(out, indent=2))
        return 0
    print_vm_table(vms)
    return 0


def cmd_sync(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    vms = discover_vms(cfg, include_stopped=False, probe_ssh=not args.no_probe, wait_ip=args.wait)
    sync_ssh_config(vms, cfg)
    if not args.quiet:
        print_vm_table(vms)
    return 0


def _build_ssh_base_cmd(vm: VMInfo, cfg: Dict[str, Any], user_override: Optional[str] = None) -> List[str]:
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        raise RuntimeError("`ssh` client not found on PATH.")
    cmd = [ssh_bin]
    managed = ssh_managed_conf_path()
    # Pass explicit options so `vmssh` works even if the user hasn't synced ~/.ssh/config yet
    cmd.extend(["-o", f"StrictHostKeyChecking={cfg.get('strict_host_key_checking', 'accept-new')}"])
    cmd.extend(["-o", f"UserKnownHostsFile={ssh_known_hosts_path()}"])
    cmd.extend(["-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3"])
    if vm.identity_file and Path(vm.identity_file).expanduser().is_file():
        cmd.extend(["-i", str(Path(vm.identity_file).expanduser())])
    if vm.port != 22:
        cmd.extend(["-p", str(vm.port)])
    user = user_override or vm.user
    target = f"{user}@{vm.ip}" if user else str(vm.ip)
    cmd.append(target)
    return cmd


def cmd_connect(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    vms = discover_vms(cfg, include_stopped=False, probe_ssh=True)
    if vms:
        sync_ssh_config(vms, cfg, quiet=True)
    vm = resolve_single_vm(vms, args.target)
    if not vm:
        return 1
    if not vm.ip:
        log_fail(f"VM '{vm.alias}' has no resolved IP yet. Is it booted / has network?")
        return 1
    if vm.ssh_open is False:
        log_warn(f"Port {vm.port} on {vm.alias} ({vm.ip}) appears closed.")
        log_info(f"Tip: run `vmssh bootstrap {vm.alias}` to install/enable SSH & push your key.")

    user = args.user or vm.user
    if not user and sys.stdin.isatty():
        default_u = getpass.getuser()
        entered = input(f"SSH username for {vm.alias} [{default_u}]: ").strip()
        user = entered or default_u
        # Offer to remember it automatically if VM has no saved user
        if user:
            _save_vm_override(cfg, vm, user=user)
            vm.user = user
            sync_ssh_config(vms, cfg, quiet=True)

    cmd = _build_ssh_base_cmd(vm, cfg, user_override=user)
    if args.ssh_args:
        extra = list(args.ssh_args)
        if extra and extra[0] == "--":
            extra = extra[1:]
        cmd.extend(extra)

    log_info(f"Connecting to {c_bold(vm.alias)} ({user + '@' if user else ''}{vm.ip}:{vm.port}) ...")
    return subprocess.call(cmd)


def cmd_exec(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    command_parts = list(args.command)
    if command_parts and command_parts[0] == "--":
        command_parts = command_parts[1:]
    if not command_parts:
        log_fail("Provide a command to run, e.g.: vmssh exec all -- uname -a")
        return 2
    remote_cmd = " ".join(command_parts) if len(command_parts) > 1 else command_parts[0]

    vms = discover_vms(cfg, include_stopped=False, probe_ssh=True)
    targets = resolve_target_list(vms, args.target)
    if not targets:
        log_fail(f"No reachable running VMs matched '{args.target}'.")
        return 1

    def _run_one(vm: VMInfo) -> Tuple[VMInfo, int, str, str]:
        if not vm.ip:
            return vm, 1, "", "No IP resolved"
        cmd = _build_ssh_base_cmd(vm, cfg, user_override=args.user)
        cmd.extend(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", remote_cmd])
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=args.timeout)
            return vm, res.returncode, res.stdout, res.stderr
        except subprocess.TimeoutExpired:
            return vm, 124, "", f"Timed out after {args.timeout}s"
        except Exception as exc:
            return vm, 1, "", str(exc)

    results: List[Tuple[VMInfo, int, str, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        results = list(pool.map(_run_one, targets))

    failures = 0
    for vm, rc, out, err in results:
        badge = c_green("OK") if rc == 0 else c_red(f"EXIT {rc}")
        print(f"\n{c_bold('=== ' + vm.alias)} ({vm.ip}) [{badge}{c_bold('] ===')}")
        if out:
            print(out.rstrip("\n"))
        if err:
            print(c_red(err.rstrip("\n")), file=sys.stderr)
        if rc != 0:
            failures += 1

    return 1 if failures else 0


def _scp_base(vm: VMInfo, cfg: Dict[str, Any], user_override: Optional[str] = None, recursive: bool = False) -> Tuple[List[str], str]:
    scp_bin = shutil.which("scp")
    if not scp_bin:
        raise RuntimeError("`scp` not found on PATH.")
    cmd = [
        scp_bin,
        "-o", f"StrictHostKeyChecking={cfg.get('strict_host_key_checking', 'accept-new')}",
        "-o", f"UserKnownHostsFile={ssh_known_hosts_path()}",
    ]
    if recursive:
        cmd.append("-r")
    if vm.identity_file and Path(vm.identity_file).expanduser().is_file():
        cmd.extend(["-i", str(Path(vm.identity_file).expanduser())])
    if vm.port != 22:
        cmd.extend(["-P", str(vm.port)])
    user = user_override or vm.user
    host_prefix = f"{user}@{vm.ip}" if user else str(vm.ip)
    return cmd, host_prefix


def cmd_push(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    src = Path(args.src).expanduser()
    if not src.exists():
        log_fail(f"Local path not found: {src}")
        return 1

    vms = discover_vms(cfg, include_stopped=False, probe_ssh=True)
    targets = resolve_target_list(vms, args.target)
    if not targets:
        log_fail(f"No reachable running VMs matched '{args.target}'.")
        return 1

    recursive = src.is_dir()

    def _push_one(vm: VMInfo) -> Tuple[VMInfo, int, str]:
        if not vm.ip:
            return vm, 1, "No IP resolved"
        cmd, host_prefix = _scp_base(vm, cfg, user_override=args.user, recursive=recursive)
        remote_dir = args.dest or ("." if vm.is_windows else "~")
        cmd.extend([str(src), f"{host_prefix}:{remote_dir}"])
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return vm, res.returncode, res.stderr.strip() or res.stdout.strip()

    failures = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        for vm, rc, msg in pool.map(_push_one, targets):
            if rc == 0:
                log_ok(f"Pushed {src.name} -> {vm.alias} ({vm.ip}):{args.dest or ('~' if not vm.is_windows else '.')}")
            else:
                log_fail(f"Push to {vm.alias} failed: {msg}")
                failures += 1
    return 1 if failures else 0


def cmd_pull(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    if ":" not in args.remote:
        log_fail("Remote spec must be <alias>:<remote-path>, e.g. `vmssh pull ub22:/var/log/syslog ./`")
        return 2
    alias_q, remote_path = args.remote.split(":", 1)
    vms = discover_vms(cfg, include_stopped=False, probe_ssh=True)
    vm = resolve_single_vm(vms, alias_q)
    if not vm or not vm.ip:
        return 1
    cmd, host_prefix = _scp_base(vm, cfg, user_override=args.user, recursive=args.recursive)
    cmd.extend([f"{host_prefix}:{remote_path}", args.dest])
    log_info(f"Pulling {vm.alias}:{remote_path} -> {args.dest} ...")
    return subprocess.call(cmd)


def _save_vm_override(
    cfg: Dict[str, Any],
    vm: VMInfo,
    new_alias: Optional[str] = None,
    user: Optional[str] = None,
    port: Optional[int] = None,
    ip: Optional[str] = None,
) -> None:
    vms_cfg = cfg.setdefault("vms", {})
    old_key, existing = lookup_vm_override(cfg, vm.vmx_path, vm.display_name, vm.alias)
    entry = dict(existing) if isinstance(existing, dict) else {}
    entry["vmx"] = vm.vmx_path
    entry["display_name"] = vm.display_name
    if user is not None:
        entry["user"] = user
    if port is not None:
        entry["port"] = port
    if ip is not None:
        entry["ip"] = ip

    target_key = sanitize_alias(new_alias) if new_alias else (old_key or vm.alias)
    if old_key and old_key != target_key and old_key in vms_cfg:
        del vms_cfg[old_key]
    vms_cfg[target_key] = entry
    save_config(cfg)


def cmd_alias(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    vms = discover_vms(cfg, include_stopped=True, probe_ssh=False)
    vm = resolve_single_vm(vms, args.vm)
    if not vm:
        return 1
    _save_vm_override(
        cfg,
        vm,
        new_alias=args.name,
        user=args.user,
        port=args.port,
        ip=args.ip,
    )
    new_key = sanitize_alias(args.name)
    log_ok(f"Pinned VM '{vm.display_name}' as alias '{new_key}'"
           + (f" (user={args.user})" if args.user else "")
           + (f" (port={args.port})" if args.port else "")
           + (f" (ip={args.ip})" if args.ip else ""))
    # Re-sync running VMs immediately
    running = discover_vms(cfg, include_stopped=False, probe_ssh=False)
    sync_ssh_config(running, cfg)
    return 0


def cmd_bootstrap(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    key_path = ensure_ssh_key(Path(args.key or cfg.get("identity_file") or default_key_path()).expanduser())
    pubkey = Path(f"{key_path}.pub").read_text(encoding="utf-8").strip()

    vms = discover_vms(cfg, include_stopped=False, probe_ssh=True)
    vm = resolve_single_vm(vms, args.target)
    if not vm:
        return 1

    mode = args.mode
    if mode == "auto":
        if vm.ssh_open:
            mode = "ssh"
        elif find_vmrun(cfg):
            mode = "vmrun"
        else:
            mode = "oneliner"

    if mode == "oneliner":
        is_win = args.windows or (vm.is_windows and not args.linux)
        oneliner = build_oneliner(pubkey, is_windows=is_win)
        copied = copy_to_clipboard(oneliner)
        log_ok(f"Generated {'Windows PowerShell' if is_win else 'Linux Bash'} bootstrap command for '{vm.alias}':")
        print()
        print(oneliner)
        print()
        if copied:
            log_info("Copied to your clipboard! Paste it into the VM terminal once, then run `vmssh sync`.")
        else:
            log_info("Paste the command above into the VM terminal once, then run `vmssh sync`.")
        return 0

    if mode == "ssh":
        if not vm.ip:
            log_fail(f"VM '{vm.alias}' has no IP resolved. Use `--mode vmrun` or `--mode oneliner`.")
            return 1
        user = args.user or vm.user or input(f"Guest username for {vm.alias}: ").strip()
        if not user:
            log_fail("Username is required.")
            return 1
        is_win = args.windows or (vm.is_windows and not args.linux)
        ssh_cmd = _build_ssh_base_cmd(vm, cfg, user_override=user)
        if is_win:
            ps = build_windows_bootstrap_ps(pubkey)
            encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
            ssh_cmd.append(f"powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}")
        else:
            pub_b64 = base64.b64encode(pubkey.encode("utf-8")).decode("ascii")
            ssh_cmd.append(
                f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
                f"PUB=$(printf %s '{pub_b64}' | base64 -d) && "
                f"touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "
                f"(grep -qxF \"$PUB\" ~/.ssh/authorized_keys || printf '%s\\n' \"$PUB\" >> ~/.ssh/authorized_keys) && "
                f"echo VMSSH_BOOTSTRAP_OK"
            )
        log_info(f"Installing your vmssh public key on {vm.alias} ({user}@{vm.ip}) via SSH ...")
        rc = subprocess.call(ssh_cmd)
        if rc == 0:
            _save_vm_override(cfg, vm, user=user)
            vm.user = user
            sync_ssh_config(vms, cfg)
            log_ok(f"Bootstrapped '{vm.alias}'! You can now run: ssh {vm.alias}")
        return rc

    # mode == "vmrun"
    vmrun_path = find_vmrun(cfg)
    if not vmrun_path:
        log_fail("vmrun not found. Use `--mode oneliner` instead.")
        return 1
    provider = detect_provider(vmrun_path, cfg)

    guest_user = args.user or vm.user or input(f"Guest username inside '{vm.alias}': ").strip()
    if not guest_user:
        log_fail("Guest username is required for vmrun bootstrap.")
        return 1
    guest_pass = getpass.getpass(f"Guest password for {guest_user}@{vm.alias} (hidden, not saved): ")

    is_win = args.windows or (vm.is_windows and not args.linux)
    log_info(f"Bootstrapping SSH inside '{vm.alias}' via vmrun (this may install OpenSSH Server) ...")

    if is_win:
        ps = build_windows_bootstrap_ps(pubkey)
        encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
        res = run_vmrun(
            vmrun_path,
            provider,
            [
                "runProgramInGuest",
                vm.vmx_path,
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
            ],
            timeout=120.0,
            guest_user=guest_user,
            guest_pass=guest_pass,
        )
    else:
        script = build_linux_bootstrap_script(pubkey, sudo_pass=guest_pass)
        encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
        res = run_vmrun(
            vmrun_path,
            provider,
            [
                "runProgramInGuest",
                vm.vmx_path,
                "/bin/bash",
                "-c",
                f"printf %s '{encoded}' | base64 -d | bash",
            ],
            timeout=120.0,
            guest_user=guest_user,
            guest_pass=guest_pass,
        )

    if res.returncode != 0:
        log_fail(f"vmrun bootstrap failed (exit {res.returncode}): {(res.stderr or res.stdout).strip()}")
        log_info(f"Fallback: run `vmssh bootstrap {vm.alias} --mode oneliner` and paste it into the VM console.")
        return 1

    _save_vm_override(cfg, vm, user=guest_user)
    refreshed = discover_vms(cfg, include_stopped=False, probe_ssh=True, wait_ip=True)
    sync_ssh_config(refreshed, cfg)
    log_ok(f"Bootstrapped '{vm.alias}'! You can now run: ssh {vm.alias}  (or `vmssh {vm.alias}`)")
    return 0


def cmd_power(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    vmrun_path = find_vmrun(cfg)
    if not vmrun_path:
        log_fail("vmrun not found.")
        return 1
    provider = detect_provider(vmrun_path, cfg)

    vms = discover_vms(cfg, include_stopped=True, probe_ssh=False)
    vm = resolve_single_vm(vms, args.target)
    if not vm:
        return 1

    action = args.action
    vargs: List[str]
    if action == "start":
        vargs = ["start", vm.vmx_path, "nogui" if args.nogui else "gui"]
    elif action == "stop":
        vargs = ["stop", vm.vmx_path, "hard" if args.hard else "soft"]
    elif action == "suspend":
        vargs = ["suspend", vm.vmx_path]
    elif action == "reset":
        vargs = ["reset", vm.vmx_path, "hard" if args.hard else "soft"]
    elif action == "snapshot":
        snap_name = args.snapshot_name or f"vmssh-{time.strftime('%Y%m%d-%H%M%S')}"
        vargs = ["snapshot", vm.vmx_path, snap_name]
    elif action == "revert":
        if not args.snapshot_name:
            # List snapshots first
            ls_res = run_vmrun(vmrun_path, provider, ["listSnapshots", vm.vmx_path], timeout=15.0)
            print(ls_res.stdout)
            log_fail("Specify a snapshot name to revert to: vmssh power <vm> revert <snapshot-name>")
            return 2
        vargs = ["revertToSnapshot", vm.vmx_path, args.snapshot_name]
    elif action == "snapshots":
        vargs = ["listSnapshots", vm.vmx_path]
    else:
        log_fail(f"Unknown power action: {action}")
        return 2

    log_info(f"Running vmrun {' '.join(vargs)} ...")
    res = run_vmrun(vmrun_path, provider, vargs, timeout=60.0)
    if res.stdout.strip():
        print(res.stdout.strip())
    if res.returncode != 0:
        log_fail(res.stderr.strip() or f"vmrun exited {res.returncode}")
        return res.returncode

    log_ok(f"Action '{action}' completed for '{vm.alias}'.")
    if action in ("start", "revert"):
        time.sleep(1.0)
        refreshed = discover_vms(cfg, include_stopped=False, probe_ssh=False)
        sync_ssh_config(refreshed, cfg)
    return 0


def cmd_forget(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    kh = ssh_known_hosts_path()
    if not kh.is_file():
        log_info(f"No {kh} file exists yet.")
        return 0
    if args.target.lower() == "all":
        kh.unlink()
        log_ok(f"Cleared {kh}")
        return 0
    vms = discover_vms(cfg, include_stopped=True, probe_ssh=False)
    matches = match_vms(vms, args.target)
    vm = matches[0] if len(matches) == 1 else None

    hosts_to_remove: List[str] = []
    if vm and vm.ip:
        hosts_to_remove.append(vm.ip)
        if vm.port != 22:
            hosts_to_remove.append(f"[{vm.ip}]:{vm.port}")
        hosts_to_remove.append(vm.alias)
        # Also close any cached ControlMaster socket on POSIX
        if not IS_WINDOWS and shutil.which("ssh"):
            cm_cmd = _build_ssh_base_cmd(vm, cfg)
            cm_cmd[1:1] = ["-o", "ControlPath=/tmp/vmssh-%C", "-O", "exit"]
            subprocess.run(cm_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        hosts_to_remove.append(args.target)

    keygen = shutil.which("ssh-keygen")
    if keygen:
        for h in hosts_to_remove:
            subprocess.run([keygen, "-f", str(kh), "-R", str(h)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log_ok(f"Removed cached host key for {', '.join(hosts_to_remove)} from {kh}")
        return 0
    log_warn("ssh-keygen not found; delete entry manually from " + str(kh))
    return 1


def cmd_doctor(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    print(c_bold(f"vmssh v{VERSION} — environment check"))
    print(f"  Host OS        : {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"  Python         : {platform.python_version()}")

    vmrun = find_vmrun(cfg)
    if vmrun:
        log_ok(f"vmrun found: {vmrun} (provider: {detect_provider(vmrun, cfg)})")
    else:
        log_fail("vmrun NOT found (install VMware Fusion/Workstation or set VMSSH_VMRUN)")

    ssh_bin = shutil.which("ssh")
    if ssh_bin:
        log_ok(f"ssh client: {ssh_bin}")
    else:
        log_fail("ssh client NOT found on PATH")

    key_p = Path(cfg.get("identity_file") or default_key_path()).expanduser()
    if key_p.is_file():
        log_ok(f"vmssh SSH keypair ready: {key_p}")
    else:
        log_warn(f"vmssh SSH keypair not generated yet (run `vmssh init`): {key_p}")

    if ssh_config_path().is_file() and "config.d" in ssh_config_path().read_text(encoding="utf-8", errors="replace"):
        log_ok(f"SSH config include active: {ssh_config_path()}")
    else:
        log_warn(f"{ssh_config_path()} does not yet include config.d/*.conf (run `vmssh init`)")

    dhcp = read_vmware_dhcp_leases()
    arp = read_arp_table()
    log_info(f"Fallback resolvers: {len(dhcp)} VMware DHCP lease(s), {len(arp)} ARP neighbor(s)")

    vms = discover_vms(cfg, include_stopped=True, probe_ssh=True)
    running = [v for v in vms if v.running]
    log_info(f"Discovered {len(running)} running VM(s), {len(vms) - len(running)} stopped VM(s)")
    if vms:
        print()
        print_vm_table(vms)
    return 0


# ---------------------------------------------------------------------------
# CLI Argument Parser
# ---------------------------------------------------------------------------


KNOWN_SUBCOMMANDS = {
    "init", "ls", "list", "sync", "ssh", "connect", "exec", "run",
    "push", "pull", "cp", "alias", "bootstrap", "power", "forget", "doctor",
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vmssh",
        description="Effortless SSH framework for local VMware Fusion / Workstation / Player VMs.",
        epilog=(
            "Shortcuts:\n"
            "  vmssh                     Interactive picker for running VMs\n"
            "  vmssh <alias>             Sync & SSH directly into <alias> (supports fuzzy match)\n"
            "  vmssh bootstrap <alias>   Install SSH + push key into a fresh VM\n"
            "  vmssh exec all -- <cmd>   Run a command on all running VMs in parallel\n"
            "  vmssh push linux.sh all   Copy a file to all running VMs\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"vmssh {VERSION}")
    p.add_argument("--provider", choices=["auto", "fusion", "ws", "player"], help="Override VMware vmrun provider")
    sub = p.add_subparsers(dest="subcommand")

    # init
    sp = sub.add_parser("init", help="One-time setup: generate keypair, wire ~/.ssh/config, sync VMs")
    sp.add_argument("--user", help="Default SSH username for VMs")
    sp.add_argument("--key", help="Custom SSH private key path")

    # ls / list
    sp = sub.add_parser("ls", aliases=["list"], help="List discovered VMware VMs with IP and SSH status")
    sp.add_argument("-a", "--all", action="store_true", help="Include stopped VMs from VMware inventory")
    sp.add_argument("--sync", action="store_true", help="Also refresh ~/.ssh/config.d/vmssh.conf")
    sp.add_argument("--no-probe", action="store_true", help="Skip live TCP SSH port probes")
    sp.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    # sync
    sp = sub.add_parser("sync", help="Auto-discover running VMs and regenerate ~/.ssh/config.d/vmssh.conf")
    sp.add_argument("--wait", action="store_true", help="Wait for VMware Tools to report guest IPs")
    sp.add_argument("--no-probe", action="store_true", help="Skip SSH port probes")
    sp.add_argument("-q", "--quiet", action="store_true", help="Only print summary")

    # connect / ssh
    sp = sub.add_parser("ssh", aliases=["connect"], help="Connect to a VM by alias, fuzzy name, or index")
    sp.add_argument("target", nargs="?", help="VM alias, partial name, or number (omit for picker)")
    sp.add_argument("-u", "--user", help="Override SSH username")
    sp.add_argument("ssh_args", nargs=argparse.REMAINDER, help="Extra arguments passed to ssh")

    # exec / run
    sp = sub.add_parser("exec", aliases=["run"], help="Run a command on one, comma-separated, or `all` VMs")
    sp.add_argument("target", help="VM alias, comma-separated aliases, or `all`")
    sp.add_argument("-u", "--user", help="Override SSH username")
    sp.add_argument("--timeout", type=float, default=60.0, help="Per-VM command timeout in seconds")
    sp.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute (prefix with --)")

    # push
    sp = sub.add_parser("push", aliases=["cp"], help="Copy a local file/folder to one or `all` VMs")
    sp.add_argument("src", help="Local file or directory")
    sp.add_argument("target", help="VM alias, comma-separated aliases, or `all`")
    sp.add_argument("dest", nargs="?", default="", help="Remote destination path (default: ~)")
    sp.add_argument("-u", "--user", help="Override SSH username")

    # pull
    sp = sub.add_parser("pull", help="Copy a file/folder from a VM (`<alias>:<path>`) to local dir")
    sp.add_argument("remote", help="Remote source as <alias>:<path>")
    sp.add_argument("dest", nargs="?", default=".", help="Local destination (default: .)")
    sp.add_argument("-r", "--recursive", action="store_true", help="Copy directories recursively")
    sp.add_argument("-u", "--user", help="Override SSH username")

    # alias
    sp = sub.add_parser("alias", help="Pin a short alias, default user, port, or static IP for a VM")
    sp.add_argument("vm", help="Current VM alias, display name, or index")
    sp.add_argument("name", help="New short alias (e.g. ub22, mint, dc01)")
    sp.add_argument("-u", "--user", help="Default SSH username for this VM")
    sp.add_argument("-p", "--port", type=int, help="Custom SSH port")
    sp.add_argument("--ip", help="Static IP override (skips auto-discovery for this VM)")

    # bootstrap
    sp = sub.add_parser("bootstrap", help="Install OpenSSH Server & push your SSH key to a VM")
    sp.add_argument("target", nargs="?", help="VM alias, partial name, or index")
    sp.add_argument("-u", "--user", help="Guest username")
    sp.add_argument("--key", help="SSH private key path to push (.pub)")
    sp.add_argument(
        "--mode",
        choices=["auto", "vmrun", "ssh", "oneliner"],
        default="auto",
        help="Bootstrap method (default: auto)",
    )
    sp.add_argument("--linux", action="store_true", help="Force Linux guest bootstrap")
    sp.add_argument("--windows", action="store_true", help="Force Windows guest bootstrap")

    # power
    sp = sub.add_parser("power", help="Start, stop, suspend, reset, or snapshot a VMware VM")
    sp.add_argument("target", help="VM alias, display name, or index")
    sp.add_argument(
        "action",
        choices=["start", "stop", "suspend", "reset", "snapshot", "revert", "snapshots"],
        help="Power or snapshot action",
    )
    sp.add_argument("snapshot_name", nargs="?", help="Snapshot name (for snapshot/revert)")
    sp.add_argument("--nogui", action="store_true", help="Start headless (nogui)")
    sp.add_argument("--hard", action="store_true", help="Force hard stop/reset")

    # forget
    sp = sub.add_parser("forget", help="Remove cached host key for a VM (or `all`) after snapshot revert")
    sp.add_argument("target", help="VM alias, IP, or `all`")

    # doctor
    sub.add_parser("doctor", help="Check vmrun, SSH client, keys, config includes, and VM reachability")

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Shortcut ergonomics:
    # - `vmssh` (no args) -> interactive picker & connect
    # - `vmssh <alias>` (first non-flag arg is not a known subcommand) -> `vmssh ssh <alias>`
    first_pos_idx: Optional[int] = None
    skip_next = False
    for idx, tok in enumerate(raw_argv):
        if skip_next:
            skip_next = False
            continue
        if tok == "--provider":
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        first_pos_idx = idx
        break

    if not raw_argv:
        raw_argv = ["ssh"]
    elif first_pos_idx is not None and raw_argv[first_pos_idx] not in KNOWN_SUBCOMMANDS:
        raw_argv.insert(first_pos_idx, "ssh")

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    cfg = load_config()
    if args.provider:
        cfg["provider"] = args.provider

    sub = args.subcommand
    try:
        if sub == "init":
            return cmd_init(args, cfg)
        if sub in ("ls", "list"):
            return cmd_list(args, cfg)
        if sub == "sync":
            return cmd_sync(args, cfg)
        if sub in ("ssh", "connect") or sub is None:
            return cmd_connect(args, cfg)
        if sub in ("exec", "run"):
            return cmd_exec(args, cfg)
        if sub in ("push", "cp"):
            return cmd_push(args, cfg)
        if sub == "pull":
            return cmd_pull(args, cfg)
        if sub == "alias":
            return cmd_alias(args, cfg)
        if sub == "bootstrap":
            return cmd_bootstrap(args, cfg)
        if sub == "power":
            return cmd_power(args, cfg)
        if sub == "forget":
            return cmd_forget(args, cfg)
        if sub == "doctor":
            return cmd_doctor(args, cfg)
        parser.print_help()
        return 2
    except KeyboardInterrupt:
        print()
        return 130
    except RuntimeError as exc:
        log_fail(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
