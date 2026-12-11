#!/usr/bin/env python3
"""
vmssh — General-Purpose SSH Toolkit, Troubleshooter & Auto-Discovery CLI
========================================================================
Fixes real-world SSH headaches across macOS, Linux, and Windows:
  - Smart SSH diagnostics & auto-fix (`vmssh fix <host>`, `vmssh doctor --fix`):
      parses `ssh -vvv` failures, repairs bad key/config permissions (POSIX &
      Windows NTFS), cleans stale `known_hosts` entries, fixes `Too many
      authentication failures`, detects `ssh-agent` bloat, and resolves legacy
      algorithm negotiation mismatches.
  - Unified host manager & fuzzy picker (`vmssh`, `vmssh add/rm/show/tag/ls`):
      reads your existing `~/.ssh/config` (with recursive `Include` support),
      manages clean host entries in `~/.ssh/config.d/vmssh-hosts.conf`, and
      tags any host for group operations.
  - Managed port forwarding & tunnels (`vmssh tunnel`):
      human-friendly local, remote, and SOCKS5 tunnels with background PID
      tracking, port conflict checks, logs, and auto-reconnect watchdog.
  - Cross-platform key & session tooling (`vmssh copy-id`, `vmssh key`,
      `vmssh <host> --reconnect --tmux`):
      Windows-native `copy-id` (Linux & Windows remotes), key security audits,
      and auto-reconnecting sessions.
  - Multi-host fleet ops (`vmssh exec`, `vmssh push`, `vmssh pull`) across
      individual hosts, `@tag` groups, or `all`.
  - Optional local VM & container auto-discovery (`vmssh sync`, `vmssh discover`):
      VMware Fusion/Workstation/Player (3-tier vmrun/DHCP/ARP + power/bootstrap),
      Docker, VirtualBox, Multipass, UTM, and Tailscale.

Zero third-party dependencies — Python 3.8+ standard library only.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import getpass
import glob as glob_mod
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

VERSION = "2.0.0"

IS_WINDOWS = platform.system() == "Windows"
IS_MACOS = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"

# ANSI color support (disabled if not a TTY or NO_COLOR is set)
USE_COLOR = (
    sys.stdout.isatty()
    and not os.environ.get("NO_COLOR")
    and (
        not IS_WINDOWS
        or bool(os.environ.get("WT_SESSION") or os.environ.get("ANSICON") or os.environ.get("TERM"))
    )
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


def c_magenta(t: str) -> str:
    return _c("35", t)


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
    """Auto-discovered dynamic VM/container aliases (rebuilt on `vmssh sync`)."""
    return ssh_config_d_dir() / "vmssh.conf"


def ssh_hosts_conf_path() -> Path:
    """User-managed persistent hosts created via `vmssh add` / `vmssh fix --fix`."""
    return ssh_config_d_dir() / "vmssh-hosts.conf"


def ssh_defaults_conf_path() -> Path:
    """Optional resilient SSH defaults (keepalive, keychain, ControlMaster)."""
    return ssh_config_d_dir() / "zz-vmssh-defaults.conf"


def ssh_system_known_hosts_path() -> Path:
    return ssh_dir() / "known_hosts"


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


def tunnels_state_path() -> Path:
    return vmssh_config_dir() / "tunnels.json"


def tunnels_log_dir() -> Path:
    return vmssh_config_dir() / "tunnels"


DEFAULT_PROVIDERS = ["vmware", "docker", "vbox", "multipass", "utm"]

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
    "providers": list(DEFAULT_PROVIDERS),
    "vms": {},
    "hosts": {},
    "host_tags": {},
}


def load_config() -> Dict[str, Any]:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    path = vmssh_config_path()
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                for k, v in loaded.items():
                    if k in ("vms", "hosts", "host_tags") and isinstance(v, dict):
                        cfg[k] = v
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


def chmod_safe(path: Path, mode: int) -> bool:
    if IS_WINDOWS:
        return True
    try:
        os.chmod(path, mode)
        return True
    except OSError:
        return False


def fix_windows_key_acl(path: Path) -> Tuple[bool, str]:
    """Restrict NTFS ACLs on a Windows SSH private key so OpenSSH accepts it."""
    if not IS_WINDOWS:
        return True, "POSIX host"
    icacls = shutil.which("icacls")
    if not icacls:
        return False, "icacls not found"
    user = os.environ.get("USERNAME") or getpass.getuser()
    res = subprocess.run(
        [icacls, str(path), "/inheritance:r", "/grant:r", f"{user}:R"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if res.returncode == 0:
        return True, f"Restricted NTFS ACL to {user}:R"
    return False, (res.stderr or res.stdout).strip()


# ---------------------------------------------------------------------------
# Helpers & Unified Host Model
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


def parse_target_spec(spec: str) -> Dict[str, Any]:
    """Parse user@host:port, ssh://user@host:port, [ipv6]:port, host:port, or host."""
    raw = spec.strip()
    if raw.lower().startswith("ssh://"):
        raw = raw[6:]
    # Strip any trailing slash/path
    raw = raw.split("/", 1)[0]

    user = ""
    if "@" in raw:
        user, raw = raw.rsplit("@", 1)

    host = raw
    port: Optional[int] = None
    if raw.startswith("["):
        m = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", raw)
        if m:
            host = m.group(1)
            if m.group(2):
                port = int(m.group(2))
    elif raw.count(":") == 1:
        h_part, p_part = raw.rsplit(":", 1)
        if p_part.isdigit():
            host = h_part
            port = int(p_part)

    return {"user": user, "hostname": host, "port": port}


def looks_like_direct_host(query: str) -> bool:
    """Return True if query looks like user@host, ssh://..., IP, or FQDN rather than a bare alias."""
    q = query.strip()
    if not q:
        return False
    if "@" in q or q.lower().startswith("ssh://"):
        return True
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", q):
        return True
    if "." in q and not q.startswith(".") and not q.endswith("."):
        return True
    if ":" in q and q.rsplit(":", 1)[1].isdigit():
        return True
    return False


@dataclass
class HostEntry:
    alias: str
    hostname: Optional[str] = None
    user: str = ""
    port: int = 22
    identity_file: str = ""
    identities_only: Optional[bool] = None
    proxy_jump: str = ""
    forward_agent: Optional[bool] = None
    source: str = "config"  # config|managed|vmware|docker|vbox|multipass|utm|tailscale|adhoc
    tags: List[str] = field(default_factory=list)
    description: str = ""
    running: bool = True
    is_windows: bool = False
    ip_source: str = ""
    ssh_open: Optional[bool] = None
    latency_ms: Optional[float] = None
    ssh_banner: str = ""
    extra_aliases: List[str] = field(default_factory=list)
    config_file: str = ""
    # VMware-compatible metadata
    vmx_path: str = ""
    display_name: str = ""
    guest_os: str = ""
    macs: List[str] = field(default_factory=list)
    local_forwards: List[str] = field(default_factory=list)
    legacy_compat: bool = False
    extra_options: Dict[str, str] = field(default_factory=dict)

    @property
    def ip(self) -> Optional[str]:
        return self.hostname

    @ip.setter
    def ip(self, value: Optional[str]) -> None:
        self.hostname = value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alias": self.alias,
            "extra_aliases": self.extra_aliases,
            "hostname": self.hostname,
            "ip": self.hostname,
            "user": self.user,
            "port": self.port,
            "identity_file": self.identity_file,
            "identities_only": self.identities_only,
            "proxy_jump": self.proxy_jump,
            "source": self.source,
            "tags": self.tags,
            "description": self.description or self.display_name,
            "display_name": self.display_name or self.description or self.alias,
            "running": self.running,
            "is_windows": self.is_windows,
            "ip_source": self.ip_source or self.source,
            "ssh_open": self.ssh_open,
            "latency_ms": round(self.latency_ms, 1) if self.latency_ms is not None else None,
            "ssh_banner": self.ssh_banner,
            "config_file": self.config_file,
            "vmx_path": self.vmx_path,
            "guest_os": self.guest_os,
            "macs": self.macs,
        }


# Backwards compatibility alias
VMInfo = HostEntry


# ---------------------------------------------------------------------------
# Network Probes & SSH Config Parsing / Writing
# ---------------------------------------------------------------------------


def probe_tcp(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_ssh_endpoint(
    host: str,
    port: int,
    timeout: float = 1.5,
    grab_banner: bool = False,
) -> Tuple[bool, Optional[float], str, str]:
    """Probe TCP connectivity, latency (ms), optional SSH banner, and classified error."""
    start = time.monotonic()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        elapsed_ms = (time.monotonic() - start) * 1000.0
        banner = ""
        if grab_banner:
            try:
                sock.settimeout(min(1.0, max(0.4, timeout)))
                data = sock.recv(256)
                if data:
                    banner = data.decode("utf-8", errors="replace").splitlines()[0].strip()
            except OSError:
                pass
        try:
            sock.close()
        except OSError:
            pass
        return True, elapsed_ms, banner, ""
    except socket.gaierror:
        return False, None, "", "dns"
    except ConnectionRefusedError:
        return False, None, "", "refused"
    except socket.timeout:
        return False, None, "", "timeout"
    except OSError as exc:
        msg = str(exc).lower()
        if "timed out" in msg:
            return False, None, "", "timeout"
        if "refused" in msg:
            return False, None, "", "refused"
        if "unreachable" in msg or "no route" in msg:
            return False, None, "", "unreachable"
        return False, None, "", "other"


def _format_ssh_path(p: str) -> str:
    if IS_WINDOWS:
        p = p.replace("\\", "/")
    if " " in p:
        return f'"{p}"'
    return p


def _split_ssh_config_line(line: str) -> Tuple[str, str]:
    """Parse an OpenSSH config directive line (`Key Value` or `Key=Value`)."""
    s = line.strip()
    if not s or s.startswith("#"):
        return "", ""
    m = re.match(r"^([A-Za-z][A-Za-z0-9]*)\s*(?:=|\s+)\s*(.*)$", s)
    if not m:
        return "", ""
    key = m.group(1).lower()
    val = m.group(2).strip()
    # Strip surrounding double quotes if entire value is quoted
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        val = val[1:-1]
    return key, val


def _expand_ssh_include_patterns(pattern_str: str) -> List[Path]:
    """Expand OpenSSH `Include` patterns relative to ~/.ssh/ (or absolute)."""
    results: List[Path] = []
    try:
        tokens = shlex.split(pattern_str)
    except ValueError:
        tokens = pattern_str.split()
    base = ssh_dir()
    for tok in tokens:
        expanded = os.path.expanduser(tok)
        p = Path(expanded)
        if not p.is_absolute():
            p = base / expanded
        matches = sorted(glob_mod.glob(str(p)))
        for m in matches:
            mp = Path(m)
            if mp.is_file():
                results.append(mp)
    return results


def parse_ssh_config(
    config_path: Optional[Path] = None,
    skip_paths: Optional[Set[str]] = None,
) -> Tuple[List[HostEntry], Dict[str, str]]:
    """
    Recursively parse ~/.ssh/config and its Include files.
    Returns (concrete_host_entries, global_wildcard_defaults).
    """
    root = config_path or ssh_config_path()
    skip_norm = {os.path.normcase(os.path.normpath(str(p))) for p in (skip_paths or set())}
    visited: Set[str] = set()
    hosts: List[HostEntry] = []
    global_defaults: Dict[str, str] = {}

    managed_hosts_norm = os.path.normcase(os.path.normpath(str(ssh_hosts_conf_path())))

    def _parse_file(fpath: Path) -> None:
        norm = os.path.normcase(os.path.normpath(str(fpath)))
        if norm in visited or norm in skip_norm or not fpath.is_file():
            return
        visited.add(norm)
        source_kind = "managed" if norm == managed_hosts_norm else "config"

        try:
            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return

        current_patterns: List[str] = []
        current_opts: Dict[str, List[str]] = {}
        current_comment = ""
        current_tags: List[str] = []
        pending_comment = ""
        pending_tags: List[str] = []
        in_match_block = False

        def _flush() -> None:
            nonlocal current_patterns, current_opts, current_comment, current_tags
            if not current_patterns:
                return
            is_wildcard_block = any(p == "*" for p in current_patterns)
            if is_wildcard_block:
                for k, vals in current_opts.items():
                    if k not in global_defaults and vals:
                        global_defaults[k] = vals[0]
            concrete = [
                p for p in current_patterns
                if p and not any(ch in p for ch in ("*", "?", "!"))
            ]
            if concrete:
                primary = concrete[0]
                extras = concrete[1:]
                hostname = (current_opts.get("hostname") or [primary])[0]
                user = (current_opts.get("user") or [""])[0]
                port_s = (current_opts.get("port") or ["22"])[0]
                port = int(port_s) if port_s.isdigit() else 22
                id_file = (current_opts.get("identityfile") or [""])[0]
                id_only_s = (current_opts.get("identitiesonly") or [""])[0].lower()
                id_only = True if id_only_s == "yes" else (False if id_only_s == "no" else None)
                proxy_jump = (current_opts.get("proxyjump") or [""])[0]
                fwd_s = (current_opts.get("forwardagent") or [""])[0].lower()
                fwd_agent = True if fwd_s == "yes" else (False if fwd_s == "no" else None)
                local_fwds = list(current_opts.get("localforward") or [])

                hosts.append(
                    HostEntry(
                        alias=primary,
                        extra_aliases=extras,
                        hostname=hostname,
                        user=user,
                        port=port,
                        identity_file=id_file,
                        identities_only=id_only,
                        proxy_jump=proxy_jump,
                        forward_agent=fwd_agent,
                        source=source_kind,
                        tags=list(current_tags),
                        description=current_comment,
                        display_name=current_comment or primary,
                        running=True,
                        ip_source=source_kind,
                        config_file=str(fpath),
                        local_forwards=local_fwds,
                    )
                )
            current_patterns = []
            current_opts = {}
            current_comment = ""
            current_tags = []

        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped:
                if not current_patterns:
                    pending_comment = ""
                    pending_tags = []
                continue
            if stripped.startswith("#"):
                comment_body = stripped.lstrip("#").strip()
                tag_m = re.search(r"vmssh:tags\s*=\s*([^\s#]+)", comment_body, re.IGNORECASE)
                if tag_m:
                    for t in tag_m.group(1).split(","):
                        t_clean = t.strip().lower()
                        if t_clean and t_clean not in pending_tags:
                            pending_tags.append(t_clean)
                elif (
                    comment_body
                    and not comment_body.startswith("===")
                    and not comment_body.lower().startswith("auto-generated")
                    and not comment_body.lower().startswith("managed ")
                    and not comment_body.lower().startswith("generated:")
                ):
                    pending_comment = comment_body
                continue

            key, val = _split_ssh_config_line(stripped)
            if not key:
                continue

            if key == "include":
                # Only recurse unconditional top-level includes (or inside Host *)
                if not current_patterns or any(p == "*" for p in current_patterns):
                    _flush()
                    for inc_path in _expand_ssh_include_patterns(val):
                        _parse_file(inc_path)
                continue

            if key == "host":
                _flush()
                in_match_block = False
                try:
                    current_patterns = shlex.split(val)
                except ValueError:
                    current_patterns = val.split()
                current_comment = pending_comment
                current_tags = list(pending_tags)
                pending_comment = ""
                pending_tags = []
                continue

            if key == "match":
                _flush()
                in_match_block = True
                pending_comment = ""
                pending_tags = []
                continue

            if not in_match_block and current_patterns:
                current_opts.setdefault(key, []).append(val)
            elif not in_match_block and not current_patterns:
                # Top-level directive outside any Host block applies globally
                if key not in global_defaults:
                    global_defaults[key] = val

        _flush()

    _parse_file(root)
    return hosts, global_defaults


def _ssh_config_override_args() -> List[str]:
    """When VMSSH_HOME is set (e.g. isolated environments/tests), pass -F to OpenSSH."""
    if os.environ.get("VMSSH_HOME") and ssh_config_path().is_file():
        return ["-F", str(ssh_config_path())]
    return []


def resolve_effective_ssh_config(target: str) -> Dict[str, Any]:
    """Run `ssh -G <target>` to get OpenSSH's exact effective configuration."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {}
    try:
        res = subprocess.run(
            [ssh_bin, *_ssh_config_override_args(), "-G", target],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5.0,
        )
    except Exception:
        return {}
    if res.returncode != 0:
        return {"_error": (res.stderr or res.stdout).strip()}

    out: Dict[str, Any] = {}
    multi_keys = {"identityfile", "userknownhostsfile", "localforward", "remoteforward"}
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        k, v = parts[0].lower(), parts[1].strip()
        if k in multi_keys:
            out.setdefault(k, []).append(v)
        else:
            out[k] = v
    return out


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
        for raw_line in existing.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            low = stripped.lower()
            if low.startswith("include ") and (
                "config.d/*.conf" in low or "config.d/*" in low or "vmssh.conf" in low
            ):
                return False
            if low.startswith("host ") or low.startswith("match "):
                break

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


def write_managed_hosts_conf(cfg: Dict[str, Any]) -> Path:
    """Write persistent user-managed hosts to ~/.ssh/config.d/vmssh-hosts.conf."""
    ensure_ssh_config_include()
    hosts_map = cfg.get("hosts", {})
    out_path = ssh_hosts_conf_path()
    lines: List[str] = [
        "# =============================================================================",
        "#  Managed hosts by vmssh (`vmssh add` / `vmssh rm` / `vmssh fix --fix`)",
        f"#  Updated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "# =============================================================================",
        "",
    ]
    for alias in sorted(hosts_map.keys()):
        meta = hosts_map[alias]
        if not isinstance(meta, dict):
            continue
        desc = str(meta.get("description") or "").strip()
        tags = [str(t).strip().lower() for t in (meta.get("tags") or []) if str(t).strip()]
        if desc:
            lines.append(f"# {desc}")
        if tags:
            lines.append(f"# vmssh:tags={','.join(tags)}")
        lines.append(f"Host {alias}")
        if meta.get("hostname"):
            lines.append(f"    HostName {meta['hostname']}")
        if meta.get("user"):
            lines.append(f"    User {meta['user']}")
        if meta.get("port") and int(meta["port"]) != 22:
            lines.append(f"    Port {int(meta['port'])}")
        if meta.get("identity_file"):
            id_expanded = str(Path(str(meta["identity_file"])).expanduser())
            lines.append(f"    IdentityFile {_format_ssh_path(id_expanded)}")
        if meta.get("identities_only") is True:
            lines.append("    IdentitiesOnly yes")
        elif meta.get("identities_only") is False:
            lines.append("    IdentitiesOnly no")
        if meta.get("proxy_jump"):
            lines.append(f"    ProxyJump {meta['proxy_jump']}")
        if meta.get("forward_agent") is True:
            lines.append("    ForwardAgent yes")
        for lf in meta.get("local_forwards") or []:
            lines.append(f"    LocalForward {lf}")
        if meta.get("legacy_compat"):
            lines.append("    HostKeyAlgorithms +ssh-rsa")
            lines.append("    PubkeyAcceptedAlgorithms +ssh-rsa")
            lines.append("    KexAlgorithms +diffie-hellman-group14-sha1")
        extra_opts = meta.get("extra_options") or {}
        if isinstance(extra_opts, dict):
            for k, v in extra_opts.items():
                lines.append(f"    {k} {v}")
        lines.append("    ServerAliveInterval 30")
        lines.append("    ServerAliveCountMax 3")
        lines.append("")

    tmp = out_path.with_suffix(".conf.tmp")
    tmp.write_text("\n".join(lines), encoding="utf-8")
    chmod_safe(tmp, 0o600)
    os.replace(tmp, out_path)
    return out_path


def write_ssh_defaults_conf(cfg: Dict[str, Any]) -> Path:
    """Write safe resilient global SSH defaults (`Host *`) into zz-vmssh-defaults.conf."""
    ensure_ssh_config_include()
    out_path = ssh_defaults_conf_path()
    lines: List[str] = [
        "# =============================================================================",
        "#  Resilient global SSH defaults managed by vmssh (`vmssh fix --defaults`)",
        "#  Prefixed with zz- so per-host settings always take precedence.",
        "# =============================================================================",
        "",
        "Host *",
        "    ServerAliveInterval 30",
        "    ServerAliveCountMax 3",
        "    AddKeysToAgent yes",
    ]
    if IS_MACOS:
        lines.append("    UseKeychain yes")
    if not IS_WINDOWS and bool(cfg.get("control_master", True)):
        lines.append("    ControlMaster auto")
        lines.append("    ControlPath /tmp/vmssh-%C")
        lines.append("    ControlPersist 5m")
    lines.append("")

    tmp = out_path.with_suffix(".conf.tmp")
    tmp.write_text("\n".join(lines), encoding="utf-8")
    chmod_safe(tmp, 0o600)
    os.replace(tmp, out_path)
    return out_path


# ---------------------------------------------------------------------------
# VMware Provider (vmrun, VMX, DHCP Leases, ARP Fallback)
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
        tok in gl for tok in ("win", "longhorn", "vista", "hyperv")
    ) or bool(re.search(r"(^|-)nt($|-|[0-9])", gl))
    return {
        "display_name": display_name,
        "guest_os": guest_os,
        "is_windows": is_win,
        "macs": macs,
    }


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


_VMX_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    "Library", "AppData", "Application Data", "$RECYCLE.BIN", "System Volume Information",
    ".Trash", ".cache", ".npm", ".cargo", "go", "Pictures", "Music", "Movies", "Videos",
}


def discover_inventory_vmx(cfg: Dict[str, Any], extra_dirs: Optional[Sequence[Path]] = None) -> List[Path]:
    """Find registered / known .vmx paths (including stopped VMs & CyberPatriot folders)."""
    found: List[Path] = []
    seen: Set[str] = set()

    def _add(p: Path) -> None:
        try:
            rp = str(p.expanduser())
            norm = os.path.normcase(os.path.normpath(rp))
            if norm not in seen and Path(rp).is_file():
                seen.add(norm)
                found.append(Path(rp))
        except OSError:
            pass

    inv_files: List[Path] = []
    pref_files: List[Path] = []
    if IS_MACOS:
        inv_files.append(home_dir() / "Library/Application Support/VMware Fusion/vmInventory")
        pref_files.append(home_dir() / "Library/Preferences/VMware Fusion/preferences")
    elif IS_WINDOWS:
        appdata = os.environ.get("APPDATA")
        if appdata:
            inv_files.append(Path(appdata) / "VMware" / "inventory.vmls")
            pref_files.append(Path(appdata) / "VMware" / "preferences.ini")
    else:
        inv_files.append(home_dir() / ".vmware" / "inventory.vmls")
        pref_files.append(home_dir() / ".vmware" / "preferences")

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

    # VMware Workstation/Player/Fusion MRU list in preferences(.ini) — catches VMs opened from anywhere
    mru_re = re.compile(r'(?:filename|vmx|config)\s*=\s*"([^"]+\.vmx)"', re.IGNORECASE)
    for pref in pref_files:
        if pref.is_file():
            try:
                for line in pref.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = mru_re.search(line)
                    if m:
                        _add(Path(m.group(1)))
            except OSError:
                pass

    search_dirs: List[Path] = [Path(d).expanduser() for d in cfg.get("vm_dirs", [])]
    if extra_dirs:
        search_dirs.extend(Path(d).expanduser() for d in extra_dirs)

    h = home_dir()
    if IS_MACOS:
        search_dirs.extend([
            h / "Virtual Machines.localized",
            h / "Virtual Machines",
            h / "Desktop",
            h / "Downloads",
            h / "CyberPatriot",
        ])
    elif IS_WINDOWS:
        search_dirs.extend([
            h / "Documents" / "Virtual Machines",
            h / "Desktop",
            h / "Downloads",
            h / "CyberPatriot",
            h / "Documents" / "CyberPatriot",
            Path(r"C:\CyberPatriot"),
            Path(r"C:\VMs"),
        ])
    else:
        search_dirs.extend([
            h / "vmware",
            h / "Desktop",
            h / "Downloads",
            h / "CyberPatriot",
        ])

    visited_dirs: Set[str] = set()
    for sdir in search_dirs:
        if not sdir.is_dir():
            continue
        norm_sdir = os.path.normcase(os.path.normpath(str(sdir)))
        if norm_sdir in visited_dirs:
            continue
        visited_dirs.add(norm_sdir)
        # Deeper walk in dedicated VM/CyberPatriot dirs, shallower in Desktop/Downloads
        max_depth = 3 if sdir.name.lower() in ("desktop", "downloads") else 4
        try:
            for root, dirs, files in os.walk(sdir):
                depth = len(Path(root).relative_to(sdir).parts)
                if depth >= max_depth:
                    dirs[:] = []
                else:
                    dirs[:] = [
                        d for d in dirs
                        if d not in _VMX_SKIP_DIRS and not (d.startswith(".") and not d.endswith(".vmwarevm"))
                    ]
                for fname in files:
                    if fname.lower().endswith(".vmx"):
                        _add(Path(root) / fname)
        except OSError:
            pass

    for _, meta in cfg.get("vms", {}).items():
        if isinstance(meta, dict) and meta.get("vmx"):
            _add(Path(str(meta["vmx"])))

    return found


def _parse_vmrun_list_output(stdout: str) -> List[str]:
    vmxs: List[str] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("total running vms"):
            continue
        if line.lower().endswith(".vmx"):
            vmxs.append(line)
    return vmxs


def get_running_vmx_list(vmrun_path: Optional[str], provider: str) -> List[str]:
    if not vmrun_path:
        return []
    providers_to_try = [provider]
    # On Windows/Linux, Workstation Pro (`ws`) and Workstation Player (`player`) often coexist
    if not IS_MACOS:
        if provider == "ws":
            providers_to_try.append("player")
        elif provider == "player":
            providers_to_try.append("ws")

    for prov in providers_to_try:
        try:
            res = run_vmrun(vmrun_path, prov, ["list"], timeout=10.0)
        except Exception as exc:
            if prov == providers_to_try[-1]:
                log_warn(f"vmrun list failed: {exc}")
            continue
        if res.returncode == 0:
            vmxs = _parse_vmrun_list_output(res.stdout)
            if vmxs or prov == providers_to_try[-1]:
                return vmxs
    return []


def lookup_vm_override(
    cfg: Dict[str, Any], vmx_path: str, display_name: str, default_alias: str
) -> Tuple[Optional[str], Dict[str, Any]]:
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
    vm: HostEntry,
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

    for mac in vm.macs:
        if mac in dhcp_map:
            vm.ip = dhcp_map[mac]
            vm.ip_source = "dhcp"
            return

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
) -> List[HostEntry]:
    """Discover local VMware VMs (Fusion / Workstation / Player)."""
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

    if not all_vmxs:
        return []

    dhcp_map = read_vmware_dhcp_leases()
    arp_map = read_arp_table()

    items: List[Tuple[HostEntry, Optional[str]]] = []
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

        vm = HostEntry(
            alias=alias,
            extra_aliases=extra_aliases,
            user=user,
            port=port,
            identity_file=id_file,
            source="vmware",
            description=meta["display_name"],
            display_name=meta["display_name"],
            vmx_path=vmx_str,
            guest_os=meta["guest_os"],
            is_windows=meta["is_windows"],
            running=is_running,
            macs=meta["macs"],
        )
        items.append((vm, override.get("ip")))

    timeout = float(cfg.get("ssh_timeout", 1.0))

    def _hydrate(item: Tuple[HostEntry, Optional[str]]) -> HostEntry:
        vm, static_ip = item
        resolve_ip_for_vm(vm, vmrun_path, provider, dhcp_map, arp_map, static_ip, wait_ip=wait_ip)
        if probe_ssh and vm.ip:
            ok, lat, _, _ = probe_ssh_endpoint(vm.ip, vm.port, timeout=timeout, grab_banner=False)
            vm.ssh_open = ok
            vm.latency_ms = lat
        return vm

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, len(items))) as pool:
        return list(pool.map(_hydrate, items))


# ---------------------------------------------------------------------------
# Additional Optional Local Discovery Providers (Docker, VBox, Multipass, UTM, Tailscale)
# ---------------------------------------------------------------------------


def enabled_providers(cfg: Dict[str, Any], include_tailscale: bool = False) -> List[str]:
    env_p = os.environ.get("VMSSH_PROVIDERS", "").strip()
    if env_p:
        if env_p.lower() in ("none", "off", "0"):
            return []
        provs = [p.strip().lower() for p in env_p.split(",") if p.strip()]
    else:
        raw = cfg.get("providers")
        provs = [str(p).lower() for p in raw] if isinstance(raw, list) else list(DEFAULT_PROVIDERS)
    if include_tailscale and "tailscale" not in provs:
        provs.append("tailscale")
    return provs


def discover_docker_hosts(cfg: Dict[str, Any]) -> List[HostEntry]:
    """Discover running Docker containers exposing TCP port 22."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return []
    try:
        res = subprocess.run(
            [docker_bin, "ps", "--format", "{{json .}}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=2.5,
        )
    except Exception:
        return []
    if res.returncode != 0:
        return []

    hosts: List[HostEntry] = []
    port_re = re.compile(r"(?:([\d.]+|\[::\]):)?(\d+)->22/tcp")
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        ports_str = str(obj.get("Ports") or "")
        m = port_re.search(ports_str)
        if not m:
            continue
        bind_ip = m.group(1) or "127.0.0.1"
        if bind_ip in ("0.0.0.0", "[::]", "::"):
            bind_ip = "127.0.0.1"
        host_port = int(m.group(2))
        name = str(obj.get("Names") or obj.get("ID") or "container")
        image = str(obj.get("Image") or "")
        alias = sanitize_alias(f"docker-{name}")
        hosts.append(
            HostEntry(
                alias=alias,
                extra_aliases=[sanitize_alias(name)],
                hostname=bind_ip,
                port=host_port,
                user=str(cfg.get("default_user") or "root"),
                identity_file=str(cfg.get("identity_file") or ""),
                source="docker",
                ip_source="docker",
                description=f"Docker ({image})" if image else "Docker container",
                display_name=name,
                running=True,
            )
        )
    return hosts


def discover_vbox_hosts(cfg: Dict[str, Any]) -> List[HostEntry]:
    """Discover running VirtualBox VMs via VBoxManage."""
    vbox = shutil.which("VBoxManage") or shutil.which("vboxmanage")
    if not vbox:
        return []
    try:
        res = subprocess.run(
            [vbox, "list", "runningvms"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3.0,
        )
    except Exception:
        return []
    if res.returncode != 0:
        return []

    hosts: List[HostEntry] = []
    vm_re = re.compile(r'^"([^"]+)"\s+\{([^}]+)\}')
    for line in res.stdout.splitlines():
        m = vm_re.match(line.strip())
        if not m:
            continue
        name, uuid = m.group(1), m.group(2)
        ip: Optional[str] = None
        port = 22
        try:
            gp = subprocess.run(
                [vbox, "guestproperty", "get", uuid, "/VirtualBox/GuestInfo/Net/0/V4/IP"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=2.0,
            )
            if gp.returncode == 0 and "Value:" in gp.stdout:
                cand = gp.stdout.split("Value:", 1)[1].strip()
                if is_usable_ip(cand):
                    ip = cand
        except Exception:
            pass

        if not ip:
            # Check NAT port-forwarding rule to guest port 22
            try:
                info = subprocess.run(
                    [vbox, "showvminfo", uuid, "--machinereadable"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=2.5,
                )
                for iline in info.stdout.splitlines():
                    if iline.startswith("Forwarding(") and ",22\"" in iline:
                        # Format: Forwarding(0)="ssh,tcp,127.0.0.1,2222,,22"
                        val = iline.split("=", 1)[1].strip().strip('"')
                        parts = val.split(",")
                        if len(parts) >= 6 and parts[3].isdigit():
                            ip = parts[2] or "127.0.0.1"
                            port = int(parts[3])
                            break
            except Exception:
                pass

        hosts.append(
            HostEntry(
                alias=sanitize_alias(name),
                hostname=ip,
                port=port,
                user=str(cfg.get("default_user") or ""),
                identity_file=str(cfg.get("identity_file") or ""),
                source="vbox",
                ip_source="vbox" if ip else "",
                description=f"VirtualBox ({name})",
                display_name=name,
                running=True,
            )
        )
    return hosts


def discover_multipass_hosts(cfg: Dict[str, Any]) -> List[HostEntry]:
    """Discover Multipass instances via `multipass list --format json`."""
    mp = shutil.which("multipass")
    if not mp:
        return []
    try:
        res = subprocess.run(
            [mp, "list", "--format", "json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3.0,
        )
    except Exception:
        return []
    if res.returncode != 0:
        return []
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError:
        return []

    hosts: List[HostEntry] = []
    for inst in data.get("list") or []:
        state = str(inst.get("state") or "").lower()
        if state != "running":
            continue
        name = str(inst.get("name") or "")
        ipv4s = inst.get("ipv4") or []
        ip = str(ipv4s[0]) if ipv4s else None
        release = str(inst.get("release") or "Ubuntu")
        hosts.append(
            HostEntry(
                alias=sanitize_alias(name),
                hostname=ip,
                port=22,
                user=str(cfg.get("default_user") or "ubuntu"),
                identity_file=str(cfg.get("identity_file") or ""),
                source="multipass",
                ip_source="multipass",
                description=f"Multipass ({release})",
                display_name=name,
                running=True,
            )
        )
    return hosts


def discover_utm_hosts(cfg: Dict[str, Any]) -> List[HostEntry]:
    """Discover running UTM VMs on macOS via `utmctl` (without launching UTM.app if closed)."""
    if not IS_MACOS:
        return []
    utm = shutil.which("utmctl") or (
        "/Applications/UTM.app/Contents/MacOS/utmctl"
        if Path("/Applications/UTM.app/Contents/MacOS/utmctl").is_file()
        else None
    )
    if not utm:
        return []
    # `utmctl list` launches UTM.app via XPC/AppleEvents if it isn't running yet.
    # Only query `utmctl` when UTM is already running.
    try:
        pg = subprocess.run(["pgrep", "-x", "UTM"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5)
        if pg.returncode != 0:
            return []
    except Exception:
        return []
    try:
        res = subprocess.run(
            [utm, "list"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3.0,
        )
    except Exception:
        return []
    if res.returncode != 0:
        return []

    hosts: List[HostEntry] = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        uuid, status, name = parts[0], parts[1].lower(), parts[2].strip()
        if status != "started":
            continue
        ip: Optional[str] = None
        try:
            ip_res = subprocess.run(
                [utm, "ip-address", uuid],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=2.5,
            )
            if ip_res.returncode == 0:
                for cand in ip_res.stdout.splitlines():
                    if is_usable_ip(cand.strip()):
                        ip = cand.strip()
                        break
        except Exception:
            pass
        hosts.append(
            HostEntry(
                alias=sanitize_alias(name),
                hostname=ip,
                port=22,
                user=str(cfg.get("default_user") or ""),
                identity_file=str(cfg.get("identity_file") or ""),
                source="utm",
                ip_source="utm" if ip else "",
                description=f"UTM ({name})",
                display_name=name,
                running=True,
            )
        )
    return hosts


def discover_tailscale_hosts(cfg: Dict[str, Any]) -> List[HostEntry]:
    """Discover online Tailscale tailnet peers via `tailscale status --json`."""
    ts = shutil.which("tailscale") or (
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
        if IS_MACOS and Path("/Applications/Tailscale.app/Contents/MacOS/Tailscale").is_file()
        else None
    )
    if not ts:
        return []
    try:
        res = subprocess.run(
            [ts, "status", "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3.0,
        )
    except Exception:
        return []
    if res.returncode != 0:
        return []
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError:
        return []

    hosts: List[HostEntry] = []
    peers = data.get("Peer") or {}
    for _, peer in peers.items():
        if not isinstance(peer, dict) or not peer.get("Online"):
            continue
        dns_name = str(peer.get("DNSName") or "").rstrip(".")
        short_name = dns_name.split(".", 1)[0] if dns_name else str(peer.get("HostName") or "")
        if not short_name:
            continue
        ips = peer.get("TailscaleIPs") or []
        ip = str(ips[0]) if ips else dns_name
        os_name = str(peer.get("OS") or "")
        hosts.append(
            HostEntry(
                alias=sanitize_alias(short_name),
                hostname=ip,
                port=22,
                user=str(cfg.get("default_user") or ""),
                source="tailscale",
                ip_source="tailscale",
                description=f"Tailscale ({os_name})" if os_name else "Tailscale peer",
                display_name=short_name,
                is_windows="win" in os_name.lower(),
                running=True,
                tags=["tailscale"],
            )
        )
    return hosts


def discover_dynamic_hosts(
    cfg: Dict[str, Any],
    include_stopped: bool = False,
    probe_ssh: bool = False,
    wait_ip: bool = False,
    include_tailscale: bool = False,
) -> List[HostEntry]:
    """Discover live hosts across enabled local VM/container/mesh providers in parallel."""
    provs = enabled_providers(cfg, include_tailscale=include_tailscale)
    if not provs:
        return []

    def _run_provider(prov: str) -> List[HostEntry]:
        if prov == "vmware":
            return discover_vms(cfg, include_stopped=include_stopped, probe_ssh=probe_ssh, wait_ip=wait_ip)
        if prov == "docker":
            return discover_docker_hosts(cfg)
        if prov == "vbox":
            return discover_vbox_hosts(cfg)
        if prov == "multipass":
            return discover_multipass_hosts(cfg)
        if prov == "utm":
            return discover_utm_hosts(cfg)
        if prov == "tailscale":
            return discover_tailscale_hosts(cfg)
        return []

    all_dyn: List[HostEntry] = []
    if len(provs) == 1:
        all_dyn.extend(_run_provider(provs[0]))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(provs)) as pool:
            for chunk in pool.map(_run_provider, provs):
                all_dyn.extend(chunk)

    if probe_ssh:
        unprobed = [h for h in all_dyn if h.ssh_open is None and h.hostname and h.running]
        timeout = float(cfg.get("ssh_timeout", 1.0))
        if unprobed:
            def _p(h: HostEntry) -> None:
                ok, lat, _, _ = probe_ssh_endpoint(str(h.hostname), h.port, timeout=timeout)
                h.ssh_open = ok
                h.latency_ms = lat

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, len(unprobed))) as pool:
                list(pool.map(_p, unprobed))

    return all_dyn


def discover_all_hosts(
    cfg: Dict[str, Any],
    include_stopped: bool = False,
    probe_ssh: bool = True,
    wait_ip: bool = False,
    include_tailscale: bool = False,
    source_filter: Optional[str] = None,
) -> List[HostEntry]:
    """
    Build the unified host catalog from:
      1. ~/.ssh/config and included files (user-defined & vmssh-managed hosts)
      2. Enabled live providers (VMware, Docker, VirtualBox, Multipass, UTM, optional Tailscale)
    Merges user tags from config.json and runs concurrent TCP + latency probes.
    """
    hosts_by_alias: Dict[str, HostEntry] = {}
    ordered: List[HostEntry] = []

    def _register(h: HostEntry, overwrite: bool = False) -> None:
        key = h.alias.lower()
        # Merge tags stored in config.json host_tags
        extra_tags = cfg.get("host_tags", {}).get(h.alias) or cfg.get("host_tags", {}).get(key) or []
        for t in extra_tags:
            tl = str(t).strip().lower()
            if tl and tl not in h.tags:
                h.tags.append(tl)
        if key in hosts_by_alias:
            if overwrite:
                idx = ordered.index(hosts_by_alias[key])
                ordered[idx] = h
                hosts_by_alias[key] = h
            return
        hosts_by_alias[key] = h
        ordered.append(h)

    want_static = source_filter in (None, "config", "managed")
    if want_static:
        static_hosts, _ = parse_ssh_config(skip_paths={str(ssh_managed_conf_path())})
        for h in static_hosts:
            if source_filter and h.source != source_filter:
                continue
            _register(h, overwrite=False)

    want_dynamic = source_filter not in ("config", "managed")
    if want_dynamic:
        inc_ts = include_tailscale or (source_filter == "tailscale")
        dyn_hosts = discover_dynamic_hosts(
            cfg,
            include_stopped=include_stopped,
            probe_ssh=False,
            wait_ip=wait_ip,
            include_tailscale=inc_ts,
        )
        for h in dyn_hosts:
            if source_filter and h.source != source_filter:
                continue
            _register(h, overwrite=True)

    if probe_ssh and ordered:
        timeout = float(cfg.get("ssh_timeout", 1.0))

        def _probe(h: HostEntry) -> None:
            if not h.running or not h.hostname:
                return
            # Hosts behind a ProxyJump are not directly TCP-reachable from local machine
            if h.proxy_jump:
                return
            ok, lat, _, _ = probe_ssh_endpoint(h.hostname, h.port, timeout=timeout, grab_banner=False)
            h.ssh_open = ok
            h.latency_ms = lat

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(ordered))) as pool:
            list(pool.map(_probe, ordered))

    return ordered


# ---------------------------------------------------------------------------
# SSH Key Generation & Dynamic Config Sync
# ---------------------------------------------------------------------------


def ensure_ssh_key(key_path: Path, passphrase: str = "", comment: Optional[str] = None) -> Path:
    pub_path = Path(f"{key_path}.pub")
    if key_path.is_file() and pub_path.is_file():
        return key_path

    key_path.parent.mkdir(parents=True, exist_ok=True)
    chmod_safe(key_path.parent, 0o700)

    keygen = shutil.which("ssh-keygen")
    if not keygen:
        raise RuntimeError("ssh-keygen not found on PATH. Install OpenSSH Client first.")

    key_comment = comment or f"vmssh@{socket.gethostname()}"
    res = subprocess.run(
        [keygen, "-t", "ed25519", "-N", passphrase, "-C", key_comment, "-f", str(key_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"ssh-keygen failed: {res.stderr.strip() or res.stdout.strip()}")

    chmod_safe(key_path, 0o600)
    chmod_safe(pub_path, 0o644)
    log_ok(f"Generated SSH keypair: {key_path}")
    return key_path


def sync_ssh_config(vms: Sequence[HostEntry], cfg: Dict[str, Any], quiet: bool = False) -> Path:
    """Regenerate ~/.ssh/config.d/vmssh.conf from discovered dynamic hosts."""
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
        label = vm.display_name or vm.description or vm.alias
        lines.append(f"# {vm.source.upper()}: {label} ({vm.guest_os or vm.source}) [ip via {vm.ip_source or vm.source}]")
        if vm.tags:
            lines.append(f"# vmssh:tags={','.join(vm.tags)}")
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
        lines.append("# No running local VMs/containers with resolved IPs found during last sync.")
        lines.append("")

    tmp = managed.with_suffix(".conf.tmp")
    tmp.write_text("\n".join(lines), encoding="utf-8")
    chmod_safe(tmp, 0o600)
    os.replace(tmp, managed)

    if not quiet:
        log_ok(f"Synced {synced_count} discovered host(s) to {managed}")
    return managed


# ---------------------------------------------------------------------------
# Host Formatting, Table Printing, Matching & Interactive Picker
# ---------------------------------------------------------------------------


def format_status(host: HostEntry) -> str:
    if not host.running:
        return c_dim("STOPPED")
    if not host.hostname:
        return c_yellow("NO IP")
    if host.proxy_jump and host.ssh_open is None:
        return c_cyan(f"VIA {host.proxy_jump}")
    if host.ssh_open is True:
        if host.latency_ms is not None:
            ms = f"{host.latency_ms:.0f}ms" if host.latency_ms >= 1 else "<1ms"
            return c_green(f"OK ({ms})")
        return c_green("SSH OK")
    if host.ssh_open is False:
        return c_red("UNREACHABLE")
    return c_cyan("READY")


def format_source_badge(source: str) -> str:
    colors = {
        "config": c_cyan,
        "managed": c_green,
        "vmware": c_magenta,
        "docker": c_cyan,
        "vbox": c_yellow,
        "multipass": c_yellow,
        "utm": c_magenta,
        "tailscale": c_green,
    }
    fn = colors.get(source, c_dim)
    return fn(source)


def print_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> None:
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


def print_host_table(hosts: Sequence[HostEntry]) -> None:
    if not hosts:
        log_warn("No SSH hosts found. Add one with `vmssh add <alias> <user@host>` or start a VM.")
        return

    headers = ["#", "ALIAS", "TARGET", "STATUS", "SOURCE", "TAGS", "INFO"]
    rows: List[List[str]] = []
    for idx, h in enumerate(hosts, 1):
        target_str = h.hostname or "-"
        if h.user and h.hostname:
            target_str = f"{h.user}@{h.hostname}"
        if h.hostname and h.port != 22:
            target_str = f"{target_str}:{h.port}"
        tags_str = ",".join(f"@{t}" for t in h.tags) if h.tags else "-"
        info_str = h.description or h.display_name or ""
        if info_str == h.alias:
            info_str = ""
        if len(info_str) > 32:
            info_str = info_str[:29] + "..."
        rows.append([
            str(idx),
            h.alias,
            target_str,
            format_status(h),
            format_source_badge(h.source),
            c_dim(tags_str) if tags_str == "-" else c_yellow(tags_str),
            c_dim(info_str) if info_str else c_dim("-"),
        ])

    print_table(headers, rows)


# Backwards compatibility alias
print_vm_table = print_host_table


def match_hosts(hosts: Sequence[HostEntry], query: str) -> List[HostEntry]:
    q = query.strip()
    if q.isdigit():
        idx = int(q) - 1
        if 0 <= idx < len(hosts):
            return [hosts[idx]]
    ql = q.lower()
    # 1. Exact alias or extra alias match
    exact = [h for h in hosts if h.alias.lower() == ql or ql in [a.lower() for a in h.extra_aliases]]
    if exact:
        return exact
    # 2. Exact display name or hostname match
    disp = [
        h for h in hosts
        if (h.display_name and h.display_name.lower() == ql)
        or (h.hostname and h.hostname.lower() == ql)
    ]
    if disp:
        return disp
    # 3. Prefix match on alias
    pref = [h for h in hosts if h.alias.lower().startswith(ql)]
    if pref:
        return pref
    # 4. Substring match on alias, display name, hostname, or description
    return [
        h for h in hosts
        if ql in h.alias.lower()
        or (h.display_name and ql in h.display_name.lower())
        or (h.hostname and ql in h.hostname.lower())
        or (h.description and ql in h.description.lower())
    ]


match_vms = match_hosts


def pick_host_interactive(
    hosts: Sequence[HostEntry], prompt: str = "Select a host to connect"
) -> Optional[HostEntry]:
    if not hosts:
        log_warn("No SSH hosts found. Add one with `vmssh add <alias> <user@host>` or start a VM.")
        return None
    if len(hosts) == 1 and not sys.stdin.isatty():
        return hosts[0]

    fzf = shutil.which("fzf")
    if fzf and sys.stdin.isatty() and sys.stdout.isatty():
        lines = []
        for idx, h in enumerate(hosts, 1):
            if h.ssh_open is True:
                st = f"OK({h.latency_ms:.0f}ms)" if h.latency_ms is not None else "OK"
            elif h.ssh_open is False:
                st = "DOWN"
            elif not h.running:
                st = "STOPPED"
            else:
                st = "READY"
            tgt = f"{h.user + '@' if h.user else ''}{h.hostname or '-'}" + (f":{h.port}" if h.port != 22 else "")
            tags = " ".join(f"@{t}" for t in h.tags)
            lines.append(f"{idx}\t{h.alias}\t{tgt}\t[{h.source}]\t{st}\t{tags}\t{h.description}")
        try:
            proc = subprocess.run(
                [fzf, "--height=45%", "--reverse", "--border", f"--prompt={prompt} > ", "--with-nth=2.."],
                input="\n".join(lines),
                stdout=subprocess.PIPE,
                text=True,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                chosen_idx = int(proc.stdout.strip().split("\t", 1)[0]) - 1
                return hosts[chosen_idx]
            return None
        except Exception:
            pass

    print()
    print_host_table(hosts)
    print()
    if not sys.stdin.isatty():
        return None
    while True:
        try:
            choice = input(f"{prompt} [1-{len(hosts)}, alias, or q]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if not choice or choice.lower() in ("q", "quit", "exit"):
            return None
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(hosts):
                return hosts[idx]
        matches = match_hosts(hosts, choice)
        if len(matches) == 1:
            return matches[0]
        print(c_yellow("Invalid selection. Enter a number from the list, an alias, or 'q'."))


pick_vm_interactive = pick_host_interactive


def make_adhoc_host(spec: str, cfg: Dict[str, Any]) -> HostEntry:
    parsed = parse_target_spec(spec)
    hostname = parsed["hostname"]
    user = parsed["user"] or ""
    port = parsed["port"] or 22
    return HostEntry(
        alias=spec,
        hostname=hostname,
        user=user,
        port=port,
        source="adhoc",
        ip_source="adhoc",
        display_name=spec,
        running=True,
    )


def resolve_single_host(
    hosts: Sequence[HostEntry],
    query: Optional[str],
    cfg: Optional[Dict[str, Any]] = None,
    allow_adhoc: bool = False,
) -> Optional[HostEntry]:
    if not query:
        return pick_host_interactive(hosts)
    matches = match_hosts(hosts, query)
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        log_info(f"Multiple hosts match '{query}':")
        return pick_host_interactive(matches, prompt=f"Disambiguate '{query}'")
    if allow_adhoc and looks_like_direct_host(query):
        return make_adhoc_host(query, cfg or {})
    log_fail(f"No host matching '{query}'. Run `vmssh ls` to see available hosts.")
    return None


def resolve_single_vm(vms: Sequence[HostEntry], query: Optional[str]) -> Optional[HostEntry]:
    return resolve_single_host(vms, query, allow_adhoc=False)


def resolve_target_hosts(
    hosts: Sequence[HostEntry], target_spec: str, cfg: Optional[Dict[str, Any]] = None
) -> List[HostEntry]:
    """
    Resolve comma-separated targets: aliases, `@tag`, `tag:<name>`, `source:<src>`, `all`, or direct `user@host`.
    """
    spec = target_spec.strip()
    if spec.lower() == "all":
        return [h for h in hosts if h.running and h.hostname]

    selected: List[HostEntry] = []
    seen: Set[str] = set()

    def _add_list(items: Iterable[HostEntry]) -> None:
        for h in items:
            k = h.alias.lower()
            if k not in seen:
                seen.add(k)
                selected.append(h)

    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        low = part.lower()
        if low.startswith("@") and "@" not in part[1:]:
            tag = low[1:]
            tagged = [h for h in hosts if tag in [t.lower() for t in h.tags] and h.running and h.hostname]
            if not tagged:
                log_warn(f"No hosts tagged '@{tag}'")
            _add_list(tagged)
            continue
        if low.startswith("tag:"):
            tag = low[4:]
            tagged = [h for h in hosts if tag in [t.lower() for t in h.tags] and h.running and h.hostname]
            if not tagged:
                log_warn(f"No hosts tagged '{tag}'")
            _add_list(tagged)
            continue
        if low.startswith("source:"):
            src = low[7:]
            sourced = [h for h in hosts if h.source.lower() == src and h.running and h.hostname]
            if not sourced:
                log_warn(f"No hosts from source '{src}'")
            _add_list(sourced)
            continue

        m = match_hosts(hosts, part)
        if m:
            if len(m) > 1:
                log_warn(f"Ambiguous target '{part}' matched {[x.alias for x in m]}; picking all matches")
            _add_list(m)
        elif looks_like_direct_host(part):
            _add_list([make_adhoc_host(part, cfg or {})])
        else:
            log_warn(f"No host matched '{part}'")

    return selected


resolve_target_list = resolve_target_hosts


# ---------------------------------------------------------------------------
# SSH Key Inspection, Known Hosts Cleaning & Local Hygiene Audit
# ---------------------------------------------------------------------------


def get_agent_keys() -> Tuple[bool, List[str]]:
    """Return (agent_available, list_of_key_lines) from `ssh-add -l`."""
    ssh_add = shutil.which("ssh-add")
    if not ssh_add:
        return False, []
    try:
        res = subprocess.run(
            [ssh_add, "-l"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3.0,
        )
    except Exception:
        return False, []
    if res.returncode == 0:
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        return True, lines
    if res.returncode == 1 and "no identities" in (res.stdout + res.stderr).lower():
        return True, []
    return False, []


def _is_private_key_file(path: Path) -> bool:
    if not path.is_file():
        return False
    name = path.name.lower()
    if name.endswith(".pub") or name in ("config", "known_hosts", "known_hosts_vmssh", "authorized_keys"):
        return False
    if ".bak." in name or name.endswith(".old") or name.endswith(".tmp"):
        return False
    try:
        head = path.read_bytes()[:128]
        return b"PRIVATE KEY-----" in head
    except OSError:
        return False


def list_ssh_keys() -> List[Dict[str, Any]]:
    """Inspect all private keys in ~/.ssh (type, bits, fingerprint, perms, agent status)."""
    sdir = ssh_dir()
    if not sdir.is_dir():
        return []
    keygen = shutil.which("ssh-keygen")
    _, agent_lines = get_agent_keys()
    agent_fps = set()
    for ln in agent_lines:
        parts = ln.split()
        if len(parts) >= 2:
            agent_fps.add(parts[1])

    keys: List[Dict[str, Any]] = []
    for entry in sorted(sdir.iterdir()):
        if not _is_private_key_file(entry):
            continue
        pub_path = Path(f"{entry}.pub")
        mode_str = "-"
        perms_ok = True
        if not IS_WINDOWS:
            try:
                m = stat.S_IMODE(entry.stat().st_mode)
                mode_str = oct(m)[2:].zfill(4)
                perms_ok = (m & 0o077) == 0
            except OSError:
                pass

        bits: Optional[int] = None
        fp = ""
        key_type = "UNKNOWN"
        comment = ""
        inspect_target = pub_path if pub_path.is_file() else entry
        if keygen:
            try:
                res = subprocess.run(
                    [keygen, "-l", "-f", str(inspect_target)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=3.0,
                )
                if res.returncode == 0 and res.stdout.strip():
                    # Format: "256 SHA256:... comment (ED25519)"
                    first = res.stdout.strip().splitlines()[0]
                    m = re.match(r"^(\d+)\s+(\S+)\s+(.*?)\s+\(([^)]+)\)\s*$", first)
                    if m:
                        bits = int(m.group(1))
                        fp = m.group(2)
                        comment = m.group(3).strip()
                        key_type = m.group(4).upper()
            except Exception:
                pass

        weak_reason = ""
        if key_type == "DSA":
            weak_reason = "DSA is deprecated and disabled in modern OpenSSH"
        elif key_type == "RSA" and bits is not None and bits < 3072:
            weak_reason = f"RSA {bits}-bit is below modern 3072/4096-bit recommendation (prefer Ed25519)"

        keys.append({
            "name": entry.name,
            "path": str(entry),
            "pub_exists": pub_path.is_file(),
            "type": key_type,
            "bits": bits,
            "fingerprint": fp,
            "comment": comment,
            "mode": mode_str,
            "perms_ok": perms_ok,
            "in_agent": bool(fp and fp in agent_fps),
            "weak_reason": weak_reason,
        })
    return keys


def find_known_hosts_conflicts(kh_path: Path) -> List[Dict[str, Any]]:
    """Detect conflicting keys for the same (host, algorithm) in an unhashed known_hosts file."""
    if not kh_path.is_file():
        return []
    seen: Dict[Tuple[str, str], Tuple[int, str]] = {}
    conflicts: List[Dict[str, Any]] = []
    try:
        lines = kh_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    for lineno, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("@"):
            continue
        parts = s.split()
        if len(parts) < 3:
            continue
        host_field, key_type, key_blob = parts[0], parts[1], parts[2]
        if host_field.startswith("|1|"):
            continue  # hashed entry
        for h in host_field.split(","):
            h_low = h.strip().lower()
            if not h_low:
                continue
            k = (h_low, key_type)
            if k in seen and seen[k][1] != key_blob:
                conflicts.append({
                    "file": str(kh_path),
                    "host": h_low,
                    "key_type": key_type,
                    "first_line": seen[k][0],
                    "conflict_line": lineno,
                })
            else:
                seen[k] = (lineno, key_blob)
    return conflicts


def remove_host_key_from_file(
    kh_path: Path, hosts_to_remove: Sequence[str], backup: bool = True
) -> List[str]:
    """Remove host key entries for one or more host/IP/[host]:port patterns from a known_hosts file."""
    if not kh_path.is_file():
        return []
    targets = []
    for h in hosts_to_remove:
        hs = str(h).strip()
        if hs and hs not in targets:
            targets.append(hs)
    if not targets:
        return []

    before_text = kh_path.read_text(encoding="utf-8", errors="replace")
    if backup:
        ts = time.strftime("%Y%m%d-%H%M%S")
        bak = kh_path.with_name(f"{kh_path.name}.vmssh.bak.{ts}")
        try:
            shutil.copy2(kh_path, bak)
            chmod_safe(bak, 0o600)
        except OSError:
            pass

    removed: List[str] = []
    keygen = shutil.which("ssh-keygen")
    if keygen:
        for h in targets:
            res = subprocess.run(
                [keygen, "-f", str(kh_path), "-R", h],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            combined = (res.stdout + res.stderr).lower()
            if res.returncode == 0 and ("updated" in combined or "found" in combined):
                removed.append(h)

    # Also strip any exact unhashed matches ssh-keygen might have missed (or if ssh-keygen missing)
    try:
        current_lines = kh_path.read_text(encoding="utf-8", errors="replace").splitlines()
        targets_low = {t.lower() for t in targets}
        kept: List[str] = []
        changed = False
        for ln in current_lines:
            parts = ln.strip().split()
            if len(parts) >= 3 and not parts[0].startswith("|1|"):
                entry_hosts = [x.strip().lower() for x in parts[0].split(",")]
                if any(eh in targets_low for eh in entry_hosts):
                    changed = True
                    for eh in entry_hosts:
                        if eh in targets_low and eh not in [r.lower() for r in removed]:
                            removed.append(eh)
                    continue
            kept.append(ln)
        if changed:
            kh_path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
            chmod_safe(kh_path, 0o600)
    except OSError:
        pass

    after_text = kh_path.read_text(encoding="utf-8", errors="replace") if kh_path.is_file() else ""
    if before_text == after_text and backup:
        # Remove unused backup if nothing changed
        for old_bak in kh_path.parent.glob(f"{kh_path.name}.vmssh.bak.*"):
            if old_bak.read_text(encoding="utf-8", errors="replace") == before_text:
                try:
                    old_bak.unlink()
                except OSError:
                    pass
                break
    return removed


# ---------------------------------------------------------------------------
# Smart SSH Diagnose & Auto-Fix Engine
# ---------------------------------------------------------------------------


@dataclass
class DiagnosisIssue:
    code: str
    severity: str  # "error" | "warn" | "info"
    title: str
    detail: str
    suggestion: str
    fixable: bool = False
    fix_data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "suggestion": self.suggestion,
            "fixable": self.fixable,
        }


def analyze_ssh_debug_output(
    stderr_text: str,
    resolved_cfg: Optional[Dict[str, Any]] = None,
    target: str = "",
) -> List[DiagnosisIssue]:
    """
    Parse OpenSSH `ssh -vvv` output and classify exact root causes with actionable fixes.
    Pure function — easy to unit test against real OpenSSH error traces.
    """
    issues: List[DiagnosisIssue] = []
    seen_codes: Set[str] = set()
    rcfg = resolved_cfg or {}
    text = stderr_text or ""

    def _add(issue: DiagnosisIssue) -> None:
        if issue.code not in seen_codes:
            seen_codes.add(issue.code)
            issues.append(issue)

    # 1. Host key changed (MITM / rebuilt server / DHCP IP reuse / snapshot revert)
    if (
        "REMOTE HOST IDENTIFICATION HAS CHANGED" in text
        or re.search(r"Host key for .+ has changed", text, re.IGNORECASE)
    ):
        off_m = re.search(r"Offending\s+\S+\s+key\s+in\s+(.+):(\d+)", text)
        kh_file = off_m.group(1).strip() if off_m else str(ssh_system_known_hosts_path())
        kh_line = off_m.group(2) if off_m else "?"
        _add(
            DiagnosisIssue(
                code="HOST_KEY_CHANGED",
                severity="error",
                title="Remote host key has changed (stale known_hosts entry)",
                detail=(
                    f"The server's host key no longer matches {kh_file} (line {kh_line}). "
                    "This usually happens after rebuilding a VM/server, reverting a snapshot, or DHCP IP reuse."
                ),
                suggestion=(
                    f"Verify the server was legitimately rebuilt, then run: vmssh forget {target or '<host>'} "
                    f"(or `vmssh fix {target or '<host>'} --fix`)"
                ),
                fixable=True,
                fix_data={"known_hosts_file": kh_file, "line": kh_line},
            )
        )

    # 2. Unprotected private key permissions
    for m in re.finditer(r"Permissions\s+([0-7]+)\s+for\s+'([^']+)'\s+are\s+too\s+open", text):
        bad_mode, key_file = m.group(1), m.group(2)
        _add(
            DiagnosisIssue(
                code="UNPROTECTED_KEY",
                severity="error",
                title=f"Private key permissions too open ({bad_mode})",
                detail=f"OpenSSH rejected '{key_file}' because its permissions ({bad_mode}) allow other users to read it.",
                suggestion=f"Run: chmod 600 {key_file}  (or `vmssh fix {target or ''} --fix`)",
                fixable=True,
                fix_data={"path": key_file, "target_mode": 0o600},
            )
        )

    # 3. Bad owner or permissions on ~/.ssh/config or included file
    bad_cfg_m = re.search(r"Bad owner or permissions on\s+([^\r\n]+)", text)
    if bad_cfg_m:
        bad_path = bad_cfg_m.group(1).strip()
        _add(
            DiagnosisIssue(
                code="BAD_CONFIG_PERMS",
                severity="error",
                title="Bad owner or permissions on SSH config file",
                detail=f"OpenSSH refused to load '{bad_path}' due to insecure file permissions or ownership.",
                suggestion=f"Run: chmod 600 {bad_path}  (or `vmssh fix --fix`)",
                fixable=True,
                fix_data={"path": bad_path, "target_mode": 0o600},
            )
        )

    # 4. Too many authentication failures (ssh-agent bloat)
    offered_keys = re.findall(r"Offering public key:\s+([^\r\n]+)", text)
    if "Too many authentication failures" in text or "too many authentication failures" in text.lower():
        _add(
            DiagnosisIssue(
                code="TOO_MANY_AUTH_FAILURES",
                severity="error",
                title="Too many authentication failures (too many keys tried)",
                detail=(
                    f"Your client/ssh-agent offered {len(offered_keys) or 'multiple'} keys before the right one, "
                    "hitting the server's MaxAuthTries limit (usually 6)."
                ),
                suggestion=(
                    f"Set `IdentitiesOnly yes` with the exact `IdentityFile` for '{target or 'this host'}', "
                    f"or run: vmssh fix {target or '<host>'} --fix"
                ),
                fixable=True,
                fix_data={"offered_count": len(offered_keys)},
            )
        )

    # 5. Legacy host key algorithm mismatch (old switches, routers, legacy servers)
    hk_m = re.search(r"no matching host key type found\.\s*Their offer:\s*([^\r\n]+)", text, re.IGNORECASE)
    if hk_m:
        offers = [a.strip() for a in hk_m.group(1).split(",") if a.strip()]
        preferred = next((a for a in ("ssh-rsa", "ecdsa-sha2-nistp256", "ssh-dss") if a in offers), offers[0] if offers else "ssh-rsa")
        _add(
            DiagnosisIssue(
                code="LEGACY_HOSTKEY_ALGO",
                severity="error",
                title="No matching host key algorithm (legacy SSH server)",
                detail=f"Modern OpenSSH disabled legacy algorithms; the server only offers: {', '.join(offers)}.",
                suggestion=(
                    f"Add `HostKeyAlgorithms +{preferred}` (and `PubkeyAcceptedAlgorithms +{preferred}`) for this host, "
                    f"or run: vmssh fix {target or '<host>'} --fix"
                ),
                fixable=True,
                fix_data={"option": "HostKeyAlgorithms", "value": f"+{preferred}", "offers": offers},
            )
        )

    # 6. Legacy key exchange algorithm mismatch
    kex_m = re.search(r"no matching key exchange method found\.\s*Their offer:\s*([^\r\n]+)", text, re.IGNORECASE)
    if kex_m:
        offers = [a.strip() for a in kex_m.group(1).split(",") if a.strip()]
        preferred = next(
            (a for a in ("diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1") if a in offers),
            offers[0] if offers else "diffie-hellman-group14-sha1",
        )
        _add(
            DiagnosisIssue(
                code="LEGACY_KEX_ALGO",
                severity="error",
                title="No matching key exchange (KEX) algorithm",
                detail=f"The server only offers legacy KEX algorithms: {', '.join(offers)}.",
                suggestion=f"Add `KexAlgorithms +{preferred}` for this host, or run: vmssh fix {target or '<host>'} --fix",
                fixable=True,
                fix_data={"option": "KexAlgorithms", "value": f"+{preferred}", "offers": offers},
            )
        )

    # 7. Legacy cipher mismatch
    ciph_m = re.search(r"no matching cipher found\.\s*Their offer:\s*([^\r\n]+)", text, re.IGNORECASE)
    if ciph_m:
        offers = [a.strip() for a in ciph_m.group(1).split(",") if a.strip()]
        preferred = offers[0] if offers else "aes128-cbc"
        _add(
            DiagnosisIssue(
                code="LEGACY_CIPHER",
                severity="error",
                title="No matching cipher algorithm",
                detail=f"The server only offers legacy ciphers: {', '.join(offers)}.",
                suggestion=f"Add `Ciphers +{preferred}` for this host, or run: vmssh fix {target or '<host>'} --fix",
                fixable=True,
                fix_data={"option": "Ciphers", "value": f"+{preferred}", "offers": offers},
            )
        )

    # 8. OpenSSH 8.8+ SHA-1 RSA public key rejection
    if "no mutual signature algorithm" in text.lower():
        _add(
            DiagnosisIssue(
                code="LEGACY_PUBKEY_ALGO",
                severity="error",
                title="Legacy ssh-rsa key rejected (no mutual signature algorithm)",
                detail=(
                    "OpenSSH 8.8+ disabled SHA-1 `ssh-rsa` signatures by default, and the remote server "
                    "does not support `rsa-sha2-256`/`rsa-sha2-512`."
                ),
                suggestion=(
                    f"Best fix: switch to an Ed25519 key (`vmssh key gen` + `vmssh copy-id {target or '<host>'}`). "
                    f"Workaround for legacy servers: add `PubkeyAcceptedAlgorithms +ssh-rsa` (`vmssh fix {target or '<host>'} --fix`)."
                ),
                fixable=True,
                fix_data={"option": "PubkeyAcceptedAlgorithms", "value": "+ssh-rsa"},
            )
        )

    # 9. ProxyJump / bastion failure
    pj = str(rcfg.get("proxyjump") or "")
    if (
        "stdio forwarding failed" in text.lower()
        or "connection to unknown port 65535" in text.lower()
        or (pj and pj.lower() != "none" and "kex_exchange_identification" in text.lower())
    ):
        _add(
            DiagnosisIssue(
                code="PROXY_JUMP_FAILED",
                severity="error",
                title=f"ProxyJump bastion connection failed ({pj or 'jump host'})",
                detail="SSH could not establish the tunnel through the configured ProxyJump bastion host.",
                suggestion=f"Diagnose the jump host directly first: vmssh fix {pj or '<bastion>'}",
                fixable=False,
            )
        )

    # 10. Connection reset during handshake (fail2ban / hosts.deny / MaxStartups)
    if (
        "kex_exchange_identification: read: Connection reset by peer" in text
        or "kex_exchange_identification: Connection closed by remote host" in text
    ) and "PROXY_JUMP_FAILED" not in seen_codes:
        _add(
            DiagnosisIssue(
                code="CONNECTION_RESET",
                severity="error",
                title="Server closed connection immediately during SSH handshake",
                detail=(
                    "TCP port is open, but the remote sshd dropped the connection before authentication. "
                    "Common causes: fail2ban IP ban, `/etc/hosts.deny`, `MaxStartups` rate limit, or firewall DPI."
                ),
                suggestion="Check if your IP is banned (fail2ban/firewall) or try from another network/bastion.",
                fixable=False,
            )
        )

    # 11. Permission denied (the #1 SSH error!)
    pd_m = re.search(r"Permission denied\s*\(([^)]+)\)", text)
    if pd_m and "TOO_MANY_AUTH_FAILURES" not in seen_codes:
        methods = [m.strip() for m in pd_m.group(1).split(",") if m.strip()]
        missing_ids = re.findall(r"no such identity:\s*([^\r\n:]+)", text)
        resolved_user = str(rcfg.get("user") or getpass.getuser())
        detail_parts = [f"Server accepted auth methods: {', '.join(methods)}."]
        if offered_keys:
            detail_parts.append(f"Tried {len(offered_keys)} public key(s), none were authorized on the server.")
        else:
            detail_parts.append("No usable public keys were offered (missing key or not loaded in ssh-agent).")
        if missing_ids:
            detail_parts.append(f"Configured IdentityFile(s) not found: {', '.join(missing_ids[:3])}.")

        sug_parts: List[str] = []
        if "password" in methods or "keyboard-interactive" in methods:
            sug_parts.append(f"Install your public key with: vmssh copy-id {target or '<host>'}")
        else:
            sug_parts.append(
                f"Ensure your public key is in remote `~/.ssh/authorized_keys` (and check remote perms: "
                "`chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys && chmod go-w ~`)."
            )
        if resolved_user == getpass.getuser() and resolved_user not in ("root", "ubuntu", "ec2-user", "admin", "debian"):
            sug_parts.append(
                f"Also verify username (currently `{resolved_user}` — cloud/Linux servers often use `ubuntu`, `ec2-user`, `admin`, `debian`, or `root`)."
            )
        if "LEGACY_PUBKEY_ALGO" in seen_codes:
            sug_parts.append("Note: a legacy `ssh-rsa` signature rejection was also detected above.")

        _add(
            DiagnosisIssue(
                code="PERMISSION_DENIED",
                severity="error",
                title=f"Authentication failed: Permission denied ({', '.join(methods)})",
                detail=" ".join(detail_parts),
                suggestion=" ".join(sug_parts),
                fixable=False,
                fix_data={"methods": methods, "offered_keys": offered_keys, "missing_ids": missing_ids},
            )
        )

    # 12. Strict host key verification failed for a new/unknown host
    if "Host key verification failed" in text and "HOST_KEY_CHANGED" not in seen_codes:
        _add(
            DiagnosisIssue(
                code="HOST_KEY_UNKNOWN",
                severity="error",
                title="Host key not in known_hosts (StrictHostKeyChecking=yes)",
                detail="Batch/strict mode refused to connect because this host's key isn't saved in known_hosts yet.",
                suggestion=f"Connect interactively once (`ssh {target or '<host>'}`) or set `StrictHostKeyChecking accept-new`.",
                fixable=False,
            )
        )

    # 13. Network-level errors from ssh stderr
    if "Could not resolve hostname" in text:
        _add(
            DiagnosisIssue(
                code="DNS_FAILED",
                severity="error",
                title="DNS resolution failed",
                detail="Could not resolve the target hostname to an IP address.",
                suggestion="Check the hostname spelling, DNS/VPN connection, or HostName in ~/.ssh/config.",
                fixable=False,
            )
        )
    elif "Connection refused" in text:
        _add(
            DiagnosisIssue(
                code="CONNECTION_REFUSED",
                severity="error",
                title="Connection refused on SSH port",
                detail="The host is reachable, but nothing is accepting connections on that TCP port.",
                suggestion="Verify sshd is running on the server, check the port (`-p`), or run `vmssh bootstrap` for local VMs.",
                fixable=False,
            )
        )
    elif "Operation timed out" in text or "Connection timed out" in text:
        _add(
            DiagnosisIssue(
                code="CONNECTION_TIMEOUT",
                severity="error",
                title="Connection timed out",
                detail="No TCP response received — packets are likely dropped by a firewall/security group or host is offline.",
                suggestion="Check firewall/security group rules (port 22), VPN status, IP address, or whether the VM/server is powered on.",
                fixable=False,
            )
        )

    return issues


def audit_local_ssh(
    cfg: Dict[str, Any], apply_fix: bool = False
) -> Tuple[List[DiagnosisIssue], List[str]]:
    """Audit (and optionally auto-fix) local ~/.ssh hygiene: permissions, agent bloat, keys, config syntax, known_hosts."""
    issues: List[DiagnosisIssue] = []
    fixed_msgs: List[str] = []
    sdir = ssh_dir()

    # 1. ~/.ssh directory permissions
    if sdir.is_dir() and not IS_WINDOWS:
        mode = stat.S_IMODE(sdir.stat().st_mode)
        if mode & 0o077:
            if apply_fix and chmod_safe(sdir, 0o700):
                fixed_msgs.append(f"Fixed {sdir} permissions ({oct(mode)[2:]} -> 0700)")
            else:
                issues.append(DiagnosisIssue(
                    code="SSH_DIR_PERMS",
                    severity="error",
                    title=f"{sdir} permissions are too open ({oct(mode)[2:]})",
                    detail="OpenSSH requires ~/.ssh to be readable/writable only by your user (0700).",
                    suggestion="Run: vmssh fix --fix  (or `chmod 700 ~/.ssh`)",
                    fixable=True,
                ))

    # 2. ~/.ssh/config and config.d permissions
    cfg_files: List[Path] = []
    if ssh_config_path().is_file():
        cfg_files.append(ssh_config_path())
    if ssh_config_d_dir().is_dir():
        if not IS_WINDOWS:
            dmode = stat.S_IMODE(ssh_config_d_dir().stat().st_mode)
            if dmode & 0o077:
                if apply_fix and chmod_safe(ssh_config_d_dir(), 0o700):
                    fixed_msgs.append(f"Fixed {ssh_config_d_dir()} permissions -> 0700")
                else:
                    issues.append(DiagnosisIssue(
                        code="CONFIG_D_PERMS",
                        severity="warn",
                        title=f"{ssh_config_d_dir()} permissions are too open ({oct(dmode)[2:]})",
                        detail="Config directory should be 0700.",
                        suggestion="Run: vmssh fix --fix",
                        fixable=True,
                    ))
        cfg_files.extend(sorted(ssh_config_d_dir().glob("*.conf")))

    for cf in cfg_files:
        if not IS_WINDOWS and cf.is_file():
            cmode = stat.S_IMODE(cf.stat().st_mode)
            if cmode & 0o022:
                if apply_fix and chmod_safe(cf, 0o600):
                    fixed_msgs.append(f"Fixed {cf} permissions ({oct(cmode)[2:]} -> 0600)")
                else:
                    issues.append(DiagnosisIssue(
                        code=f"CFG_PERMS_{cf.name}",
                        severity="error",
                        title=f"SSH config file {cf} is group/world-writable ({oct(cmode)[2:]})",
                        detail="OpenSSH refuses to read config files writable by group or others (`Bad owner or permissions`).",
                        suggestion=f"Run: vmssh fix --fix  (or `chmod 600 {cf}`)",
                        fixable=True,
                    ))

    # 3. Private key permissions, weak keys, missing .pub
    keys = list_ssh_keys()
    for k in keys:
        kp = Path(k["path"])
        if not k["perms_ok"]:
            if apply_fix:
                if IS_WINDOWS:
                    ok, msg = fix_windows_key_acl(kp)
                    if ok:
                        fixed_msgs.append(f"Fixed Windows ACL on {kp}: {msg}")
                elif chmod_safe(kp, 0o600):
                    fixed_msgs.append(f"Fixed private key permissions: {kp} ({k['mode']} -> 0600)")
            else:
                issues.append(DiagnosisIssue(
                    code=f"KEY_PERMS_{k['name']}",
                    severity="error",
                    title=f"Private key '{k['name']}' has insecure permissions ({k['mode']})",
                    detail="OpenSSH ignores private keys accessible by group or others.",
                    suggestion=f"Run: vmssh fix --fix  (or `chmod 600 {kp}`)",
                    fixable=True,
                ))
        if k["weak_reason"]:
            issues.append(DiagnosisIssue(
                code=f"WEAK_KEY_{k['name']}",
                severity="warn",
                title=f"Weak/legacy SSH key: {k['name']} ({k['type']} {k['bits'] or ''})",
                detail=k["weak_reason"],
                suggestion="Generate a modern Ed25519 key: vmssh key gen id_ed25519",
                fixable=False,
            ))
        if not k["pub_exists"]:
            regenerated = False
            if apply_fix and shutil.which("ssh-keygen"):
                # Attempt non-interactive regeneration (only works for unencrypted keys)
                res = subprocess.run(
                    [shutil.which("ssh-keygen") or "ssh-keygen", "-y", "-P", "", "-f", str(kp)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                if res.returncode == 0 and res.stdout.strip():
                    pub = Path(f"{kp}.pub")
                    pub.write_text(res.stdout.strip() + "\n", encoding="utf-8")
                    chmod_safe(pub, 0o644)
                    fixed_msgs.append(f"Regenerated missing public key: {pub}")
                    regenerated = True
            if not regenerated:
                issues.append(DiagnosisIssue(
                    code=f"MISSING_PUB_{k['name']}",
                    severity="warn",
                    title=f"Missing public key file for '{k['name']}' ({k['name']}.pub)",
                    detail="Tools like `vmssh copy-id` and `IdentitiesOnly` work best when the `.pub` file exists alongside the private key.",
                    suggestion=f"Regenerate it with: ssh-keygen -y -f {kp} > {kp}.pub",
                    fixable=True,
                ))

    # 4. ~/.ssh/authorized_keys permissions
    ak = sdir / "authorized_keys"
    if ak.is_file() and not IS_WINDOWS:
        amode = stat.S_IMODE(ak.stat().st_mode)
        if amode & 0o077:
            if apply_fix and chmod_safe(ak, 0o600):
                fixed_msgs.append(f"Fixed {ak} permissions ({oct(amode)[2:]} -> 0600)")
            else:
                issues.append(DiagnosisIssue(
                    code="AUTH_KEYS_PERMS",
                    severity="warn",
                    title=f"{ak} permissions are too open ({oct(amode)[2:]})",
                    detail="StrictModes sshd ignores authorized_keys files writable/readable by group or others.",
                    suggestion="Run: vmssh fix --fix",
                    fixable=True,
                ))

    # 5. ssh-agent bloat check
    _, global_defaults = parse_ssh_config(skip_paths={str(ssh_managed_conf_path())})
    agent_ok, agent_keys = get_agent_keys()
    if agent_ok and len(agent_keys) > 5 and global_defaults.get("identitiesonly", "").lower() != "yes":
        issues.append(DiagnosisIssue(
            code="AGENT_BLOAT",
            severity="warn",
            title=f"ssh-agent has {len(agent_keys)} keys loaded (risk of 'Too many authentication failures')",
            detail=(
                "OpenSSH servers default to MaxAuthTries=6. When >5 keys are loaded in ssh-agent without "
                "`IdentitiesOnly yes`, logins frequently fail with 'Too many authentication failures'."
            ),
            suggestion="Prune unused keys (`ssh-add -D` then re-add needed ones) or set `IdentitiesOnly yes` per host.",
            fixable=False,
        ))

    # 6. ~/.ssh/config syntax check via `ssh -G localhost`
    if ssh_config_path().is_file() and shutil.which("ssh"):
        rcfg = resolve_effective_ssh_config("localhost")
        if "_error" in rcfg:
            issues.append(DiagnosisIssue(
                code="SSH_CONFIG_SYNTAX",
                severity="error",
                title="SSH config syntax or permission error detected",
                detail=rcfg["_error"],
                suggestion=f"Inspect {ssh_config_path()} and included files to fix the reported line.",
                fixable=False,
            ))

    # 7. known_hosts duplicate key conflicts
    for kh in (ssh_system_known_hosts_path(), ssh_known_hosts_path()):
        conflicts = find_known_hosts_conflicts(kh)
        for c in conflicts[:5]:
            issues.append(DiagnosisIssue(
                code=f"KH_CONFLICT_{c['host']}_{c['key_type']}",
                severity="warn",
                title=f"Conflicting {c['key_type']} host keys for '{c['host']}' in {kh.name}",
                detail=f"Lines {c['first_line']} and {c['conflict_line']} define different keys for the same host.",
                suggestion=f"Clean stale entries with: vmssh forget {c['host']}",
                fixable=False,
            ))

    # 8. Resilient defaults check (keepalive / keychain)
    has_keepalive = bool(global_defaults.get("serveraliveinterval"))
    if not has_keepalive:
        issues.append(DiagnosisIssue(
            code="NO_KEEPALIVE",
            severity="info",
            title="No global ServerAliveInterval configured (sessions may freeze on Wi-Fi/NAT drops)",
            detail="Without ServerAliveInterval, idle SSH connections often hang silently behind NATs or after laptop sleep.",
            suggestion="Apply safe global defaults (keepalive + keychain + ControlMaster) with: vmssh fix --defaults",
            fixable=True,
        ))

    return issues, fixed_msgs


def _apply_host_fixes(
    target_alias: str,
    hostname: str,
    port: int,
    issues: Sequence[DiagnosisIssue],
    cfg: Dict[str, Any],
    resolved_cfg: Dict[str, Any],
) -> List[str]:
    """Apply safe local auto-fixes for diagnosed host connection issues."""
    applied: List[str] = []
    hosts_map = cfg.setdefault("hosts", {})

    def _ensure_host_entry() -> Dict[str, Any]:
        key = sanitize_alias(target_alias) if target_alias else sanitize_alias(hostname)
        entry = dict(hosts_map.get(key) or {})
        if not entry.get("hostname") and hostname:
            entry["hostname"] = hostname
        if not entry.get("user") and resolved_cfg.get("user"):
            entry["user"] = resolved_cfg["user"]
        if port != 22 and not entry.get("port"):
            entry["port"] = port
        hosts_map[key] = entry
        return entry

    need_write_hosts = False

    for iss in issues:
        if not iss.fixable:
            continue

        if iss.code in ("UNPROTECTED_KEY", "BAD_CONFIG_PERMS"):
            p = Path(str(iss.fix_data.get("path") or "")).expanduser()
            if p.is_file():
                if IS_WINDOWS:
                    ok, msg = fix_windows_key_acl(p)
                    if ok:
                        applied.append(f"Fixed NTFS ACL on {p}: {msg}")
                elif chmod_safe(p, int(iss.fix_data.get("target_mode", 0o600))):
                    applied.append(f"Fixed permissions on {p} -> 0600")

        elif iss.code == "HOST_KEY_CHANGED":
            kh_candidates = [ssh_system_known_hosts_path(), ssh_known_hosts_path()]
            reported_kh = iss.fix_data.get("known_hosts_file")
            if reported_kh:
                p_kh = Path(str(reported_kh)).expanduser()
                if p_kh not in kh_candidates:
                    kh_candidates.insert(0, p_kh)
            remove_names = [hostname, target_alias]
            if port != 22:
                remove_names.append(f"[{hostname}]:{port}")
            try:
                resolved_ip = socket.gethostbyname(hostname)
                if resolved_ip not in remove_names:
                    remove_names.append(resolved_ip)
                    if port != 22:
                        remove_names.append(f"[{resolved_ip}]:{port}")
            except OSError:
                pass
            for kh in kh_candidates:
                removed = remove_host_key_from_file(kh, remove_names, backup=True)
                if removed:
                    applied.append(f"Removed stale host key(s) for {', '.join(removed)} from {kh} (backup saved)")

        elif iss.code == "TOO_MANY_AUTH_FAILURES":
            entry = _ensure_host_entry()
            entry["identities_only"] = True
            # Ensure a concrete identity file is set if available
            if not entry.get("identity_file"):
                id_files = resolved_cfg.get("identityfile") or []
                for cand in id_files:
                    cp = Path(os.path.expanduser(str(cand)))
                    if cp.is_file():
                        entry["identity_file"] = str(cp)
                        break
            need_write_hosts = True
            applied.append(f"Enabled `IdentitiesOnly yes` for '{target_alias or hostname}' in vmssh-hosts.conf")

        elif iss.code in ("LEGACY_HOSTKEY_ALGO", "LEGACY_KEX_ALGO", "LEGACY_CIPHER", "LEGACY_PUBKEY_ALGO"):
            opt = str(iss.fix_data.get("option") or "")
            val = str(iss.fix_data.get("value") or "")
            if opt and val:
                entry = _ensure_host_entry()
                extra = dict(entry.get("extra_options") or {})
                extra[opt] = val
                if iss.code == "LEGACY_HOSTKEY_ALGO" and val == "+ssh-rsa":
                    extra.setdefault("PubkeyAcceptedAlgorithms", "+ssh-rsa")
                entry["extra_options"] = extra
                need_write_hosts = True
                applied.append(f"Added `{opt} {val}` for '{target_alias or hostname}' in vmssh-hosts.conf")

    if need_write_hosts:
        save_config(cfg)
        write_managed_hosts_conf(cfg)

    return applied


def _run_ssh_verbose_probe(target: str, user: str = "", port: int = 22) -> Tuple[int, str]:
    """Run non-interactive `ssh -vvv` against target to diagnose auth/handshake/host-key failures."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return 127, "ssh client not found on PATH"
    cmd = [
        ssh_bin,
        *_ssh_config_override_args(),
        "-vvv",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=6",
        "-o", "NumberOfPasswordPrompts=0",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
    ]
    if user and "@" not in target:
        cmd.extend(["-l", user])
    if port and port != 22:
        cmd.extend(["-p", str(port)])
    cmd.extend([target, "true"])
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=12.0,
        )
        return res.returncode, res.stderr
    except subprocess.TimeoutExpired as exc:
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, err + "\nOperation timed out"
    except Exception as exc:
        return 1, str(exc)


def diagnose_host(
    target_query: str,
    cfg: Dict[str, Any],
    apply_fix: bool = False,
    json_out: bool = False,
    verbose: bool = False,
) -> int:
    """Run the 6-stage SSH connection diagnostic pipeline (and optional auto-fix + re-test)."""
    hosts = discover_all_hosts(cfg, include_stopped=True, probe_ssh=False)
    matched = match_hosts(hosts, target_query)
    host_entry = matched[0] if len(matched) == 1 else None

    if host_entry:
        ssh_target = host_entry.alias if host_entry.source in ("config", "managed", "vmware") else (host_entry.hostname or host_entry.alias)
        alias_label = host_entry.alias
        fallback_host = host_entry.hostname or host_entry.alias
        fallback_user = host_entry.user
        fallback_port = host_entry.port
    else:
        parsed = parse_target_spec(target_query)
        ssh_target = f"{parsed['user']}@{parsed['hostname']}" if parsed["user"] else parsed["hostname"]
        alias_label = target_query
        fallback_host = parsed["hostname"]
        fallback_user = parsed["user"]
        fallback_port = parsed["port"] or 22

    # Stage 1: Effective OpenSSH config resolution
    rcfg = resolve_effective_ssh_config(ssh_target)
    eff_host = str(rcfg.get("hostname") or fallback_host)
    eff_user = str(rcfg.get("user") or fallback_user or getpass.getuser())
    eff_port_s = str(rcfg.get("port") or fallback_port)
    eff_port = int(eff_port_s) if eff_port_s.isdigit() else fallback_port
    eff_jump = str(rcfg.get("proxyjump") or "")
    if eff_jump.lower() == "none":
        eff_jump = ""

    if not json_out:
        print(c_bold(f"Diagnosing SSH connection -> {alias_label}"))
        print(f"  Target     : {eff_user}@{eff_host}:{eff_port}" + (f"  (via {eff_jump})" if eff_jump else ""))
        id_files = [os.path.expanduser(str(x)) for x in (rcfg.get("identityfile") or [])]
        existing_ids = [x for x in id_files if Path(x).is_file()]
        if existing_ids:
            print(f"  Keys       : {', '.join(existing_ids[:3])}" + (f" (+{len(existing_ids)-3} more)" if len(existing_ids) > 3 else ""))
        print()

    report: Dict[str, Any] = {
        "target": alias_label,
        "resolved_host": eff_host,
        "resolved_user": eff_user,
        "resolved_port": eff_port,
        "proxy_jump": eff_jump,
        "dns_ips": [],
        "tcp_reachable": None,
        "latency_ms": None,
        "ssh_banner": "",
        "ssh_ok": False,
        "issues": [],
        "fixes_applied": [],
    }

    all_issues: List[DiagnosisIssue] = []

    if "_error" in rcfg:
        parsed_cfg_issues = analyze_ssh_debug_output(str(rcfg["_error"]), resolved_cfg={}, target=alias_label)
        if parsed_cfg_issues:
            all_issues.extend(parsed_cfg_issues)
        else:
            all_issues.append(DiagnosisIssue(
                code="SSH_CONFIG_SYNTAX",
                severity="error",
                title="SSH config error",
                detail=rcfg["_error"],
                suggestion="Fix the syntax or permissions error in ~/.ssh/config.",
                fixable=False,
            ))

    # Stage 2 & 3: DNS + TCP + SSH Banner (skip direct TCP if behind ProxyJump)
    if not eff_jump:
        try:
            infos = socket.getaddrinfo(eff_host, eff_port, type=socket.SOCK_STREAM)
            ips = sorted({info[4][0] for info in infos})
            report["dns_ips"] = ips
            if not json_out:
                log_ok(f"DNS resolved {eff_host} -> {', '.join(ips[:4])}")
        except socket.gaierror as exc:
            all_issues.append(DiagnosisIssue(
                code="DNS_FAILED",
                severity="error",
                title=f"Cannot resolve hostname '{eff_host}'",
                detail=str(exc),
                suggestion="Check the hostname spelling, VPN/DNS settings, or HostName in ~/.ssh/config.",
                fixable=False,
            ))
            if not json_out:
                log_fail(f"DNS lookup failed for '{eff_host}': {exc}")

        if not all_issues:
            ok, lat, banner, err_kind = probe_ssh_endpoint(eff_host, eff_port, timeout=3.0, grab_banner=True)
            report["tcp_reachable"] = ok
            report["latency_ms"] = round(lat, 1) if lat is not None else None
            report["ssh_banner"] = banner
            if ok:
                ms_s = f"{lat:.1f}ms" if lat is not None else ""
                if not json_out:
                    log_ok(f"TCP {eff_host}:{eff_port} reachable ({ms_s})" + (f" — {banner}" if banner else ""))
                if banner and not banner.startswith("SSH-"):
                    all_issues.append(DiagnosisIssue(
                        code="NOT_SSH_SERVICE",
                        severity="error",
                        title=f"Port {eff_port} is not speaking SSH",
                        detail=f"Received non-SSH banner: {banner[:80]}",
                        suggestion="Verify the SSH port number (`-p` / `Port` in ~/.ssh/config).",
                        fixable=False,
                    ))
            else:
                if err_kind == "refused":
                    all_issues.append(DiagnosisIssue(
                        code="CONNECTION_REFUSED",
                        severity="error",
                        title=f"Connection refused on {eff_host}:{eff_port}",
                        detail="The host is reachable on the network, but no SSH daemon is listening on this port.",
                        suggestion=(
                            f"Start sshd on the server or check the port."
                            + (f" For this VM, try: vmssh bootstrap {host_entry.alias}" if host_entry and host_entry.source == "vmware" else "")
                        ),
                        fixable=False,
                    ))
                else:
                    all_issues.append(DiagnosisIssue(
                        code="CONNECTION_TIMEOUT",
                        severity="error",
                        title=f"TCP {eff_host}:{eff_port} timed out / unreachable",
                        detail="Packets were dropped or no route to host exists.",
                        suggestion="Check firewall/security group rules, VPN connection, host power state, or IP address.",
                        fixable=False,
                    ))
                if not json_out:
                    log_fail(f"TCP {eff_host}:{eff_port} failed ({err_kind})")

    # Stage 4 & 5: Deep `ssh -vvv` probe & trace analysis (when TCP succeeded or behind ProxyJump)
    if not all_issues:
        rc, stderr_out = _run_ssh_verbose_probe(
            ssh_target,
            user=fallback_user if not host_entry else "",
            port=eff_port if not host_entry else 22,
        )
        if verbose and not json_out:
            print(c_dim("--- ssh -vvv trace ---"))
            print(c_dim(stderr_out[-4000:]))
            print(c_dim("--- end trace ---"))

        if rc == 0:
            report["ssh_ok"] = True
            if not json_out:
                log_ok(f"SSH authentication & connection to '{alias_label}' succeeded!")
        else:
            parsed_issues = analyze_ssh_debug_output(stderr_out, resolved_cfg=rcfg, target=alias_label)
            if not parsed_issues:
                # Provide last meaningful stderr line
                tail = [ln.strip() for ln in stderr_out.splitlines() if ln.strip() and not ln.strip().startswith("debug")]
                parsed_issues.append(DiagnosisIssue(
                    code="SSH_UNKNOWN_ERROR",
                    severity="error",
                    title=f"SSH failed (exit {rc})",
                    detail=tail[-1] if tail else "Connection failed with no specific error line.",
                    suggestion=f"Re-run with `vmssh fix {alias_label} -v` to inspect the full ssh -vvv trace.",
                    fixable=False,
                ))
            all_issues.extend(parsed_issues)

    # Stage 6: Apply fixes if requested, then re-test
    applied_fixes: List[str] = []
    if apply_fix and all_issues:
        applied_fixes = _apply_host_fixes(alias_label, eff_host, eff_port, all_issues, cfg, rcfg)
        report["fixes_applied"] = applied_fixes
        if applied_fixes and not json_out:
            print()
            for msg in applied_fixes:
                log_ok(f"Auto-fixed: {msg}")
            log_info("Re-testing SSH connection after auto-fix ...")
        if applied_fixes:
            had_hk_fix = any(i.code == "HOST_KEY_CHANGED" for i in all_issues)
            rc2, stderr2 = _run_ssh_verbose_probe(
                ssh_target,
                user=fallback_user if not host_entry else "",
                port=eff_port if not host_entry else 22,
            )
            if rc2 == 0:
                report["ssh_ok"] = True
                all_issues = []
                if not json_out:
                    log_ok(f"Verified! SSH to '{alias_label}' now works.")
            else:
                all_issues = analyze_ssh_debug_output(stderr2, resolved_cfg=resolve_effective_ssh_config(ssh_target), target=alias_label)
                if had_hk_fix and all(i.code == "HOST_KEY_UNKNOWN" for i in all_issues):
                    report["ssh_ok"] = True
                    all_issues = []
                    if not json_out:
                        log_ok(f"Stale host key removed! Connect interactively once (`vmssh {alias_label}`) to verify and accept the new fingerprint.")

    report["issues"] = [i.to_dict() for i in all_issues]

    if json_out:
        print(json.dumps(report, indent=2))
        return 0 if report["ssh_ok"] else 1

    if all_issues:
        print()
        print(c_bold("Diagnosed Issue(s):"))
        for iss in all_issues:
            badge = c_red("[FAIL]") if iss.severity == "error" else (c_yellow("[WARN]") if iss.severity == "warn" else c_cyan("[INFO]"))
            fix_tag = c_green(" [auto-fixable]") if iss.fixable else ""
            print(f"  {badge} {c_bold(iss.title)}{fix_tag}")
            print(f"         {iss.detail}")
            print(f"         {c_cyan('Fix:')} {iss.suggestion}")
        if any(i.fixable for i in all_issues) and not apply_fix:
            print()
            log_info(f"Run `vmssh fix {alias_label} --fix` to apply automatic local fixes.")
        return 1

    return 0


# ---------------------------------------------------------------------------
# Managed Port Forwarding & Tunnels (`vmssh tunnel`)
# ---------------------------------------------------------------------------


def parse_tunnel_spec(
    kind: str, spec: str, bind_addr: str = "127.0.0.1"
) -> Dict[str, Any]:
    """
    Parse human-friendly tunnel specs:
      local:
        '5432'                     -> 127.0.0.1:5432 -> 127.0.0.1:5432
        '15432:5432'               -> 127.0.0.1:15432 -> 127.0.0.1:5432
        '15432:db.internal:5432'   -> 127.0.0.1:15432 -> db.internal:5432
        '0.0.0.0:15432:db:5432'    -> 0.0.0.0:15432 -> db:5432
      remote:
        '8080'                     -> remote 127.0.0.1:8080 -> local 127.0.0.1:8080
        '8080:3000'                -> remote 127.0.0.1:8080 -> local 127.0.0.1:3000
        '8080:127.0.0.1:3000'      -> remote 127.0.0.1:8080 -> local 127.0.0.1:3000
        '0.0.0.0:8080:127.0.0.1:3000'
      socks:
        '1080' (or '')             -> SOCKS5 proxy on 127.0.0.1:1080
    """
    s = spec.strip()
    if kind == "socks":
        if not s:
            return {"bind": bind_addr, "local_port": 1080, "ssh_flag": "-D", "ssh_arg": f"{bind_addr}:1080", "display": f"SOCKS5 {bind_addr}:1080"}
        if ":" in s:
            b, p_s = s.rsplit(":", 1)
            if not p_s.isdigit():
                raise ValueError(f"Invalid SOCKS port spec: {spec}")
            port = int(p_s)
            return {"bind": b, "local_port": port, "ssh_flag": "-D", "ssh_arg": f"{b}:{port}", "display": f"SOCKS5 {b}:{port}"}
        if not s.isdigit():
            raise ValueError(f"Invalid SOCKS port: {spec}")
        port = int(s)
        return {"bind": bind_addr, "local_port": port, "ssh_flag": "-D", "ssh_arg": f"{bind_addr}:{port}", "display": f"SOCKS5 {bind_addr}:{port}"}

    parts = s.split(":")
    if kind == "local":
        if len(parts) == 1 and parts[0].isdigit():
            lp = rp = int(parts[0])
            b, rh = bind_addr, "127.0.0.1"
        elif len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            b, lp, rh, rp = bind_addr, int(parts[0]), "127.0.0.1", int(parts[1])
        elif len(parts) == 3 and parts[0].isdigit() and parts[2].isdigit():
            b, lp, rh, rp = bind_addr, int(parts[0]), parts[1], int(parts[2])
        elif len(parts) == 4 and parts[1].isdigit() and parts[3].isdigit():
            b, lp, rh, rp = parts[0], int(parts[1]), parts[2], int(parts[3])
        else:
            raise ValueError(f"Invalid local tunnel spec '{spec}'. Examples: 5432, 15432:5432, 15432:db.internal:5432")
        return {
            "bind": b,
            "local_port": lp,
            "target_host": rh,
            "target_port": rp,
            "ssh_flag": "-L",
            "ssh_arg": f"{b}:{lp}:{rh}:{rp}",
            "display": f"{b}:{lp} -> {rh}:{rp}",
        }

    if kind == "remote":
        if len(parts) == 1 and parts[0].isdigit():
            r_port = l_port = int(parts[0])
            b, lh = bind_addr, "127.0.0.1"
        elif len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            b, r_port, lh, l_port = bind_addr, int(parts[0]), "127.0.0.1", int(parts[1])
        elif len(parts) == 3 and parts[0].isdigit() and parts[2].isdigit():
            b, r_port, lh, l_port = bind_addr, int(parts[0]), parts[1], int(parts[2])
        elif len(parts) == 4 and parts[1].isdigit() and parts[3].isdigit():
            b, r_port, lh, l_port = parts[0], int(parts[1]), parts[2], int(parts[3])
        else:
            raise ValueError(f"Invalid remote tunnel spec '{spec}'. Examples: 8080:3000, 8080:127.0.0.1:3000")
        return {
            "bind": b,
            "remote_port": r_port,
            "local_host": lh,
            "local_port": l_port,
            "ssh_flag": "-R",
            "ssh_arg": f"{b}:{r_port}:{lh}:{l_port}",
            "display": f"remote {b}:{r_port} -> {lh}:{l_port}",
        }

    raise ValueError(f"Unknown tunnel kind: {kind}")


def is_local_port_in_use(bind_addr: str, port: int) -> bool:
    addr = "127.0.0.1" if bind_addr in ("", "0.0.0.0", "*") else bind_addr
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            return s.connect_ex((addr, port)) == 0
    except OSError:
        return False


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if IS_WINDOWS:
        try:
            res = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=3.0,
            )
            return str(pid) in res.stdout
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def terminate_pid(pid: int) -> bool:
    if not is_pid_alive(pid):
        return False
    if IS_WINDOWS:
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except Exception:
            return False
    try:
        os.kill(pid, signal.SIGTERM)
        for _ in range(15):
            if not is_pid_alive(pid):
                return True
            time.sleep(0.1)
        os.kill(pid, signal.SIGKILL)
        return True
    except OSError:
        return False


def load_tunnels() -> Dict[str, Any]:
    path = tunnels_state_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_tunnels(data: Dict[str, Any]) -> None:
    p = tunnels_state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def _format_uptime(started_ts: float) -> str:
    delta = max(0, int(time.time() - started_ts))
    if delta < 60:
        return f"{delta}s"
    if delta < 3600:
        return f"{delta // 60}m {delta % 60}s"
    hours = delta // 3600
    mins = (delta % 3600) // 60
    return f"{hours}h {mins}m"


def _build_ssh_cmd_for_host(
    host: HostEntry,
    cfg: Dict[str, Any],
    user_override: Optional[str] = None,
    port_override: Optional[int] = None,
    extra_opts: Optional[Sequence[str]] = None,
    for_tunnel: bool = False,
) -> List[str]:
    """Build an `ssh` command respecting ~/.ssh/config for static hosts and explicit options for dynamic/adhoc hosts."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        raise RuntimeError("`ssh` client not found on PATH.")
    cmd = [ssh_bin, *_ssh_config_override_args()]

    if for_tunnel:
        cmd.extend([
            "-N",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
        ])
    else:
        cmd.extend(["-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3"])

    if extra_opts:
        cmd.extend(extra_opts)

    # For hosts defined in ~/.ssh/config or vmssh-hosts.conf, pass the alias directly so OpenSSH applies ProxyJump, keys, etc.
    if host.source in ("config", "managed"):
        if user_override:
            cmd.extend(["-l", user_override])
        if port_override:
            cmd.extend(["-p", str(port_override)])
        cmd.append(host.alias)
        return cmd

    # For dynamically discovered VMs/containers or ad-hoc hosts
    if host.source in ("vmware", "docker", "vbox", "multipass", "utm"):
        cmd.extend(["-o", f"StrictHostKeyChecking={cfg.get('strict_host_key_checking', 'accept-new')}"])
        cmd.extend(["-o", f"UserKnownHostsFile={ssh_known_hosts_path()}"])
        if host.identity_file and Path(host.identity_file).expanduser().is_file():
            cmd.extend(["-i", str(Path(host.identity_file).expanduser())])

    port = port_override or host.port
    if port != 22:
        cmd.extend(["-p", str(port)])
    user = user_override or host.user
    target = f"{user}@{host.hostname}" if user else str(host.hostname)
    cmd.append(target)
    return cmd


# Keep v1 internal helper name for any callers/tests
def _build_ssh_base_cmd(vm: HostEntry, cfg: Dict[str, Any], user_override: Optional[str] = None) -> List[str]:
    return _build_ssh_cmd_for_host(vm, cfg, user_override=user_override)


def cmd_tunnel_worker(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    """Internal background watchdog loop for managed auto-reconnecting tunnels."""
    name = args.name
    log_path = Path(args.log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    ssh_cmd = json.loads(base64.b64decode(args.cmd_b64).decode("utf-8"))
    auto_reconnect = bool(args.reconnect)

    child_proc: Optional[subprocess.Popen] = None
    stopping = False

    def _log(msg: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        try:
            with log_path.open("a", encoding="utf-8") as f:
                f.write(f"[{ts}] {msg}\n")
        except OSError:
            pass

    def _handle_stop(signum: int, _frame: Any) -> None:
        nonlocal stopping
        stopping = True
        _log(f"Received signal {signum}; shutting down tunnel '{name}'.")
        if child_proc and child_proc.poll() is None:
            try:
                child_proc.terminate()
            except OSError:
                pass

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    backoff = 2.0
    attempt = 0
    while not stopping:
        attempt += 1
        _log(f"Starting tunnel '{name}' (attempt {attempt}): {' '.join(ssh_cmd)}")
        started = time.monotonic()
        try:
            with log_path.open("a", encoding="utf-8") as lf:
                child_proc = subprocess.Popen(ssh_cmd, stdout=lf, stderr=lf)
                rc = child_proc.wait()
        except Exception as exc:
            _log(f"Failed to launch ssh: {exc}")
            rc = 1

        if stopping:
            break

        ran_for = time.monotonic() - started
        _log(f"Tunnel '{name}' exited with code {rc} after {ran_for:.1f}s.")
        if not auto_reconnect:
            break
        # Reset backoff if tunnel stayed up for >= 30s
        if ran_for >= 30.0:
            backoff = 2.0
        _log(f"Reconnecting in {backoff:.0f}s ...")
        sleep_end = time.monotonic() + backoff
        while not stopping and time.monotonic() < sleep_end:
            time.sleep(0.25)
        backoff = min(30.0, backoff * 2.0)

    return 0


def cmd_tunnel(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    action = args.tunnel_action

    if action in ("ls", "list", "status"):
        tunnels = load_tunnels()
        if not tunnels:
            log_info("No managed tunnels found. Start one with: vmssh tunnel <host> <local_port>:<remote_port> -d")
            return 0
        headers = ["NAME", "TYPE", "HOST", "MAPPING", "PID", "STATUS", "UPTIME", "RECONNECT"]
        rows: List[List[str]] = []
        for name, info in sorted(tunnels.items()):
            pid = int(info.get("pid") or 0)
            alive = is_pid_alive(pid)
            kind = str(info.get("kind") or "local")
            local_port = info.get("local_port")
            bind_addr = str(info.get("bind") or "127.0.0.1")
            if alive:
                if kind in ("local", "socks") and local_port and not is_local_port_in_use(bind_addr, int(local_port)):
                    st = c_yellow("CONNECTING")
                else:
                    st = c_green("ACTIVE")
            else:
                st = c_red("STOPPED")
            uptime = _format_uptime(float(info.get("started_at") or time.time())) if alive else "-"
            rows.append([
                name,
                kind,
                str(info.get("host") or "-"),
                str(info.get("display") or "-"),
                str(pid) if pid else "-",
                st,
                uptime,
                "yes" if info.get("reconnect") else "no",
            ])
        print_table(headers, rows)
        return 0

    if action == "stop":
        tunnels = load_tunnels()
        target = args.name
        if not target:
            log_fail("Specify a tunnel name or `all`: vmssh tunnel stop <name|all>")
            return 2
        if target.lower() == "all":
            stopped = 0
            for name, info in list(tunnels.items()):
                pid = int(info.get("pid") or 0)
                if pid:
                    terminate_pid(pid)
                stopped += 1
            save_tunnels({})
            log_ok(f"Stopped {stopped} tunnel(s).")
            return 0
        if target not in tunnels:
            log_fail(f"No managed tunnel named '{target}'. Run `vmssh tunnel ls` to view tunnels.")
            return 1
        pid = int(tunnels[target].get("pid") or 0)
        if pid:
            terminate_pid(pid)
        del tunnels[target]
        save_tunnels(tunnels)
        log_ok(f"Stopped tunnel '{target}'.")
        return 0

    if action == "logs":
        tunnels = load_tunnels()
        name = args.name
        if not name:
            log_fail("Specify a tunnel name: vmssh tunnel logs <name>")
            return 2
        log_file = Path(tunnels[name]["log_file"]) if name in tunnels and tunnels[name].get("log_file") else (tunnels_log_dir() / f"{name}.log")
        if not log_file.is_file():
            log_fail(f"No log file found for tunnel '{name}' ({log_file}).")
            return 1
        lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
        tail_n = getattr(args, "lines", 40) or 40
        for ln in lines[-tail_n:]:
            print(ln)
        return 0

    # Create a tunnel: local | remote | socks
    hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=False)
    host = resolve_single_host(hosts, args.host, cfg=cfg, allow_adhoc=True)
    if not host:
        return 1
    if not host.hostname:
        log_fail(f"Host '{host.alias}' has no resolved IP/hostname.")
        return 1

    try:
        spec = parse_tunnel_spec(action, args.spec or "", bind_addr=args.bind)
    except ValueError as exc:
        log_fail(str(exc))
        return 2

    if action in ("local", "socks"):
        lp = int(spec["local_port"])
        if is_local_port_in_use(spec["bind"], lp):
            log_fail(f"Local port {spec['bind']}:{lp} is already in use. Choose a different local port.")
            return 1

    default_port_label = spec.get("local_port") or spec.get("remote_port") or "tun"
    tun_name = sanitize_alias(args.name or f"{host.alias}-{action}-{default_port_label}")
    ssh_cmd = _build_ssh_cmd_for_host(
        host,
        cfg,
        user_override=args.user,
        extra_opts=[spec["ssh_flag"], spec["ssh_arg"]],
        for_tunnel=True,
    )

    if not args.bg:
        log_info(f"Opening {action} tunnel {c_bold(tun_name)} via {c_bold(host.alias)}: {spec['display']}")
        log_info("Press Ctrl+C to close (tip: pass `-d` to run in background with auto-reconnect).")
        return subprocess.call(ssh_cmd)

    # Background managed tunnel with watchdog
    tunnels = load_tunnels()
    if tun_name in tunnels and is_pid_alive(int(tunnels[tun_name].get("pid") or 0)):
        log_fail(f"Tunnel '{tun_name}' is already running (PID {tunnels[tun_name]['pid']}). Stop it first or pick another `--name`.")
        return 1

    log_dir = tunnels_log_dir()
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"{tun_name}.log"
    cmd_b64 = base64.b64encode(json.dumps(ssh_cmd).encode("utf-8")).decode("ascii")

    worker_cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "_tunnel-worker",
        "--name", tun_name,
        "--log-file", str(log_file),
        "--cmd-b64", cmd_b64,
    ]
    if not args.no_reconnect:
        worker_cmd.append("--reconnect")

    popen_kwargs: Dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if IS_WINDOWS:
        popen_kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(worker_cmd, **popen_kwargs)

    tunnels[tun_name] = {
        "name": tun_name,
        "kind": action,
        "host": host.alias,
        "display": spec["display"],
        "bind": spec["bind"],
        "local_port": spec.get("local_port"),
        "remote_port": spec.get("remote_port"),
        "pid": proc.pid,
        "started_at": time.time(),
        "reconnect": not args.no_reconnect,
        "log_file": str(log_file),
    }
    save_tunnels(tunnels)

    # Brief wait to verify worker stays up
    time.sleep(0.5)
    if not is_pid_alive(proc.pid):
        log_fail(f"Tunnel '{tun_name}' exited immediately. Check logs: vmssh tunnel logs {tun_name}")
        return 1

    log_ok(f"Started background tunnel '{tun_name}' (PID {proc.pid}): {spec['display']} via {host.alias}")
    log_info(f"Check status: `vmssh tunnel ls` | Logs: `vmssh tunnel logs {tun_name}` | Stop: `vmssh tunnel stop {tun_name}`")
    return 0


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
CONN_USER="$(whoami)"
if [ "$(id -u)" -eq 0 ]; then
  ALT_USER="${{SUDO_USER:-}}"
  if [ -z "$ALT_USER" ] || [ "$ALT_USER" = "root" ]; then
    ALT_USER="$(awk -F: '$3 >= 1000 && $3 < 65000 && $7 !~ /(nologin|false)$/ {{print $1; exit}}' /etc/passwd 2>/dev/null || true)"
  fi
  if [ -n "$ALT_USER" ] && [ "$ALT_USER" != "root" ]; then
    ALT_HOME="$(eval echo "~$ALT_USER" 2>/dev/null || echo "/home/$ALT_USER")"
    if [ -d "$ALT_HOME" ]; then
      mkdir -p "$ALT_HOME/.ssh"
      touch "$ALT_HOME/.ssh/authorized_keys"
      grep -qxF "$PUBKEY" "$ALT_HOME/.ssh/authorized_keys" || printf '%s\\n' "$PUBKEY" >> "$ALT_HOME/.ssh/authorized_keys"
      chown -R "$ALT_USER:$ALT_USER" "$ALT_HOME/.ssh" 2>/dev/null || true
      chmod 700 "$ALT_HOME/.ssh" && chmod 600 "$ALT_HOME/.ssh/authorized_keys"
      if grep -Eq '^[[:space:]]*PermitRootLogin[[:space:]]+no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then
        CONN_USER="$ALT_USER"
      fi
    fi
  fi
fi
GUEST_IP="$(hostname -I 2>/dev/null | awk '{{print $1}}')"
[ -n "$GUEST_IP" ] || GUEST_IP="$(ip -4 addr show scope global 2>/dev/null | awk '/inet /{{sub(/\\/.*/, "", $2); print $2; exit}}')"
echo "VMSSH_BOOTSTRAP_OK"
[ -n "$GUEST_IP" ] && echo "VMSSH_CONNECT: $CONN_USER@$GUEST_IP" || true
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
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {{ $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' }} | Select-Object -First 1 -ExpandProperty IPAddress)
Write-Output 'VMSSH_BOOTSTRAP_OK'
if ($ip) {{ Write-Output "VMSSH_CONNECT: $env:USERNAME@$ip" }}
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
# Subcommand Implementations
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

    if getattr(args, "defaults", False):
        dp = write_ssh_defaults_conf(cfg)
        log_ok(f"Installed resilient SSH defaults: {dp}")

    dyn = discover_dynamic_hosts(cfg, include_stopped=False, probe_ssh=True)
    if dyn:
        sync_ssh_config(dyn, cfg)

    all_hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=True)
    if all_hosts:
        print()
        print_host_table(all_hosts)
    else:
        log_info("Tip: Add any server with `vmssh add prod ubuntu@1.2.3.4` or run `vmssh doctor` to audit your SSH setup.")
    return 0


def cmd_list(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    hosts = discover_all_hosts(
        cfg,
        include_stopped=args.all,
        probe_ssh=not args.no_probe,
        include_tailscale=getattr(args, "tailscale", False),
        source_filter=getattr(args, "source", None),
    )
    if getattr(args, "tag", None):
        wanted_tag = args.tag.lstrip("@").strip().lower()
        hosts = [h for h in hosts if wanted_tag in [t.lower() for t in h.tags]]

    if args.sync:
        dyn = [h for h in hosts if h.source in ("vmware", "docker", "vbox", "multipass", "utm", "tailscale")]
        sync_ssh_config(dyn, cfg, quiet=args.json)

    if args.json:
        print(json.dumps([h.to_dict() for h in hosts], indent=2))
        return 0
    print_host_table(hosts)
    return 0


def cmd_sync(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    dyn = discover_dynamic_hosts(
        cfg,
        include_stopped=False,
        probe_ssh=not args.no_probe,
        wait_ip=args.wait,
        include_tailscale=getattr(args, "tailscale", False),
    )
    sync_ssh_config(dyn, cfg, quiet=args.quiet)
    if not args.quiet:
        if dyn:
            print_host_table(dyn)
        else:
            log_info("No local VMs or SSH-enabled containers detected (checked: " + ", ".join(enabled_providers(cfg, getattr(args, "tailscale", False))) + ").")
    return 0


def cmd_add(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    alias = sanitize_alias(args.alias)
    parsed = parse_target_spec(args.target)
    hostname = parsed["hostname"]
    if not hostname:
        log_fail(f"Could not parse hostname from '{args.target}'.")
        return 2

    hosts_map = cfg.setdefault("hosts", {})
    existing = dict(hosts_map.get(alias) or {})
    prev_hostname = existing.get("hostname")
    existing["hostname"] = hostname
    user = args.user or parsed["user"] or existing.get("user") or ""
    if user:
        existing["user"] = user
    fallback_port = existing.get("port") if prev_hostname == hostname else None
    port = args.port or parsed["port"] or fallback_port or 22
    existing["port"] = int(port)
    if args.key:
        existing["identity_file"] = str(Path(args.key).expanduser())
    if args.identities_only:
        existing["identities_only"] = True
    if args.jump:
        existing["proxy_jump"] = args.jump
    if args.forward_agent:
        existing["forward_agent"] = True
    if args.desc:
        existing["description"] = args.desc
    if args.legacy:
        existing["legacy_compat"] = True
    if args.local_forward:
        fwds = list(existing.get("local_forwards") or [])
        for lf in args.local_forward:
            try:
                sp = parse_tunnel_spec("local", lf)
                entry_str = f"{sp['bind']}:{sp['local_port']} {sp['target_host']}:{sp['target_port']}"
                if entry_str not in fwds:
                    fwds.append(entry_str)
            except ValueError as exc:
                log_fail(str(exc))
                return 2
        existing["local_forwards"] = fwds
    if args.tag:
        tags = list(existing.get("tags") or [])
        for raw_t in args.tag:
            for t in raw_t.split(","):
                tc = t.lstrip("@").strip().lower()
                if tc and tc not in tags:
                    tags.append(tc)
        existing["tags"] = tags

    hosts_map[alias] = existing
    save_config(cfg)
    out = write_managed_hosts_conf(cfg)
    tgt_disp = f"{user + '@' if user else ''}{hostname}" + (f":{port}" if int(port) != 22 else "")
    log_ok(f"Saved host '{alias}' ({tgt_disp}) -> {out}")
    if alias in KNOWN_SUBCOMMANDS:
        log_warn(f"'{alias}' is also a vmssh subcommand — connect with `ssh {alias}` or `vmssh ssh {alias}`.")
    else:
        log_info(f"Connect anytime with: `ssh {alias}` or `vmssh {alias}`")
    return 0


def cmd_rm(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    alias = sanitize_alias(args.alias)
    hosts_map = cfg.get("hosts", {})
    raw_match = args.alias if args.alias in hosts_map else (alias if alias in hosts_map else None)
    if raw_match:
        del hosts_map[raw_match]
        cfg.get("host_tags", {}).pop(raw_match, None)
        save_config(cfg)
        write_managed_hosts_conf(cfg)
        log_ok(f"Removed managed host '{raw_match}' from {ssh_hosts_conf_path()}")
        return 0

    # Check if it lives in hand-written ~/.ssh/config
    static_hosts, _ = parse_ssh_config(skip_paths={str(ssh_managed_conf_path())})
    found = [h for h in static_hosts if h.alias.lower() == args.alias.lower()]
    if found:
        log_warn(f"Host '{args.alias}' is defined in {found[0].config_file} (not managed by `vmssh add`).")
        log_info("Edit that file directly to remove it so vmssh never clobbers your hand-written SSH config.")
        return 1

    log_fail(f"No managed host named '{args.alias}'.")
    return 1


def cmd_show(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    hosts = discover_all_hosts(cfg, include_stopped=True, probe_ssh=False)
    host = resolve_single_host(hosts, args.target, cfg=cfg, allow_adhoc=True)
    if not host:
        return 1

    ssh_target = host.alias if host.source in ("config", "managed", "vmware") else (host.hostname or host.alias)
    rcfg = resolve_effective_ssh_config(ssh_target)
    eff_host = str(rcfg.get("hostname") or host.hostname or "")
    eff_port_s = str(rcfg.get("port") or host.port)
    eff_port = int(eff_port_s) if eff_port_s.isdigit() else host.port
    eff_user = str(rcfg.get("user") or host.user or getpass.getuser())

    print(c_bold(f"Host: {host.alias}") + f"  [{format_source_badge(host.source)}]")
    print(f"  HostName       : {eff_host or '-'}")
    print(f"  User           : {eff_user}")
    print(f"  Port           : {eff_port}")
    if host.tags:
        print(f"  Tags           : {', '.join('@' + t for t in host.tags)}")
    if host.description:
        print(f"  Description    : {host.description}")
    if host.config_file:
        print(f"  Config File    : {host.config_file}")
    if host.vmx_path:
        print(f"  VMX Path       : {host.vmx_path}")
    pj = rcfg.get("proxyjump") or host.proxy_jump
    if pj and str(pj).lower() != "none":
        print(f"  ProxyJump      : {pj}")
    id_files = [os.path.expanduser(str(x)) for x in (rcfg.get("identityfile") or [])]
    if id_files:
        existing_ids = [x for x in id_files if Path(x).is_file()]
        print(f"  IdentityFile   : {', '.join(existing_ids) if existing_ids else id_files[0] + ' (missing)'}")
    if rcfg.get("identitiesonly"):
        print(f"  IdentitiesOnly : {rcfg['identitiesonly']}")
    if rcfg.get("serveraliveinterval"):
        print(f"  KeepAlive      : interval={rcfg['serveraliveinterval']}s count={rcfg.get('serveralivecountmax', '?')}")

    if eff_host and not (pj and str(pj).lower() != "none"):
        ok, lat, banner, err = probe_ssh_endpoint(eff_host, eff_port, timeout=2.5, grab_banner=True)
        if ok:
            ms_s = f"{lat:.1f}ms" if lat is not None else "?"
            print(f"  Live Probe     : {c_green('REACHABLE')} ({ms_s})" + (f"  {c_dim(banner)}" if banner else ""))
        else:
            print(f"  Live Probe     : {c_red('UNREACHABLE')} ({err})")
    return 0


def cmd_tag(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    hosts = discover_all_hosts(cfg, include_stopped=True, probe_ssh=False)
    host = resolve_single_host(hosts, args.target, cfg=cfg, allow_adhoc=False)
    if not host:
        return 1

    new_tags: List[str] = []
    for raw in args.tags:
        for t in raw.split(","):
            tc = t.lstrip("@").strip().lower()
            if tc:
                new_tags.append(tc)

    tag_store = cfg.setdefault("host_tags", {})
    current = list(dict.fromkeys([t.lower() for t in (tag_store.get(host.alias) or host.tags)]))

    if args.rm:
        updated = [t for t in current if t not in new_tags]
    else:
        updated = list(dict.fromkeys(current + new_tags))

    if updated:
        tag_store[host.alias] = updated
    else:
        tag_store.pop(host.alias, None)

    # Also mirror into managed host config if managed
    if host.alias in cfg.get("hosts", {}):
        cfg["hosts"][host.alias]["tags"] = updated
        write_managed_hosts_conf(cfg)

    save_config(cfg)
    log_ok(f"Tags for '{host.alias}': {', '.join('@' + t for t in updated) if updated else '(none)'}")
    return 0


def cmd_connect(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=not bool(args.target))
    dyn = [h for h in hosts if h.source in ("vmware", "docker", "vbox", "multipass", "utm")]
    if dyn:
        sync_ssh_config(dyn, cfg, quiet=True)

    host = resolve_single_host(hosts, args.target, cfg=cfg, allow_adhoc=True)
    if not host:
        return 1
    if not host.hostname:
        log_fail(f"Host '{host.alias}' has no resolved IP/hostname yet. Is it booted?")
        return 1

    user = args.user or host.user
    if not user and host.source == "vmware" and sys.stdin.isatty():
        default_u = getpass.getuser()
        entered = input(f"SSH username for {host.alias} [{default_u}]: ").strip()
        user = entered or default_u
        if user:
            _save_vm_override(cfg, host, user=user)
            host.user = user
            sync_ssh_config(dyn, cfg, quiet=True)

    extra: List[str] = []
    if args.ssh_args:
        extra = list(args.ssh_args)
        if extra and extra[0] == "--":
            extra = extra[1:]

    tmux_session = getattr(args, "tmux", None)
    if tmux_session is not None:
        sess_name = tmux_session or "main"
        extra.extend(["-t", f"command -v tmux >/dev/null 2>&1 && tmux new-session -A -s {shlex.quote(sess_name)} || exec ${{SHELL:-/bin/sh}} -l"])

    cmd = _build_ssh_cmd_for_host(
        host,
        cfg,
        user_override=args.user or (user if host.source == "vmware" else None),
        port_override=getattr(args, "port", None),
    )
    cmd.extend(extra)

    reconnect = bool(getattr(args, "reconnect", False))
    target_disp = f"{user + '@' if user else ''}{host.hostname}:{getattr(args, 'port', None) or host.port}"

    attempt = 0
    while True:
        attempt += 1
        if attempt == 1:
            log_info(f"Connecting to {c_bold(host.alias)} ({target_disp}) ...")
        else:
            log_info(f"Reconnecting to {c_bold(host.alias)} (attempt {attempt}) ...")

        rc = subprocess.call(cmd)
        if rc == 0 or not reconnect:
            if rc == 255:
                log_warn(f"SSH connection failed (exit 255). Diagnose & auto-fix with: vmssh fix {host.alias}")
            return rc

        # Only auto-reconnect on network/transport drops (exit 255)
        if rc != 255:
            return rc

        log_warn(f"Connection to '{host.alias}' dropped. Waiting for host to come back online (Ctrl+C to stop) ...")
        try:
            while True:
                time.sleep(2.0)
                if host.proxy_jump or probe_tcp(host.hostname, getattr(args, "port", None) or host.port, timeout=2.0):
                    break
        except KeyboardInterrupt:
            print()
            return 130


def cmd_exec(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    command_parts = list(args.command)
    if command_parts and command_parts[0] == "--":
        command_parts = command_parts[1:]
    if not command_parts:
        log_fail("Provide a command to run, e.g.: vmssh exec @prod -- uname -a")
        return 2
    remote_cmd = " ".join(command_parts) if len(command_parts) > 1 else command_parts[0]

    hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=False, source_filter=getattr(args, "source", None))
    targets = resolve_target_hosts(hosts, args.target, cfg=cfg)
    if not targets:
        log_fail(f"No reachable hosts matched '{args.target}'.")
        return 1

    def _run_one(h: HostEntry) -> Tuple[HostEntry, int, str, str]:
        if not h.hostname:
            return h, 1, "", "No IP/hostname resolved"
        cmd = _build_ssh_cmd_for_host(
            h,
            cfg,
            user_override=args.user,
            extra_opts=["-o", "BatchMode=yes", "-o", "ConnectTimeout=5"],
        )
        cmd.append(remote_cmd)
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=args.timeout)
            return h, res.returncode, res.stdout, res.stderr
        except subprocess.TimeoutExpired:
            return h, 124, "", f"Timed out after {args.timeout}s"
        except Exception as exc:
            return h, 1, "", str(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(targets))) as pool:
        results = list(pool.map(_run_one, targets))

    failures = 0
    for h, rc, out, err in results:
        badge = c_green("OK") if rc == 0 else c_red(f"EXIT {rc}")
        print(f"\n{c_bold('=== ' + h.alias)} ({h.hostname}) [{badge}{c_bold('] ===')}")
        if out:
            print(out.rstrip("\n"))
        if err:
            print(c_red(err.rstrip("\n")), file=sys.stderr)
        if rc != 0:
            failures += 1

    return 1 if failures else 0


def _scp_base(
    host: HostEntry,
    cfg: Dict[str, Any],
    user_override: Optional[str] = None,
    recursive: bool = False,
) -> Tuple[List[str], str]:
    scp_bin = shutil.which("scp")
    if not scp_bin:
        raise RuntimeError("`scp` not found on PATH.")
    cmd = [scp_bin, *_ssh_config_override_args()]
    if recursive:
        cmd.append("-r")
    if host.source in ("config", "managed"):
        target_prefix = f"{user_override}@{host.alias}" if user_override else host.alias
        return cmd, target_prefix

    if host.source in ("vmware", "docker", "vbox", "multipass", "utm"):
        cmd.extend([
            "-o", f"StrictHostKeyChecking={cfg.get('strict_host_key_checking', 'accept-new')}",
            "-o", f"UserKnownHostsFile={ssh_known_hosts_path()}",
        ])
        if host.identity_file and Path(host.identity_file).expanduser().is_file():
            cmd.extend(["-i", str(Path(host.identity_file).expanduser())])
    if host.port != 22:
        cmd.extend(["-P", str(host.port)])
    user = user_override or host.user
    host_prefix = f"{user}@{host.hostname}" if user else str(host.hostname)
    return cmd, host_prefix


def cmd_push(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    src = Path(args.src).expanduser()
    if not src.exists():
        log_fail(f"Local path not found: {src}")
        return 1

    hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=False)
    targets = resolve_target_hosts(hosts, args.target, cfg=cfg)
    if not targets:
        log_fail(f"No reachable hosts matched '{args.target}'.")
        return 1

    recursive = src.is_dir()

    def _push_one(h: HostEntry) -> Tuple[HostEntry, int, str]:
        if not h.hostname:
            return h, 1, "No IP/hostname resolved"
        cmd, host_prefix = _scp_base(h, cfg, user_override=args.user, recursive=recursive)
        remote_dir = args.dest or ("." if h.is_windows else "~")
        cmd.extend([str(src), f"{host_prefix}:{remote_dir}"])
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return h, res.returncode, res.stderr.strip() or res.stdout.strip()

    failures = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        for h, rc, msg in pool.map(_push_one, targets):
            if rc == 0:
                log_ok(f"Pushed {src.name} -> {h.alias} ({h.hostname}):{args.dest or ('~' if not h.is_windows else '.')}")
            else:
                log_fail(f"Push to {h.alias} failed: {msg}")
                failures += 1
    return 1 if failures else 0


def cmd_pull(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    if ":" not in args.remote:
        log_fail("Remote spec must be <host>:<remote-path>, e.g. `vmssh pull prod:/var/log/syslog ./`")
        return 2
    alias_q, remote_path = args.remote.split(":", 1)
    hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=False)
    host = resolve_single_host(hosts, alias_q, cfg=cfg, allow_adhoc=True)
    if not host or not host.hostname:
        return 1
    cmd, host_prefix = _scp_base(host, cfg, user_override=args.user, recursive=args.recursive)
    cmd.extend([f"{host_prefix}:{remote_path}", args.dest])
    log_info(f"Pulling {host.alias}:{remote_path} -> {args.dest} ...")
    return subprocess.call(cmd)


def cmd_copy_id(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    """Cross-platform `ssh-copy-id` replacement (works on Windows, macOS, Linux; supports Linux & Windows remotes)."""
    hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=False)
    host = resolve_single_host(hosts, args.target, cfg=cfg, allow_adhoc=True)
    if not host or not host.hostname:
        return 1

    # Pick public key to copy
    key_candidates: List[Path] = []
    if args.key:
        kp = Path(args.key).expanduser()
        key_candidates.append(kp if kp.name.endswith(".pub") else Path(f"{kp}.pub"))
    if host.identity_file:
        hp = Path(host.identity_file).expanduser()
        key_candidates.append(hp if hp.name.endswith(".pub") else Path(f"{hp}.pub"))
    key_candidates.extend([
        ssh_dir() / "id_ed25519.pub",
        ssh_dir() / "id_rsa.pub",
        Path(f"{cfg.get('identity_file') or default_key_path()}.pub").expanduser(),
    ])

    pub_path: Optional[Path] = next((p for p in key_candidates if p.is_file()), None)
    if not pub_path:
        priv = ensure_ssh_key(ssh_dir() / "id_ed25519")
        pub_path = Path(f"{priv}.pub")

    pubkey = pub_path.read_text(encoding="utf-8").strip()
    if not pubkey:
        log_fail(f"Public key file is empty: {pub_path}")
        return 1

    is_win = bool(args.windows or host.is_windows)
    cmd = _build_ssh_cmd_for_host(host, cfg, user_override=args.user, port_override=args.port)
    if is_win:
        ps = build_windows_bootstrap_ps(pubkey)
        encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
        cmd.append(f"powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}")
    else:
        pub_b64 = base64.b64encode(pubkey.encode("utf-8")).decode("ascii")
        cmd.append(
            f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            f"PUB=$(printf %s '{pub_b64}' | base64 -d) && "
            f"touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "
            f"(grep -qxF \"$PUB\" ~/.ssh/authorized_keys || printf '%s\\n' \"$PUB\" >> ~/.ssh/authorized_keys) && "
            f"echo VMSSH_COPY_ID_OK"
        )

    log_info(f"Installing {pub_path.name} on {c_bold(host.alias)} ({host.hostname}) ...")
    rc = subprocess.call(cmd)
    if rc == 0:
        log_ok(f"Key installed on '{host.alias}'. Test passwordless login with: vmssh {host.alias}")
    else:
        log_fail(f"Failed to install key (exit {rc}). Diagnose with: vmssh fix {host.alias}")
    return rc


def cmd_key(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    action = args.key_action or "ls"

    if action in ("ls", "list"):
        keys = list_ssh_keys()
        if not keys:
            log_info(f"No SSH private keys found in {ssh_dir()}. Generate one with: vmssh key gen")
            return 0
        headers = ["NAME", "TYPE", "BITS", "PERMS", "AGENT", "PUB", "FINGERPRINT / COMMENT"]
        rows: List[List[str]] = []
        for k in keys:
            perms_txt = c_green(k["mode"]) if k["perms_ok"] else c_red(f"{k['mode']}!")
            agent_txt = c_green("yes") if k["in_agent"] else c_dim("no")
            pub_txt = c_green("ok") if k["pub_exists"] else c_yellow("missing")
            type_txt = c_red(k["type"]) if k["weak_reason"] else c_cyan(k["type"])
            info = k["comment"] or k["fingerprint"] or "-"
            rows.append([
                k["name"],
                type_txt,
                str(k["bits"] or "-"),
                perms_txt,
                agent_txt,
                pub_txt,
                info,
            ])
        print_table(headers, rows)
        return 0

    if action in ("gen", "generate", "new"):
        name = args.name or "id_ed25519"
        if "/" in name or "\\" in name:
            kp = Path(name).expanduser()
        else:
            kp = ssh_dir() / name
        if kp.exists() and not args.force:
            log_fail(f"Key already exists: {kp} (pass `--force` to overwrite or choose another name)")
            return 1
        if kp.exists() and args.force:
            kp.unlink()
            pub_p = Path(f"{kp}.pub")
            if pub_p.exists():
                pub_p.unlink()
        passphrase = ""
        if args.passphrase:
            passphrase = getpass.getpass("Enter passphrase (hidden): ")
            confirm = getpass.getpass("Confirm passphrase: ")
            if passphrase != confirm:
                log_fail("Passphrases do not match.")
                return 1
        ensure_ssh_key(kp, passphrase=passphrase, comment=args.comment)
        if args.add and shutil.which("ssh-add"):
            subprocess.run([shutil.which("ssh-add") or "ssh-add", str(kp)])
        pub_text = Path(f"{kp}.pub").read_text(encoding="utf-8").strip()
        print(c_dim(pub_text))
        return 0

    if action == "audit":
        issues, fixed = audit_local_ssh(cfg, apply_fix=bool(args.fix))
        key_issues = [i for i in issues if i.code.startswith(("KEY_", "WEAK_KEY_", "MISSING_PUB_", "AGENT_BLOAT", "SSH_DIR_PERMS"))]
        for msg in fixed:
            log_ok(msg)
        if not key_issues:
            log_ok("All SSH keys & permissions look healthy!")
            return 0
        for iss in key_issues:
            badge = c_red("[FAIL]") if iss.severity == "error" else c_yellow("[WARN]")
            print(f"{badge} {c_bold(iss.title)}")
            print(f"       {iss.detail}")
            print(f"       {c_cyan('Fix:')} {iss.suggestion}")
        return 1

    log_fail(f"Unknown key subcommand: {action}")
    return 2


def cmd_fix(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    if getattr(args, "defaults", False):
        dp = write_ssh_defaults_conf(cfg)
        log_ok(f"Wrote resilient global SSH defaults to {dp} (ServerAliveInterval, AddKeysToAgent, ControlMaster)")
        if not args.target and not args.fix:
            return 0

    if args.target:
        return diagnose_host(
            args.target,
            cfg,
            apply_fix=bool(args.fix),
            json_out=bool(args.json),
            verbose=bool(args.verbose),
        )

    # Local SSH hygiene audit & auto-fix
    issues, fixed = audit_local_ssh(cfg, apply_fix=bool(args.fix))
    if args.json:
        print(json.dumps({
            "fixed": fixed,
            "issues": [i.to_dict() for i in issues],
        }, indent=2))
        return 0 if not any(i.severity == "error" for i in issues) else 1

    print(c_bold(f"vmssh v{VERSION} — local SSH hygiene check"))
    for msg in fixed:
        log_ok(msg)
    if not issues:
        log_ok("No local SSH issues found!")
        return 0

    print()
    for iss in issues:
        badge = c_red("[FAIL]") if iss.severity == "error" else (c_yellow("[WARN]") if iss.severity == "warn" else c_cyan("[INFO]"))
        fix_tag = c_green(" [auto-fixable]") if iss.fixable else ""
        print(f"  {badge} {c_bold(iss.title)}{fix_tag}")
        print(f"         {iss.detail}")
        print(f"         {c_cyan('Fix:')} {iss.suggestion}")
    if any(i.fixable for i in issues) and not args.fix:
        print()
        log_info("Run `vmssh fix --fix` to automatically repair local permission/key issues, or `vmssh fix <host>` to diagnose a specific host.")
    return 1 if any(i.severity == "error" for i in issues) else 0


def cmd_doctor(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    print(c_bold(f"vmssh v{VERSION} — SSH & environment doctor"))
    print(f"  Host OS        : {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"  Python         : {platform.python_version()}")

    ssh_bin = shutil.which("ssh")
    if ssh_bin:
        ver_str = ""
        try:
            vr = subprocess.run([ssh_bin, "-V"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=2.0)
            ver_str = (vr.stderr or vr.stdout).strip().splitlines()[0]
        except Exception:
            pass
        log_ok(f"ssh client: {ssh_bin}" + (f" ({ver_str})" if ver_str else ""))
    else:
        log_fail("ssh client NOT found on PATH")

    keys = list_ssh_keys()
    agent_ok, agent_keys = get_agent_keys()
    log_info(f"SSH keys: {len(keys)} key(s) in {ssh_dir()} | ssh-agent: {'active (' + str(len(agent_keys)) + ' loaded)' if agent_ok else 'not running'}")

    if ssh_config_path().is_file() and "config.d" in ssh_config_path().read_text(encoding="utf-8", errors="replace"):
        log_ok(f"SSH config include active: {ssh_config_path()}")
    else:
        log_warn(f"{ssh_config_path()} does not yet include config.d/*.conf (run `vmssh init`)")

    # Local SSH audit
    issues, fixed = audit_local_ssh(cfg, apply_fix=bool(getattr(args, "fix", False)))
    for msg in fixed:
        log_ok(f"Auto-fixed: {msg}")
    for iss in issues:
        if iss.severity == "error":
            log_fail(f"{iss.title} — {iss.suggestion}")
        elif iss.severity == "warn":
            log_warn(f"{iss.title} — {iss.suggestion}")
        else:
            log_info(f"{iss.title} — {iss.suggestion}")

    # Discovery providers summary
    vmrun = find_vmrun(cfg)
    avail_providers: List[str] = []
    if vmrun:
        avail_providers.append(f"vmware ({detect_provider(vmrun, cfg)})")
    if shutil.which("docker"):
        avail_providers.append("docker")
    if shutil.which("VBoxManage") or shutil.which("vboxmanage"):
        avail_providers.append("vbox")
    if shutil.which("multipass"):
        avail_providers.append("multipass")
    if IS_MACOS and (shutil.which("utmctl") or Path("/Applications/UTM.app/Contents/MacOS/utmctl").is_file()):
        avail_providers.append("utm")
    if shutil.which("tailscale"):
        avail_providers.append("tailscale")
    log_info(f"Discovery providers detected: {', '.join(avail_providers) if avail_providers else 'none (using ~/.ssh/config & managed hosts)'}")

    if vmrun:
        dhcp = read_vmware_dhcp_leases()
        arp = read_arp_table()
        log_info(f"VMware fallback resolvers: {len(dhcp)} DHCP lease(s), {len(arp)} ARP neighbor(s)")

    tunnels = load_tunnels()
    active_tuns = sum(1 for t in tunnels.values() if is_pid_alive(int(t.get("pid") or 0)))
    if tunnels:
        log_info(f"Managed tunnels: {active_tuns} active / {len(tunnels)} total")

    hosts = discover_all_hosts(cfg, include_stopped=True, probe_ssh=True)
    if hosts:
        print()
        print_host_table(hosts)
    return 0


def cmd_forget(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    """Clean stale host key(s) from BOTH ~/.ssh/known_hosts and ~/.ssh/known_hosts_vmssh."""
    kh_vm = ssh_known_hosts_path()
    kh_sys = ssh_system_known_hosts_path()

    if args.target.lower() == "all":
        cleared = False
        if kh_vm.is_file():
            kh_vm.unlink()
            log_ok(f"Cleared {kh_vm}")
            cleared = True
        if getattr(args, "system", False) and kh_sys.is_file():
            ts = time.strftime("%Y%m%d-%H%M%S")
            shutil.copy2(kh_sys, kh_sys.with_name(f"known_hosts.vmssh.bak.{ts}"))
            kh_sys.unlink()
            log_ok(f"Cleared {kh_sys} (backup saved)")
            cleared = True
        if not cleared:
            log_info(f"No {kh_vm} file exists yet. (Pass `--system` to also clear ~/.ssh/known_hosts.)")
        return 0

    hosts = discover_all_hosts(cfg, include_stopped=True, probe_ssh=False)
    matches = match_hosts(hosts, args.target)
    h = matches[0] if len(matches) == 1 else None

    hosts_to_remove: List[str] = []
    if h:
        if h.hostname:
            hosts_to_remove.append(h.hostname)
            if h.port != 22:
                hosts_to_remove.append(f"[{h.hostname}]:{h.port}")
            try:
                resolved_ip = socket.gethostbyname(h.hostname)
                if resolved_ip not in hosts_to_remove:
                    hosts_to_remove.append(resolved_ip)
                    if h.port != 22:
                        hosts_to_remove.append(f"[{resolved_ip}]:{h.port}")
            except OSError:
                pass
        hosts_to_remove.append(h.alias)
        if not IS_WINDOWS and shutil.which("ssh"):
            cm_cmd = _build_ssh_cmd_for_host(h, cfg)
            cm_cmd[1:1] = ["-o", "ControlPath=/tmp/vmssh-%C", "-O", "exit"]
            subprocess.run(cm_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        parsed = parse_target_spec(args.target)
        hn = parsed["hostname"] or args.target
        hosts_to_remove.append(hn)
        if parsed["port"] and parsed["port"] != 22:
            hosts_to_remove.append(f"[{hn}]:{parsed['port']}")

    total_removed = 0
    for kh in (kh_vm, kh_sys):
        if not kh.is_file():
            continue
        removed = remove_host_key_from_file(kh, hosts_to_remove, backup=(kh == kh_sys))
        if removed:
            log_ok(f"Removed host key(s) for {', '.join(removed)} from {kh}")
            total_removed += len(removed)

    if total_removed == 0:
        log_info(f"No matching host key entries found for {', '.join(hosts_to_remove)} in known_hosts.")
    return 0


# ---------------------------------------------------------------------------
# VMware-Specific Subcommands (100% Backwards Compatible)
# ---------------------------------------------------------------------------


def _save_vm_override(
    cfg: Dict[str, Any],
    vm: HostEntry,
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
    log_ok(
        f"Pinned VM '{vm.display_name}' as alias '{new_key}'"
        + (f" (user={args.user})" if args.user else "")
        + (f" (port={args.port})" if args.port else "")
        + (f" (ip={args.ip})" if args.ip else "")
    )
    running = discover_dynamic_hosts(cfg, include_stopped=False, probe_ssh=False)
    sync_ssh_config(running, cfg)
    return 0


def cmd_bootstrap(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    key_path = ensure_ssh_key(Path(args.key or cfg.get("identity_file") or default_key_path()).expanduser())
    pubkey = Path(f"{key_path}.pub").read_text(encoding="utf-8").strip()

    hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=True)
    vm = resolve_single_host(hosts, args.target, cfg=cfg, allow_adhoc=True)
    if not vm:
        return 1

    mode = args.mode
    if mode == "auto":
        if vm.ssh_open:
            mode = "ssh"
        elif vm.source == "vmware" and find_vmrun(cfg):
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
            log_info("Copied to your clipboard! Paste it into the VM/server terminal once, then run `vmssh sync`.")
        else:
            log_info("Paste the command above into the VM/server terminal once, then run `vmssh sync`.")
        return 0

    if mode == "ssh":
        if not vm.ip:
            log_fail(f"Host '{vm.alias}' has no IP resolved. Use `--mode vmrun` or `--mode oneliner`.")
            return 1
        user = args.user or vm.user or input(f"Username for {vm.alias}: ").strip()
        if not user:
            log_fail("Username is required.")
            return 1
        is_win = args.windows or (vm.is_windows and not args.linux)
        ssh_cmd = _build_ssh_cmd_for_host(vm, cfg, user_override=user)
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
        log_info(f"Installing your public key on {vm.alias} ({user}@{vm.ip}) via SSH ...")
        rc = subprocess.call(ssh_cmd)
        if rc == 0:
            if vm.source == "vmware":
                _save_vm_override(cfg, vm, user=user)
                vm.user = user
                sync_ssh_config(discover_dynamic_hosts(cfg, include_stopped=False, probe_ssh=False), cfg)
            log_ok(f"Bootstrapped '{vm.alias}'! You can now run: ssh {vm.alias}")
        return rc

    # mode == "vmrun"
    if vm.source != "vmware" or not vm.vmx_path:
        log_fail("`--mode vmrun` is only supported for VMware VMs. Use `--mode ssh` or `--mode oneliner`.")
        return 1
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
    refreshed = discover_dynamic_hosts(cfg, include_stopped=False, probe_ssh=True, wait_ip=True)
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
        refreshed = discover_dynamic_hosts(cfg, include_stopped=False, probe_ssh=False)
        sync_ssh_config(refreshed, cfg)
    return 0


def _append_path_to_rc(rc_path: Path, bin_dir: str, line: str) -> bool:
    existing = rc_path.read_text(encoding="utf-8", errors="replace") if rc_path.is_file() else ""
    default_local_bin = str(home_dir() / ".local" / "bin")
    if bin_dir in existing or (bin_dir == default_local_bin and ".local/bin" in existing):
        return False
    rc_path.parent.mkdir(parents=True, exist_ok=True)
    with rc_path.open("a", encoding="utf-8") as fh:
        if existing and not existing.endswith("\n"):
            fh.write("\n")
        fh.write(f"\n# Added by vmssh\n{line}\n")
    return True


def cmd_path(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    del cfg
    if IS_WINDOWS:
        default_dir = str(Path(os.environ.get("LOCALAPPDATA", str(home_dir() / "AppData" / "Local"))) / "vmssh")
        bin_dir = str(Path(args.bin_dir or default_dir).expanduser())
        try:
            import winreg  # type: ignore

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE) as k:
                try:
                    cur_path, val_type = winreg.QueryValueEx(k, "Path")
                except FileNotFoundError:
                    cur_path, val_type = "", winreg.REG_EXPAND_SZ
                entries = [e for e in str(cur_path).split(";") if e.strip()]
                if any(os.path.normcase(e) == os.path.normcase(bin_dir) for e in entries):
                    log_ok(f"{bin_dir} is already on User PATH.")
                    return 0
                new_path = ";".join(entries + [bin_dir])
                winreg.SetValueEx(k, "Path", 0, val_type or winreg.REG_EXPAND_SZ, new_path)
            log_ok(f"Added {bin_dir} to Windows User PATH. Restart open terminals to pick it up.")
            return 0
        except Exception as exc:
            log_fail(f"Failed to update Windows User PATH: {exc}")
            return 1

    home = home_dir()
    default_dir = str(home / ".local" / "bin")
    bin_dir = str(Path(args.bin_dir or default_dir).expanduser())
    export_line = 'export PATH="$HOME/.local/bin:$PATH"' if bin_dir == default_dir else f'export PATH="{bin_dir}:$PATH"'
    shell_name = Path(os.environ.get("SHELL", "")).name

    targets: List[Tuple[Path, str]] = []
    if (home / ".zshrc").is_file() or shell_name == "zsh" or IS_MACOS:
        targets.append((home / ".zshrc", export_line))
    if (home / ".bashrc").is_file() or shell_name == "bash":
        targets.append((home / ".bashrc", export_line))
    if (home / ".bash_profile").is_file():
        targets.append((home / ".bash_profile", export_line))
    fish_rc = home / ".config" / "fish" / "config.fish"
    if fish_rc.is_file() or shell_name == "fish":
        targets.append((fish_rc, f'fish_add_path -m "{bin_dir}"'))
    if not targets:
        targets.append((home / ".profile", export_line))

    updated: List[Path] = []
    for rc_path, line in targets:
        if _append_path_to_rc(rc_path, bin_dir, line):
            updated.append(rc_path)

    if updated:
        log_ok(f"Added {bin_dir} to PATH in: {', '.join(str(p) for p in updated)}")
        log_info(f"Restart your terminal or run: source {updated[0]}")
    else:
        log_ok(f"{bin_dir} is already configured in your shell rc file(s).")
    return 0


def _open_ssh_session(host: HostEntry, cfg: Dict[str, Any]) -> int:
    cmd = _build_ssh_cmd_for_host(host, cfg, user_override=host.user or None)
    # Prevent indefinite hang when a VM IP is unreachable or behind another machine's NAT
    if not any("ConnectTimeout=" in tok for tok in cmd):
        cmd[1:1] = ["-o", "ConnectTimeout=8"]
    log_info(f"Connecting to {c_bold(host.alias)} ({host.user + '@' if host.user else ''}{host.hostname}:{host.port}) ...")
    rc = subprocess.call(cmd)
    if rc == 255:
        log_warn(f"SSH connection failed (exit 255). Diagnose & auto-fix with: vmssh fix {host.alias}")
    return rc


def _build_windows_nat_relay_ps(vm_ip: str, listen_port: int = 2222) -> str:
    return (
        f"netsh interface portproxy delete v4tov4 listenport={listen_port} listenaddress=0.0.0.0 2>$null; "
        f"netsh interface portproxy add v4tov4 listenport={listen_port} listenaddress=0.0.0.0 connectport=22 connectaddress={vm_ip}; "
        f"New-NetFirewallRule -DisplayName 'vmssh-relay-{listen_port}' -Direction Inbound -Protocol TCP -LocalPort {listen_port} -Action Allow -ErrorAction SilentlyContinue | Out-Null; "
        f"$ips = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {{ $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.InterfaceAlias -notlike '*VMware*' -and $_.InterfaceAlias -notlike '*vEthernet*' -and $_.InterfaceAlias -notlike '*VPN*' -and $_.InterfaceAlias -notlike '*Tailscale*' }}; "
        f"$lan = ($ips | Where-Object {{ $_.IPAddress -like '192.168.*' }} | Select-Object -First 1 -ExpandProperty IPAddress); "
        f"if (-not $lan) {{ $lan = ($ips | Select-Object -First 1 -ExpandProperty IPAddress) }}; "
        f"Write-Output \"VMSSH_RELAY: $lan:{listen_port}\""
    )


def _print_windows_nat_relay(vm_ip: str, listen_port: int = 2222) -> str:
    cmd = _build_windows_nat_relay_ps(vm_ip, listen_port=listen_port)
    copied = copy_to_clipboard(cmd)
    log_warn(f"Cannot reach {vm_ip}:22 directly — it's likely a private VMware NAT IP on another PC.")
    log_info("Run this 1-line command in Admin PowerShell on the Windows PC running VMware (no Bridged mode needed!):")
    print()
    print(cmd)
    print()
    if copied:
        log_info("Copied to your clipboard! It forwards port 2222 -> the VM and prints `VMSSH_RELAY: <windows-ip>:2222`.")
    return cmd


def _save_and_connect_cpat_target(
    raw_conn: str,
    key_path: Path,
    cfg: Dict[str, Any],
    default_alias: str = "cpat1",
    no_connect: bool = False,
    relay_port: int = 2222,
) -> int:
    user, host_ip, port = parse_target_spec(raw_conn)
    port = port or 22
    if not host_ip:
        log_fail("A valid IP or user@ip is required.")
        return 1

    # Fast 2-second reachability check before saving/connecting so SSH never hangs silently
    ok, lat, _, _ = probe_ssh_endpoint(host_ip, port, timeout=2.0, grab_banner=False)
    if not ok:
        _print_windows_nat_relay(host_ip, listen_port=relay_port)
        relayed = input(
            f"Enter the printed `<windows-ip>:{relay_port}` (or press Enter to save `{raw_conn}` anyway): "
        ).strip()
        if relayed:
            r_user, r_host, r_port = parse_target_spec(relayed)
            if r_host:
                host_ip = r_host
                port = r_port or relay_port
                if r_user:
                    user = r_user
                ok, lat, _, _ = probe_ssh_endpoint(host_ip, port, timeout=2.5, grab_banner=False)
                if ok:
                    log_ok(f"Reachable via relay: {host_ip}:{port} ({lat:.1f}ms)")
                else:
                    log_warn(f"Still could not reach {host_ip}:{port} — double-check Windows Firewall or IP.")

    alias_name = input(f"Short alias to save as [{default_alias}]: ").strip() or default_alias
    if alias_name in KNOWN_SUBCOMMANDS:
        log_warn(f"'{alias_name}' is a vmssh subcommand — using '{default_alias}' instead so `vmssh {default_alias}` works.")
        alias_name = default_alias

    target_spec = f"{user + '@' if user else ''}{host_ip}" + (f":{port}" if port != 22 else "")
    add_ns = argparse.Namespace(
        alias=alias_name, target=target_spec, user=None, port=None,
        identity_file=str(key_path), proxy_jump=None, tags="cyberpatriot",
        identities_only=True, legacy=False,
    )
    cmd_add(add_ns, cfg)
    if no_connect:
        return 0
    return _open_ssh_session(
        HostEntry(alias=alias_name, ip=host_ip, user=user or "", port=port, identity_file=str(key_path)),
        cfg,
    )


def _is_cyberpatriot_vm(vm: HostEntry) -> bool:
    hay = f"{vm.alias} {vm.display_name} {vm.vmx_path}".lower()
    return any(tok in hay for tok in ("cyberpatriot", "cpat", "cp1", "cp2", "cp_", "cp-", "round", "semifinal", "practice"))


def _print_cyberpatriot_oneliner(pubkey: str, is_windows: bool, with_tailscale: bool = False) -> str:
    if with_tailscale:
        if is_windows:
            ps = build_windows_bootstrap_ps(pubkey) + (
                "\nif (-not (Get-Command tailscale -ErrorAction SilentlyContinue)) {\n"
                "    winget install --id Tailscale.Tailscale -e --accept-source-agreements --accept-package-agreements | Out-Null\n"
                "}\n"
                "& 'C:\\Program Files\\Tailscale\\tailscale.exe' up\n"
                "$tsIp = (& 'C:\\Program Files\\Tailscale\\tailscale.exe' ip -4 2>$null | Select-Object -First 1)\n"
                "if ($tsIp) { Write-Output \"VMSSH_TAILSCALE_CONNECT: $env:USERNAME@$tsIp\" }\n"
            )
            encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
            oneliner = f"powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}"
        else:
            script = build_linux_bootstrap_script(pubkey, sudo_pass=None) + (
                "\nif ! command -v tailscale >/dev/null 2>&1; then\n"
                "  curl -fsSL https://tailscale.com/install.sh | sh\n"
                "fi\n"
                "run_root tailscale up\n"
                "TS_IP=\"$(tailscale ip -4 2>/dev/null | head -n1)\"\n"
                "[ -n \"$TS_IP\" ] && echo \"VMSSH_TAILSCALE_CONNECT: $CONN_USER@$TS_IP\" || true\n"
            )
            encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
            oneliner = f"echo '{encoded}' | base64 -d | bash"
    else:
        oneliner = build_oneliner(pubkey, is_windows=is_windows)

    copied = copy_to_clipboard(oneliner)
    os_label = "Windows (Run PowerShell as Administrator)" if is_windows else "Linux (Terminal / Bash)"
    mode_label = "SSH + Tailscale" if with_tailscale else "SSH"
    log_ok(f"CyberPatriot {mode_label} setup one-liner for {os_label}:")
    print()
    print(oneliner)
    print()
    if copied:
        log_info("Copied to your clipboard! Paste it into the VM console and press Enter.")
    else:
        log_info("Copy and paste the command above into the VM console and press Enter.")
    if with_tailscale:
        log_info("It will install/start OpenSSH + Tailscale (follow the login link shown), install your key, and print `VMSSH_TAILSCALE_CONNECT: user@100.x.y.z`.")
    else:
        log_info("It will install/start OpenSSH Server, open port 22, install your key, and print `VMSSH_CONNECT: user@ip`.")
    return oneliner


def cmd_cyberpatriot(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    """Guided one-command workflow for VMware CyberPatriot VMs."""
    key_path = ensure_ssh_key(Path(args.key or cfg.get("identity_file") or default_key_path()).expanduser())
    ensure_ssh_config_include()
    pubkey = Path(f"{key_path}.pub").read_text(encoding="utf-8").strip()

    # Fast-path: print Windows VMware NAT relay command for a VM IP
    if getattr(args, "relay", None):
        _print_windows_nat_relay(args.relay.strip(), listen_port=getattr(args, "relay_port", 2222) or 2222)
        return 0

    # Fast-path: standalone guest one-liner (SSH only, or SSH + Tailscale for NAT/remote networks)
    if args.oneliner or getattr(args, "tailscale", False):
        if args.windows:
            is_win = True
        elif args.linux:
            is_win = False
        else:
            choice = input("Guest OS inside CyberPatriot VM — [1] Linux (Ubuntu/Debian/Mint) or [2] Windows [1]: ").strip()
            is_win = choice == "2" or choice.lower().startswith("w")
        use_ts = bool(getattr(args, "tailscale", False))
        _print_cyberpatriot_oneliner(pubkey, is_windows=is_win, with_tailscale=use_ts)
        if use_ts:
            log_info("Once it prints `VMSSH_TAILSCALE_CONNECT: user@100.x.y.z`, connect with:")
            log_info("  vmssh add cpat1 <user@100.x.y.z> -i ~/.ssh/vmssh_ed25519 --identities-only && vmssh cpat1")
            log_info("  (or run `vmssh sync --tailscale` if Tailscale is also installed on this machine)")
        else:
            log_info("Once it prints `VMSSH_CONNECT: user@ip`, connect with: `vmssh add cpat1 <user@ip> -i ~/.ssh/vmssh_ed25519 --identities-only && vmssh cpat1`")
        return 0

    # Save any --scan directory to config so future sync/ls commands find it automatically
    extra_dirs: List[Path] = []
    if args.scan:
        scan_p = Path(args.scan).expanduser().resolve()
        if scan_p.is_dir():
            extra_dirs.append(scan_p)
            vm_dirs = list(cfg.get("vm_dirs", []))
            if str(scan_p) not in vm_dirs:
                vm_dirs.append(str(scan_p))
                cfg["vm_dirs"] = vm_dirs
                save_config(cfg)
                log_ok(f"Saved VM scan directory: {scan_p}")
        else:
            log_warn(f"Scan directory does not exist: {scan_p}")

    # If user passed a direct .vmx file or directory as target, handle it cleanly
    target_arg = (args.target or "").strip()
    direct_vmx: Optional[Path] = None
    if target_arg:
        tp = Path(target_arg).expanduser()
        if tp.is_file() and tp.suffix.lower() == ".vmx":
            direct_vmx = tp.resolve()
        elif tp.is_dir():
            extra_dirs.append(tp.resolve())
            target_arg = ""

    log_info("Scanning for VMware / CyberPatriot VMs (running + stopped) ...")
    vms = discover_vms(cfg, include_stopped=True, probe_ssh=True, wait_ip=False)

    # Also include any .vmx found in extra_dirs or direct_vmx not already discovered
    known_vmxs = {os.path.normcase(os.path.normpath(v.vmx_path)) for v in vms if v.vmx_path}
    extra_vmxs: List[Path] = []
    if direct_vmx:
        extra_vmxs.append(direct_vmx)
    if extra_dirs:
        extra_vmxs.extend(discover_inventory_vmx(cfg, extra_dirs=extra_dirs))
    for ep in extra_vmxs:
        norm = os.path.normcase(os.path.normpath(str(ep)))
        if norm not in known_vmxs:
            known_vmxs.add(norm)
            meta = parse_vmx(ep)
            vms.append(
                HostEntry(
                    alias=sanitize_alias(meta["display_name"]),
                    user=str(cfg.get("default_user") or ""),
                    port=22,
                    identity_file=str(key_path),
                    source="vmware",
                    description=meta["display_name"],
                    display_name=meta["display_name"],
                    vmx_path=str(ep),
                    guest_os=meta["guest_os"],
                    is_windows=meta["is_windows"],
                    running=False,
                    macs=meta["macs"],
                )
            )

    # Sort: CyberPatriot VMs first, then running VMs, then alphabetical
    vms.sort(key=lambda v: (0 if _is_cyberpatriot_vm(v) else 1, 0 if v.running else 1, v.alias))

    if not vms:
        log_warn("No VMware .vmx files found in standard, Desktop, Downloads, or CyberPatriot folders.")
        print()
        print("  [1] Enter the folder or .vmx path of your CyberPatriot VM")
        print("  [2] Generate a copy-paste SSH setup one-liner to run inside the VM (no vmrun needed)")
        print("  [3] Enter the VM's user@ip directly")
        choice = input("\nChoose [1/2/3] (default 2): ").strip() or "2"
        if choice == "1":
            p_raw = input("Folder or .vmx path: ").strip().strip('"').strip("'")
            if not p_raw:
                return 1
            args.target = p_raw
            return cmd_cyberpatriot(args, cfg)
        if choice == "3":
            raw_target = input("Enter user@ip (e.g. cyberpatriot@192.168.100.128): ").strip()
            if not raw_target:
                return 1
            return _save_and_connect_cpat_target(
                raw_target, key_path, cfg, default_alias="cpat1",
                no_connect=args.no_connect, relay_port=getattr(args, "relay_port", 2222) or 2222,
            )
        # Default: choice == "2"
        os_choice = input("Guest OS — [1] Linux or [2] Windows [1]: ").strip()
        _print_cyberpatriot_oneliner(pubkey, is_windows=(os_choice == "2" or os_choice.lower().startswith("w")))
        raw_conn = input("After pasting in the VM, enter the printed `user@ip` (or press Enter to finish): ").strip()
        if raw_conn:
            return _save_and_connect_cpat_target(
                raw_conn, key_path, cfg, default_alias="cpat1",
                no_connect=args.no_connect, relay_port=getattr(args, "relay_port", 2222) or 2222,
            )
        return 0

    # Select VM
    vm: Optional[HostEntry] = None
    if direct_vmx:
        norm_d = os.path.normcase(os.path.normpath(str(direct_vmx)))
        vm = next((v for v in vms if v.vmx_path and os.path.normcase(os.path.normpath(v.vmx_path)) == norm_d), None)
    elif target_arg:
        vm = resolve_single_host(vms, target_arg, cfg=cfg, allow_adhoc=False)

    if vm is None:
        print()
        print(f"Found {len(vms)} VMware VM(s):")
        for idx, v in enumerate(vms, 1):
            state = "RUNNING" if v.running else "STOPPED"
            ssh_st = "SSH OK" if v.ssh_open else ("NO SSH" if v.ip else "NO IP")
            os_lbl = "Windows" if v.is_windows else (v.guest_os or "Linux")
            ip_lbl = v.ip or "-"
            cp_tag = " [CyberPatriot]" if _is_cyberpatriot_vm(v) else ""
            print(f"  [{idx}] {v.alias:<28} {state:<8} {ssh_st:<7} {ip_lbl:<16} ({os_lbl}){cp_tag}")
        print()
        if len(vms) == 1:
            vm = vms[0]
            log_info(f"Auto-selected '{vm.alias}'")
        else:
            pick = input(f"Pick a VM [1-{len(vms)}] (default 1): ").strip() or "1"
            if pick.isdigit() and 1 <= int(pick) <= len(vms):
                vm = vms[int(pick) - 1]
            else:
                vm = resolve_single_host(vms, pick, cfg=cfg, allow_adhoc=False)
                if not vm:
                    return 1

    vmrun_path = find_vmrun(cfg)
    provider = detect_provider(vmrun_path, cfg)

    # Step 1: Boot VM if stopped
    if not vm.running:
        ans = input(f"'{vm.alias}' is STOPPED. Start it now? [Y/n]: ").strip().lower()
        if ans in ("", "y", "yes"):
            if not vmrun_path:
                log_warn("vmrun not found — please start the VM manually in VMware, then press Enter.")
                input("Press Enter once the VM has booted ...")
            else:
                log_info(f"Starting '{vm.alias}' via vmrun ...")
                res = run_vmrun(vmrun_path, provider, ["start", vm.vmx_path], timeout=60.0)
                if res.returncode != 0 and not IS_MACOS:
                    alt_prov = "player" if provider == "ws" else "ws"
                    res = run_vmrun(vmrun_path, alt_prov, ["start", vm.vmx_path], timeout=60.0)
                    if res.returncode == 0:
                        provider = alt_prov
                if res.returncode != 0:
                    log_warn(f"vmrun start failed ({(res.stderr or res.stdout).strip()}). Start it in VMware GUI and press Enter.")
                    input("Press Enter once the VM has booted ...")
                else:
                    log_ok(f"Started '{vm.alias}'. Waiting for guest IP ...")
            vm.running = True
            resolve_ip_for_vm(vm, vmrun_path, provider, read_vmware_dhcp_leases(), read_arp_table(), None, wait_ip=True)

    # Step 2: Ensure IP is known
    if not vm.ip:
        resolve_ip_for_vm(vm, vmrun_path, provider, read_vmware_dhcp_leases(), read_arp_table(), None, wait_ip=False)

    if not vm.ip:
        log_warn(f"Could not auto-detect IP for '{vm.alias}' (VMware Tools may not be running yet).")
        ip_hint = "ipconfig" if vm.is_windows else "hostname -I"
        log_info(f"Option A: Check the VM's IP by running `{ip_hint}` inside the VM.")
        log_info("Option B: Type `oneliner` below to get a copy-paste script that installs SSH AND prints the IP.")
        raw_ip = input("Enter VM IP (or `user@ip`, or `oneliner`): ").strip()
        if raw_ip.lower() == "oneliner":
            _print_cyberpatriot_oneliner(pubkey, is_windows=vm.is_windows)
            raw_ip = input("After pasting in the VM, enter the printed `user@ip` or IP: ").strip()
        if "@" in raw_ip:
            u_part, ip_part = raw_ip.split("@", 1)
            if u_part:
                vm.user = u_part
            raw_ip = ip_part
        if is_usable_ip(raw_ip):
            vm.ip = raw_ip
            vm.ip_source = "static"
            _save_vm_override(cfg, vm, ip=raw_ip, user=vm.user or None)
        else:
            log_fail("A valid IP address is required to connect over SSH.")
            return 1

    # Step 3: Probe SSH port 22; if closed, guide through bootstrapping SSH
    ssh_ok, lat, _, _ = probe_ssh_endpoint(vm.ip, vm.port, timeout=1.5, grab_banner=False)
    vm.ssh_open = ssh_ok
    vm.latency_ms = lat

    if not vm.ssh_open:
        log_warn(f"Port {vm.port} (SSH) is closed on {vm.alias} ({vm.ip}). CyberPatriot VMs usually need OpenSSH enabled first.")
        print()
        if vmrun_path:
            print("  [1] Auto-install & enable SSH via vmrun (prompts for VM username + password)")
            print("  [2] Copy-paste one-liner into the VM console (works without VMware Tools)")
            print("  [3] Skip and try SSH anyway")
            b_choice = input("\nChoose [1/2/3] (default 1): ").strip() or "1"
        else:
            print("  [2] Copy-paste one-liner into the VM console")
            print("  [3] Skip and try SSH anyway")
            b_choice = input("\nChoose [2/3] (default 2): ").strip() or "2"

        if b_choice == "1" and vmrun_path:
            default_guest = args.user or vm.user or ("Administrator" if vm.is_windows else "cyberpatriot")
            guest_user = input(f"Guest username inside '{vm.alias}' [{default_guest}]: ").strip() or default_guest
            vm.user = guest_user
            bs_ns = argparse.Namespace(
                target=vm.alias, mode="vmrun", user=guest_user, key=str(key_path),
                linux=not vm.is_windows, windows=vm.is_windows,
            )
            rc = cmd_bootstrap(bs_ns, cfg)
            if rc != 0:
                log_warn("Falling back to copy-paste one-liner:")
                _print_cyberpatriot_oneliner(pubkey, is_windows=vm.is_windows)
                input("Paste it into the VM console, then press Enter to continue ...")
        elif b_choice == "2":
            _print_cyberpatriot_oneliner(pubkey, is_windows=vm.is_windows)
            raw_after = input("After pasting in the VM, press Enter (or paste `user@ip` if printed): ").strip()
            if "@" in raw_after:
                u_part, ip_part = raw_after.split("@", 1)
                if u_part:
                    vm.user = u_part
                if is_usable_ip(ip_part):
                    vm.ip = ip_part

        # Re-probe SSH
        vm.ssh_open, vm.latency_ms, _, _ = probe_ssh_endpoint(vm.ip, vm.port, timeout=2.0, grab_banner=False)
        if not vm.ssh_open and vm.ip:
            r_port = getattr(args, "relay_port", 2222) or 2222
            _print_windows_nat_relay(vm.ip, listen_port=r_port)
            relayed = input(
                f"If VMware is on another Windows PC, enter the printed `<windows-ip>:{r_port}` (or press Enter to continue): "
            ).strip()
            if relayed:
                r_user, r_host, parsed_p = parse_target_spec(relayed)
                if r_host:
                    vm.ip = r_host
                    vm.ip_source = "static"
                    vm.port = parsed_p or r_port
                    if r_user:
                        vm.user = r_user
                    vm.ssh_open, vm.latency_ms, _, _ = probe_ssh_endpoint(vm.ip, vm.port, timeout=2.5, grab_banner=False)
                    if vm.ssh_open:
                        log_ok(f"Reachable via relay: {vm.ip}:{vm.port} ({vm.latency_ms:.1f}ms)")

    # Step 4: Ensure username is set & saved, sync SSH config, and connect!
    if args.user:
        vm.user = args.user
    if not vm.user:
        default_guest = "Administrator" if vm.is_windows else "cyberpatriot"
        vm.user = input(f"SSH username for '{vm.alias}' [{default_guest}]: ").strip() or default_guest

    _save_vm_override(cfg, vm, user=vm.user, ip=vm.ip if vm.ip_source == "static" else None)
    sync_ssh_config([vm], cfg, quiet=True)
    log_ok(f"Ready! Saved '{vm.alias}' ({vm.user}@{vm.ip}) -> connect anytime with `vmssh {vm.alias}` or `ssh {vm.alias}`")

    if args.no_connect:
        return 0
    return _open_ssh_session(vm, cfg)


# ---------------------------------------------------------------------------
# CLI Argument Parser & Entrypoint
# ---------------------------------------------------------------------------


KNOWN_SUBCOMMANDS = {
    "init", "path", "ls", "list", "sync", "discover", "ssh", "connect",
    "add", "rm", "remove", "show", "tag",
    "fix", "debug", "doctor",
    "tunnel", "tun", "t", "_tunnel-worker",
    "copy-id", "key", "keys",
    "exec", "run", "push", "pull", "cp",
    "alias", "bootstrap", "power", "forget",
    "cyberpatriot", "cpat", "cpvm",
}

TUNNEL_ACTIONS = {"local", "remote", "socks", "ls", "list", "status", "stop", "logs"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vmssh",
        description="General-purpose SSH toolkit, troubleshooter, tunnel manager, and local VM/container auto-discovery CLI.",
        epilog=(
            "Common workflows:\n"
            "  vmssh                                 Interactive fuzzy picker across all SSH hosts & local VMs\n"
            "  vmssh <host> [--reconnect] [--tmux]   Connect to any host (with optional auto-reconnect / tmux)\n"
            "  vmssh fix <host> [--fix]              Diagnose broken SSH (ssh -vvv parser) & auto-fix local issues\n"
            "  vmssh fix --defaults                  Install resilient keepalive / keychain / ControlMaster defaults\n"
            "  vmssh add prod ubuntu@1.2.3.4 -t web  Add a clean managed host to ~/.ssh/config.d/vmssh-hosts.conf\n"
            "  vmssh tunnel prod 15432:5432 -d       Start a background auto-reconnecting port forward\n"
            "  vmssh copy-id user@host               Cross-platform SSH key installer (Linux & Windows)\n"
            "  vmssh forget <host>                   Clean stale host keys from known_hosts (after rebuild/revert)\n"
            "  vmssh exec @prod -- uptime            Run commands in parallel across hosts or @tag groups\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"vmssh {VERSION}")
    p.add_argument("--provider", choices=["auto", "fusion", "ws", "player"], help="Override VMware vmrun provider")
    sub = p.add_subparsers(dest="subcommand", metavar="<command>")

    # init
    sp = sub.add_parser("init", help="One-time setup: generate keypair, wire ~/.ssh/config, sync discovered hosts")
    sp.add_argument("--user", help="Default SSH username for discovered VMs")
    sp.add_argument("--key", help="Custom SSH private key path")
    sp.add_argument("--defaults", action="store_true", help="Also install resilient global SSH defaults (keepalive/ControlMaster)")

    # ls / list
    sp = sub.add_parser("ls", aliases=["list"], help="List all SSH hosts (~/.ssh/config, managed, VMware, Docker, VBox, etc.)")
    sp.add_argument("-a", "--all", action="store_true", help="Include stopped VMs from inventory")
    sp.add_argument("--tag", help="Filter by tag (e.g. prod or @prod)")
    sp.add_argument("--source", choices=["config", "managed", "vmware", "docker", "vbox", "multipass", "utm", "tailscale"], help="Filter by host source")
    sp.add_argument("--tailscale", action="store_true", help="Include Tailscale tailnet peers")
    sp.add_argument("--sync", action="store_true", help="Also refresh ~/.ssh/config.d/vmssh.conf")
    sp.add_argument("--no-probe", action="store_true", help="Skip live TCP SSH probes")
    sp.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    # sync / discover
    sp = sub.add_parser("sync", aliases=["discover"], help="Auto-discover local VMs/containers and sync ~/.ssh/config.d/vmssh.conf")
    sp.add_argument("--wait", action="store_true", help="Wait for VMware Tools to report guest IPs")
    sp.add_argument("--tailscale", action="store_true", help="Also discover Tailscale peers")
    sp.add_argument("--no-probe", action="store_true", help="Skip SSH port probes")
    sp.add_argument("-q", "--quiet", action="store_true", help="Only print summary")

    # add
    sp = sub.add_parser("add", help="Add or update a persistent SSH host in ~/.ssh/config.d/vmssh-hosts.conf")
    sp.add_argument("alias", help="Short friendly alias (e.g. prod-web, homelab)")
    sp.add_argument("target", help="Target as host, user@host, host:port, user@host:port, or ssh://...")
    sp.add_argument("-u", "--user", help="SSH username")
    sp.add_argument("-p", "--port", type=int, help="SSH port")
    sp.add_argument("-i", "--key", help="IdentityFile private key path")
    sp.add_argument("-J", "--jump", help="ProxyJump bastion host")
    sp.add_argument("-t", "--tag", action="append", help="Tag(s) for grouping (comma-separated or repeatable)")
    sp.add_argument("-d", "--desc", help="Short description")
    sp.add_argument("--forward-agent", action="store_true", help="Enable ForwardAgent yes")
    sp.add_argument("--identities-only", action="store_true", help="Set IdentitiesOnly yes (prevents Too many auth failures)")
    sp.add_argument("--legacy", action="store_true", help="Add legacy ssh-rsa / DH-group14 compatibility for old devices")
    sp.add_argument("-L", "--local-forward", action="append", help="Attach a LocalForward spec (e.g. 15432:5432)")

    # rm / remove
    sp = sub.add_parser("rm", aliases=["remove"], help="Remove a managed host from ~/.ssh/config.d/vmssh-hosts.conf")
    sp.add_argument("alias", help="Managed host alias to remove")

    # show
    sp = sub.add_parser("show", help="Inspect effective SSH config (ssh -G), tags, and live probe for a host")
    sp.add_argument("target", help="Host alias or user@host")

    # tag
    sp = sub.add_parser("tag", help="Add or remove tags on any SSH host (including ~/.ssh/config hosts)")
    sp.add_argument("target", help="Host alias")
    sp.add_argument("tags", nargs="+", help="Tag names (e.g. prod web)")
    sp.add_argument("--rm", action="store_true", help="Remove the specified tags instead of adding")

    # fix / debug
    sp = sub.add_parser("fix", aliases=["debug"], help="Diagnose & auto-fix broken SSH connections or local ~/.ssh hygiene")
    sp.add_argument("target", nargs="?", help="Optional host alias or user@host to diagnose (omit to audit local ~/.ssh)")
    sp.add_argument("--fix", action="store_true", help="Automatically apply safe local fixes (perms, known_hosts, IdentitiesOnly, legacy algos)")
    sp.add_argument("--defaults", action="store_true", help="Install resilient global defaults (ServerAliveInterval, AddKeysToAgent, ControlMaster)")
    sp.add_argument("-v", "--verbose", action="store_true", help="Show raw ssh -vvv trace")
    sp.add_argument("--json", action="store_true", help="Output JSON diagnostic report")

    # doctor
    sp = sub.add_parser("doctor", help="Full SSH environment, permissions, agent, key, provider & host health check")
    sp.add_argument("--fix", action="store_true", help="Automatically repair local SSH permission & key issues")

    # tunnel / tun / t
    sp = sub.add_parser("tunnel", aliases=["tun", "t"], help="Manage local, remote, and SOCKS5 SSH port forwards")
    sp.add_argument("tunnel_action", choices=sorted(TUNNEL_ACTIONS), help="Action: local, remote, socks, ls, stop, logs")
    sp.add_argument("host", nargs="?", help="Host alias or user@host (or tunnel name for stop/logs)")
    sp.add_argument("spec", nargs="?", default="", help="Port mapping (e.g. 5432, 15432:5432, 15432:db.internal:5432)")
    sp.add_argument("-n", "--name", help="Friendly tunnel name")
    sp.add_argument("-d", "--bg", action="store_true", help="Run in background with managed auto-reconnect watchdog")
    sp.add_argument("--no-reconnect", action="store_true", help="Disable auto-reconnect for background tunnel")
    sp.add_argument("--bind", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    sp.add_argument("-u", "--user", help="Override SSH username")
    sp.add_argument("--lines", type=int, default=40, help="Number of log lines to display for `tunnel logs`")

    # hidden internal worker for background tunnels
    sp = sub.add_parser("_tunnel-worker")
    sp.add_argument("--name", required=True)
    sp.add_argument("--log-file", required=True)
    sp.add_argument("--cmd-b64", required=True)
    sp.add_argument("--reconnect", action="store_true")

    # copy-id
    sp = sub.add_parser("copy-id", help="Cross-platform SSH public key installer (works on Windows/macOS/Linux)")
    sp.add_argument("target", help="Host alias or user@host")
    sp.add_argument("-i", "--key", help="Public/private key path to install")
    sp.add_argument("-u", "--user", help="Override SSH username")
    sp.add_argument("-p", "--port", type=int, help="Override SSH port")
    sp.add_argument("--windows", action="store_true", help="Target is a Windows OpenSSH Server")

    # key / keys
    sp = sub.add_parser("key", aliases=["keys"], help="List, generate, and audit SSH keys")
    sp.add_argument("key_action", nargs="?", default="ls", choices=["ls", "list", "gen", "generate", "new", "audit"], help="Key action")
    sp.add_argument("name", nargs="?", help="Key filename for `gen` (default: id_ed25519)")
    sp.add_argument("-C", "--comment", help="Key comment")
    sp.add_argument("--passphrase", action="store_true", help="Prompt interactively for a passphrase")
    sp.add_argument("--add", action="store_true", help="Also add generated key to ssh-agent")
    sp.add_argument("--force", action="store_true", help="Overwrite existing key when generating")
    sp.add_argument("--fix", action="store_true", help="Auto-fix key permissions / regenerate missing .pub during audit")

    # connect / ssh
    sp = sub.add_parser("ssh", aliases=["connect"], help="Connect to any host by alias, fuzzy name, index, or user@host")
    sp.add_argument("target", nargs="?", help="Host alias, partial name, index, or user@host (omit for picker)")
    sp.add_argument("-u", "--user", help="Override SSH username")
    sp.add_argument("-p", "--port", type=int, help="Override SSH port")
    sp.add_argument("-R", "--reconnect", action="store_true", help="Automatically reconnect if the connection drops")
    sp.add_argument("--tmux", nargs="?", const="main", default=None, help="Attach/create a remote tmux session (default: main)")
    sp.add_argument("ssh_args", nargs=argparse.REMAINDER, help="Extra arguments passed to ssh")

    # exec / run
    sp = sub.add_parser("exec", aliases=["run"], help="Run a command in parallel across hosts, `@tag` groups, or `all`")
    sp.add_argument("target", help="Host alias, comma-separated list, `@tag`, `source:<src>`, or `all`")
    sp.add_argument("-u", "--user", help="Override SSH username")
    sp.add_argument("--source", choices=["config", "managed", "vmware", "docker", "vbox", "multipass", "utm", "tailscale"], help="Restrict targets to a source")
    sp.add_argument("--timeout", type=float, default=60.0, help="Per-host command timeout in seconds")
    sp.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute (prefix with --)")

    # push / cp
    sp = sub.add_parser("push", aliases=["cp"], help="Copy a local file/folder to one, `@tag`, or `all` hosts")
    sp.add_argument("src", help="Local file or directory")
    sp.add_argument("target", help="Host alias, comma-separated list, `@tag`, or `all`")
    sp.add_argument("dest", nargs="?", default="", help="Remote destination path (default: ~)")
    sp.add_argument("-u", "--user", help="Override SSH username")

    # pull
    sp = sub.add_parser("pull", help="Copy a file/folder from a host (`<host>:<path>`) to local dir")
    sp.add_argument("remote", help="Remote source as <host>:<path>")
    sp.add_argument("dest", nargs="?", default=".", help="Local destination (default: .)")
    sp.add_argument("-r", "--recursive", action="store_true", help="Copy directories recursively")
    sp.add_argument("-u", "--user", help="Override SSH username")

    # forget
    sp = sub.add_parser("forget", help="Remove stale host key(s) from known_hosts (after rebuild, IP reuse, or snapshot revert)")
    sp.add_argument("target", help="Host alias, IP, host:port, or `all`")
    sp.add_argument("--system", action="store_true", help="With `all`, also clear ~/.ssh/known_hosts (backup created)")

    # alias (VMware pin)
    sp = sub.add_parser("alias", help="Pin a short alias, default user, port, or static IP for a VMware VM")
    sp.add_argument("vm", help="Current VM alias, display name, or index")
    sp.add_argument("name", help="New short alias (e.g. ub22, mint, dc01)")
    sp.add_argument("-u", "--user", help="Default SSH username for this VM")
    sp.add_argument("-p", "--port", type=int, help="Custom SSH port")
    sp.add_argument("--ip", help="Static IP override (skips auto-discovery for this VM)")

    # bootstrap
    sp = sub.add_parser("bootstrap", help="Install OpenSSH Server & push your SSH key to a VM or server")
    sp.add_argument("target", nargs="?", help="Host/VM alias, partial name, or index")
    sp.add_argument("-u", "--user", help="Guest/remote username")
    sp.add_argument("--key", help="SSH private key path to push (.pub)")
    sp.add_argument(
        "--mode",
        choices=["auto", "vmrun", "ssh", "oneliner"],
        default="auto",
        help="Bootstrap method (default: auto)",
    )
    sp.add_argument("--linux", action="store_true", help="Force Linux guest bootstrap")
    sp.add_argument("--windows", action="store_true", help="Force Windows guest bootstrap")

    # power (VMware)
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

    # path
    sp = sub.add_parser("path", help="Add vmssh install directory to your shell rc / User PATH")
    sp.add_argument("--bin-dir", help="Custom bin directory (default: ~/.local/bin or %%LOCALAPPDATA%%\\vmssh)")

    # cyberpatriot (guided all-in-one VMware CyberPatriot workflow)
    sp = sub.add_parser(
        "cyberpatriot",
        aliases=["cpat", "cpvm"],
        help="Guided 1-command setup & SSH for VMware CyberPatriot VMs (find, boot, enable SSH, connect)",
    )
    sp.add_argument("target", nargs="?", help="Optional VM alias, partial name, .vmx path, or folder")
    sp.add_argument("--scan", help="Extra folder to scan for CyberPatriot .vmx files (saved for future runs)")
    sp.add_argument("--oneliner", action="store_true", help="Print & copy a guest SSH setup one-liner immediately")
    sp.add_argument("--tailscale", action="store_true", help="Print & copy a guest SSH + Tailscale setup one-liner (for remote/NAT networks)")
    sp.add_argument("--relay", metavar="VM_IP", help="Print a 1-line Windows Admin PowerShell NAT port-forward command for a VM IP")
    sp.add_argument("--relay-port", type=int, default=2222, help="Host port for --relay forwarding (default: 2222)")
    sp.add_argument("--linux", action="store_true", help="Force Linux guest one-liner / bootstrap")
    sp.add_argument("--windows", action="store_true", help="Force Windows guest one-liner / bootstrap")
    sp.add_argument("-u", "--user", help="Guest SSH username (default: cyberpatriot / Administrator)")
    sp.add_argument("-i", "--key", help="SSH private key path")
    sp.add_argument("--no-connect", action="store_true", help="Set up and sync without opening SSH immediately")

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Ergonomic shortcuts:
    # 1. `vmssh` (no args) -> interactive unified picker
    # 2. `vmssh <host>` (first positional arg not a known subcommand) -> `vmssh ssh <host>`
    # 3. `vmssh tunnel <host> <spec>` -> `vmssh tunnel local <host> <spec>`
    # 4. `vmssh tunnel stop <name>` / `vmssh tunnel logs <name>` maps positional arg to --name cleanly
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
    elif first_pos_idx is not None and raw_argv[first_pos_idx] in ("tunnel", "tun", "t"):
        # Scan past optional flags to find the first positional argument after `tunnel`
        tun_pos_idx: Optional[int] = None
        skip_tun_val = False
        for tidx in range(first_pos_idx + 1, len(raw_argv)):
            tok = raw_argv[tidx]
            if skip_tun_val:
                skip_tun_val = False
                continue
            if tok in ("-n", "--name", "--bind", "-u", "--user", "--lines"):
                skip_tun_val = True
                continue
            if tok.startswith("-"):
                continue
            tun_pos_idx = tidx
            break
        if tun_pos_idx is None:
            if not any(t in ("-h", "--help") for t in raw_argv[first_pos_idx + 1:]):
                raw_argv.append("ls")
        elif raw_argv[tun_pos_idx] not in TUNNEL_ACTIONS:
            raw_argv.insert(tun_pos_idx, "local")

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    cfg = load_config()
    if args.provider:
        cfg["provider"] = args.provider

    sub = args.subcommand
    try:
        if sub == "init":
            return cmd_init(args, cfg)
        if sub == "path":
            return cmd_path(args, cfg)
        if sub in ("cyberpatriot", "cpat", "cpvm"):
            return cmd_cyberpatriot(args, cfg)
        if sub in ("ls", "list"):
            return cmd_list(args, cfg)
        if sub in ("sync", "discover"):
            return cmd_sync(args, cfg)
        if sub == "add":
            return cmd_add(args, cfg)
        if sub in ("rm", "remove"):
            return cmd_rm(args, cfg)
        if sub == "show":
            return cmd_show(args, cfg)
        if sub == "tag":
            return cmd_tag(args, cfg)
        if sub in ("fix", "debug"):
            return cmd_fix(args, cfg)
        if sub == "doctor":
            return cmd_doctor(args, cfg)
        if sub in ("tunnel", "tun", "t"):
            # Map positional `host` -> `name` for `stop` / `logs`
            if args.tunnel_action in ("stop", "logs") and not args.name and args.host:
                args.name = args.host
            return cmd_tunnel(args, cfg)
        if sub == "_tunnel-worker":
            return cmd_tunnel_worker(args, cfg)
        if sub == "copy-id":
            return cmd_copy_id(args, cfg)
        if sub in ("key", "keys"):
            return cmd_key(args, cfg)
        if sub in ("ssh", "connect") or sub is None:
            return cmd_connect(args, cfg)
        if sub in ("exec", "run"):
            return cmd_exec(args, cfg)
        if sub in ("push", "cp"):
            return cmd_push(args, cfg)
        if sub == "pull":
            return cmd_pull(args, cfg)
        if sub == "forget":
            return cmd_forget(args, cfg)
        if sub == "alias":
            return cmd_alias(args, cfg)
        if sub == "bootstrap":
            return cmd_bootstrap(args, cfg)
        if sub == "power":
            return cmd_power(args, cfg)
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
