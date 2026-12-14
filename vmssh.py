#!/usr/bin/env python3
"""
vmssh — AI VM Setup, Built-In MCP Server & Zero-Dependency SSH Toolkit
======================================================================
Set up VMs for AI agents and let AI agents work inside VMs safely across
macOS, Linux, and Windows:
  - 1-Command AI VM Setup (`vmssh sandbox create`, `vmssh agent prep`, `vmssh agent setup`):
      spin up isolated SSH-ready Linux sandboxes (Multipass / Docker), prepare
      existing VMware/VirtualBox/UTM/Tailscale/SSH VMs with safety snapshots,
      workspaces, fast SSH multiplexing, and `@ai` tagging, and wire Claude Code,
      Claude Desktop, Cursor, Windsurf, VS Code, Codex, Gemini CLI, and Antigravity.
  - Built-In Zero-Dependency MCP Server (`vmssh mcp`) & Agent CLI:
      22 structured VM tools (`vm_list`, `vm_sync`, `vm_inspect`, `vm_wait_ready`,
      `vm_exec`, `vm_read_file`, `vm_write_file`, `vm_edit_file`, `vm_list_dir`,
      `vm_grep`, `vm_push`, `vm_pull`, `vm_sync_dir`, `vm_bg_*`, `vm_tunnel_*`,
      `vm_power` snapshots/reverts, `vm_fix`) with `--hosts` allowlist scoping,
      `--readonly` mode, and JSONL audit logging.
  - Smart SSH Diagnostics, Tunnels, Keys & Local VM Auto-Discovery:
      `vmssh fix <host> --fix`, `vmssh doctor`, `vmssh tunnel`, `vmssh copy-id`,
      `vmssh sync` (VMware, Docker, VirtualBox, Multipass, UTM, Tailscale).

Zero third-party dependencies — Python 3.8+ standard library only.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
import difflib
import fnmatch
import getpass
import glob as glob_mod
import io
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
import tarfile
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

VERSION = "2.2.0"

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
    "agent": {},
}


def load_config() -> Dict[str, Any]:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    path = vmssh_config_path()
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                for k, v in loaded.items():
                    if k in ("vms", "hosts", "host_tags", "agent") and isinstance(v, dict):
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
    """Find registered / known .vmx paths (including stopped VMs)."""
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
        ])
    elif IS_WINDOWS:
        search_dirs.extend([
            h / "Documents" / "Virtual Machines",
            h / "Desktop",
            h / "Downloads",
            Path(r"C:\VMs"),
        ])
    else:
        search_dirs.extend([
            h / "vmware",
            h / "Desktop",
            h / "Downloads",
        ])

    visited_dirs: Set[str] = set()
    for sdir in search_dirs:
        if not sdir.is_dir():
            continue
        norm_sdir = os.path.normcase(os.path.normpath(str(sdir)))
        if norm_sdir in visited_dirs:
            continue
        visited_dirs.add(norm_sdir)
        # Deeper walk in dedicated VM dirs, shallower in Desktop/Downloads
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


def find_tailscale_bin() -> Optional[str]:
    """Locate the Tailscale CLI binary across macOS, Linux, and Windows.

    Handles common install pitfalls:
      - macOS GUI app (/Applications/Tailscale.app/Contents/MacOS/Tailscale) not on PATH
      - macOS dual-install conflict (Tailscale.app vs Homebrew CLI formula)
      - Windows fresh winget/MSI install not yet reflected in current terminal PATH
      - VMSSH_TAILSCALE_BIN environment override
    """
    override = os.environ.get("VMSSH_TAILSCALE_BIN")
    if override:
        p = Path(override).expanduser()
        if p.is_file():
            return str(p)
        resolved = shutil.which(override)
        if resolved:
            return resolved

    candidates: List[str] = []
    which_ts = shutil.which("tailscale") or (shutil.which("tailscale.exe") if IS_WINDOWS else None)

    if IS_MACOS:
        app_cli = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
        if Path(app_cli).is_file():
            candidates.append(app_cli)
        if which_ts and which_ts not in candidates:
            candidates.append(which_ts)
        for p_str in ("/opt/homebrew/bin/tailscale", "/usr/local/bin/tailscale"):
            if Path(p_str).is_file() and p_str not in candidates:
                candidates.append(p_str)
        # If both Tailscale.app and Homebrew CLI exist, prefer whichever daemon is actually responding
        if len(candidates) > 1:
            for cand in candidates:
                try:
                    r = subprocess.run(
                        [cand, "status", "--json"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=2.0,
                    )
                    if r.stdout.strip().startswith("{"):
                        return cand
                except Exception:
                    continue
        return candidates[0] if candidates else None

    if IS_WINDOWS:
        if which_ts:
            candidates.append(which_ts)
        for env_key, default_dir in (
            ("ProgramFiles", r"C:\Program Files"),
            ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            ("LOCALAPPDATA", ""),
        ):
            base = os.environ.get(env_key) or default_dir
            if base:
                p = Path(base) / "Tailscale" / "tailscale.exe"
                if p.is_file() and str(p) not in candidates:
                    candidates.append(str(p))
        return candidates[0] if candidates else None

    # Linux / BSD
    if which_ts:
        return which_ts
    for p_str in ("/usr/bin/tailscale", "/usr/local/bin/tailscale", "/sbin/tailscale"):
        if Path(p_str).is_file():
            return p_str
    return None


def detect_tailscale_conflicts() -> List[str]:
    """Detect known Tailscale installation conflicts (e.g. macOS GUI app + Homebrew formula)."""
    warnings: List[str] = []
    if IS_MACOS:
        app_cli = Path("/Applications/Tailscale.app/Contents/MacOS/Tailscale")
        if app_cli.is_file():
            for brew_bin in (Path("/opt/homebrew/bin/tailscale"), Path("/usr/local/bin/tailscale")):
                if brew_bin.is_file():
                    try:
                        resolved = brew_bin.resolve()
                    except OSError:
                        resolved = brew_bin
                    if "Tailscale.app" not in str(resolved):
                        warnings.append(
                            f"Both Tailscale.app and Homebrew CLI ({brew_bin}) are installed, which can cause "
                            f"daemon socket conflicts. Recommended fix: `brew uninstall tailscale` (keep Tailscale.app)."
                        )
                        break
    return warnings


def get_tailscale_status(ts_bin: str, timeout: float = 4.0) -> Dict[str, Any]:
    """Query `tailscale status --json` and normalize daemon/auth/IP state.

    Note: Tailscale CLI exits non-zero when Stopped or NeedsLogin while still
    printing valid JSON to stdout — always parse stdout JSON before treating the
    daemon as unreachable.
    """
    info: Dict[str, Any] = {
        "ok": False,
        "daemon_up": False,
        "state": "DaemonDown",
        "ipv4": "",
        "ipv6": "",
        "dns_name": "",
        "hostname": "",
        "tailnet": "",
        "auth_url": "",
        "online_peers": 0,
        "total_peers": 0,
        "error": "",
        "raw": {},
    }
    try:
        res = subprocess.run(
            [ts_bin, "status", "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        info["error"] = f"Tailscale binary not found: {ts_bin}"
        return info
    except subprocess.TimeoutExpired:
        info["error"] = "Timed out querying tailscaled"
        return info
    except Exception as exc:
        info["error"] = str(exc)
        return info

    raw_out = (res.stdout or "").strip()
    raw_err = (res.stderr or "").strip()
    data: Optional[Dict[str, Any]] = None
    if raw_out.startswith("{"):
        try:
            parsed = json.loads(raw_out)
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            data = None

    if data is None:
        info["error"] = raw_err or raw_out or f"tailscale status exited with code {res.returncode}"
        return info

    state = str(data.get("BackendState") or "Unknown")
    self_node = data.get("Self") or {}
    ips = self_node.get("TailscaleIPs") or []
    ipv4 = next((str(ip) for ip in ips if "." in str(ip)), "")
    ipv6 = next((str(ip) for ip in ips if ":" in str(ip)), "")
    dns_name = str(self_node.get("DNSName") or "").rstrip(".")
    hostname = str(self_node.get("HostName") or "")
    tailnet = str((data.get("CurrentTailnet") or {}).get("Name") or "")
    auth_url = str(data.get("AuthURL") or "")
    peers = data.get("Peer") or {}
    total_peers = len(peers) if isinstance(peers, dict) else 0
    online_peers = (
        sum(1 for p in peers.values() if isinstance(p, dict) and p.get("Online"))
        if isinstance(peers, dict)
        else 0
    )

    info.update(
        {
            "ok": True,
            "daemon_up": True,
            "state": state,
            "ipv4": ipv4,
            "ipv6": ipv6,
            "dns_name": dns_name,
            "hostname": hostname,
            "tailnet": tailnet,
            "auth_url": auth_url,
            "online_peers": online_peers,
            "total_peers": total_peers,
            "error": raw_err if res.returncode != 0 and state != "Running" else "",
            "raw": data,
        }
    )
    return info


def discover_tailscale_hosts(cfg: Dict[str, Any]) -> List[HostEntry]:
    """Discover online Tailscale tailnet peers via `tailscale status --json`."""
    ts = find_tailscale_bin()
    if not ts:
        return []
    st = get_tailscale_status(ts, timeout=3.0)
    if not st["ok"] or st["state"] != "Running":
        return []
    data = st["raw"]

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
        ip = next((str(x) for x in ips if "." in str(x)), str(ips[0]) if ips else dns_name)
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

    script_path = getattr(args, "script", None)
    use_stdin = bool(getattr(args, "stdin", False))
    stdin_data: Optional[str] = None

    if script_path:
        sp = Path(script_path).expanduser()
        if not sp.is_file():
            log_fail(f"Script file not found: {sp}")
            return 2
        remote_cmd = sp.read_text(encoding="utf-8")
    else:
        if not command_parts:
            log_fail("Provide a command to run, e.g.: vmssh exec @prod -- uname -a")
            return 2
        remote_cmd = " ".join(command_parts) if len(command_parts) > 1 else command_parts[0]

    if use_stdin:
        stdin_data = sys.stdin.read()

    env_map: Dict[str, str] = {}
    for item in (getattr(args, "env", None) or []):
        if "=" not in item:
            log_fail(f"Invalid --env entry '{item}' (expected KEY=VALUE).")
            return 2
        k, v = item.split("=", 1)
        k = k.strip()
        if not k:
            log_fail(f"Invalid --env key in '{item}'.")
            return 2
        env_map[k] = v

    json_out = bool(getattr(args, "json", False))
    raw_out = bool(getattr(args, "raw", False))
    cwd = getattr(args, "cwd", None)
    shell = getattr(args, "shell", "auto") or "auto"
    max_output = getattr(args, "max_output", 0) or 0

    hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=False, source_filter=getattr(args, "source", None))
    targets = resolve_target_hosts(hosts, args.target, cfg=cfg)
    if not targets:
        if json_out:
            print(json.dumps({"ok": False, "error": f"No reachable hosts matched '{args.target}'.", "results": []}, indent=2))
        else:
            log_fail(f"No reachable hosts matched '{args.target}'.")
        return 1

    def _run_one(h: HostEntry) -> Dict[str, Any]:
        return agent_exec_on_host(
            h,
            cfg,
            remote_cmd,
            cwd=cwd,
            env=env_map or None,
            stdin_data=stdin_data,
            timeout=args.timeout,
            max_output_bytes=max_output,
            shell=shell,
            user_override=args.user,
            non_interactive=bool(json_out or raw_out or cwd or env_map or script_path),
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(targets))) as pool:
        results = list(pool.map(_run_one, targets))

    if json_out:
        if len(results) == 1:
            print(json.dumps(results[0], indent=2))
        else:
            print(json.dumps({
                "ok": all(r["ok"] for r in results),
                "results": results,
            }, indent=2))
        if len(results) == 1:
            return int(results[0]["exit_code"]) if results[0]["exit_code"] != 0 else 0
        return 0 if all(r["ok"] for r in results) else 1

    if raw_out:
        failures = 0
        for r in results:
            if r["stdout"]:
                sys.stdout.write(r["stdout"])
                if not r["stdout"].endswith("\n"):
                    sys.stdout.write("\n")
            if r["stderr"]:
                sys.stderr.write(r["stderr"])
                if not r["stderr"].endswith("\n"):
                    sys.stderr.write("\n")
            if r["exit_code"] != 0:
                failures += 1
        if len(results) == 1:
            return int(results[0]["exit_code"])
        return 1 if failures else 0

    failures = 0
    for r in results:
        rc = int(r["exit_code"])
        badge = c_green("OK") if rc == 0 else c_red(f"EXIT {rc}")
        print(f"\n{c_bold('=== ' + r['host'])} ({r['hostname'] or '-'}) [{badge}{c_bold('] ===')}")
        if r["stdout"]:
            print(r["stdout"].rstrip("\n"))
        if r["stderr"]:
            print(c_red(r["stderr"].rstrip("\n")), file=sys.stderr)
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
    ts_bin = find_tailscale_bin()
    if ts_bin:
        ts_st = get_tailscale_status(ts_bin, timeout=2.0)
        ts_label = f"tailscale ({ts_st['state']})" if ts_st["daemon_up"] else "tailscale (daemon stopped)"
        avail_providers.append(ts_label)
    log_info(f"Discovery providers detected: {', '.join(avail_providers) if avail_providers else 'none (using ~/.ssh/config & managed hosts)'}")
    for ts_warn in detect_tailscale_conflicts():
        log_warn(ts_warn)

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


# ---------------------------------------------------------------------------
# Tailscale Guided Install, Daemon Recovery & Login (`vmssh tailscale`)
# ---------------------------------------------------------------------------


def build_tailscale_linux_snippet(
    authkey: str = "",
    hostname: str = "",
    enable_ssh: bool = False,
    qr: bool = False,
    standalone: bool = True,
) -> str:
    """Build a hardened Bash snippet to install Tailscale, start tailscaled, and login cleanly."""
    lines: List[str] = []
    if standalone:
        lines.extend(
            [
                "set -e",
                "CONN_USER=\"$(whoami)\"",
                "run_root() {",
                "  if [ \"$(id -u)\" -eq 0 ]; then \"$@\";",
                "  elif command -v sudo >/dev/null 2>&1; then sudo \"$@\";",
                "  else echo 'Need root or sudo to install/start Tailscale.' >&2; return 1; fi",
                "}",
            ]
        )

    lines.extend(
        [
            "if ! command -v tailscale >/dev/null 2>&1; then",
            "  if command -v curl >/dev/null 2>&1; then",
            "    curl -fsSL https://tailscale.com/install.sh | sh",
            "  elif command -v wget >/dev/null 2>&1; then",
            "    wget -qO- https://tailscale.com/install.sh | sh",
            "  else",
            "    echo 'Error: install curl or wget first (e.g. sudo apt-get install -y curl).' >&2; exit 1",
            "  fi",
            "fi",
            "if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then",
            "  run_root systemctl enable --now tailscaled >/dev/null 2>&1 || true",
            "elif command -v service >/dev/null 2>&1; then",
            "  run_root service tailscaled start >/dev/null 2>&1 || true",
            "fi",
            "for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do",
            "  tailscale status --json 2>/dev/null | grep -q '\"BackendState\"' && break",
            "  sleep 1",
            "done",
        ]
    )

    up_flags: List[str] = []
    if authkey:
        up_flags.append(f"--authkey={shlex.quote(authkey)}")
    if hostname:
        up_flags.append(f"--hostname={shlex.quote(hostname)}")
    if enable_ssh:
        up_flags.append("--ssh")
    if qr:
        up_flags.append("--qr")
    extra = (" " + " ".join(up_flags)) if up_flags else ""

    lines.extend(
        [
            "OP_FLAG=\"\"",
            "[ \"$(id -u)\" -ne 0 ] && [ -n \"$CONN_USER\" ] && OP_FLAG=\"--operator=$CONN_USER\"",
            f"if ! run_root tailscale up $OP_FLAG{extra}; then",
            f"  run_root tailscale up --reset $OP_FLAG{extra}",
            "fi",
            "TS_IP=\"$(tailscale ip -4 2>/dev/null | head -n1)\"",
            "[ -n \"$TS_IP\" ] && echo \"VMSSH_TAILSCALE_CONNECT: $CONN_USER@$TS_IP\" || true",
        ]
    )
    return "\n".join(lines) + "\n"


def _ps_quote(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


def build_tailscale_windows_snippet(
    authkey: str = "",
    hostname: str = "",
    qr: bool = False,
) -> str:
    """Build a hardened PowerShell snippet to install Tailscale, start its service, and login cleanly."""
    up_args = ["'up'"]
    if authkey:
        up_args.append(_ps_quote(f"--authkey={authkey}"))
    if hostname:
        up_args.append(_ps_quote(f"--hostname={hostname}"))
    if qr:
        up_args.append("'--qr'")
    args_expr = ", ".join(up_args)

    return (
        "function Find-TailscaleExe {\n"
        "  $cmd = Get-Command tailscale -ErrorAction SilentlyContinue\n"
        "  if ($cmd) { return $cmd.Source }\n"
        "  foreach ($p in @(\"$env:ProgramFiles\\Tailscale\\tailscale.exe\", \"${env:ProgramFiles(x86)}\\Tailscale\\tailscale.exe\")) {\n"
        "    if ($p -and (Test-Path -LiteralPath $p)) { return $p }\n"
        "  }\n"
        "  return $null\n"
        "}\n"
        "$tsExe = Find-TailscaleExe\n"
        "if (-not $tsExe) {\n"
        "  if (Get-Command winget -ErrorAction SilentlyContinue) {\n"
        "    winget install --id Tailscale.Tailscale -e --accept-source-agreements --accept-package-agreements | Out-Null\n"
        "  } elseif (Get-Command choco -ErrorAction SilentlyContinue) {\n"
        "    choco install tailscale -y | Out-Null\n"
        "  } else {\n"
        "    Write-Error 'Install Tailscale from https://tailscale.com/download/windows first.'; exit 1\n"
        "  }\n"
        "  $tsExe = Find-TailscaleExe\n"
        "}\n"
        "if (-not $tsExe) { Write-Error 'Tailscale executable not found after install.'; exit 1 }\n"
        "try { Start-Service -Name Tailscale -ErrorAction SilentlyContinue } catch {}\n"
        "$ipn = Join-Path (Split-Path -Parent $tsExe) 'tailscale-ipn.exe'\n"
        "if (Test-Path -LiteralPath $ipn) { try { Start-Process -FilePath $ipn -ErrorAction SilentlyContinue } catch {} }\n"
        "for ($i = 0; $i -lt 20; $i++) {\n"
        "  $st = (& $tsExe status --json 2>$null | Out-String)\n"
        "  if ($st -match 'BackendState') { break }\n"
        "  Start-Sleep -Seconds 1\n"
        "}\n"
        f"$upArgs = @({args_expr})\n"
        "& $tsExe @upArgs\n"
        "if ($LASTEXITCODE -ne 0) {\n"
        "  $resetArgs = @('up', '--reset') + $upArgs[1..($upArgs.Length - 1)]\n"
        "  & $tsExe @resetArgs\n"
        "}\n"
        "$tsIp = (& $tsExe ip -4 2>$null | Select-Object -First 1)\n"
        "if ($tsIp) { Write-Output \"VMSSH_TAILSCALE_CONNECT: $env:USERNAME@$tsIp\" }\n"
    )


def build_tailscale_oneliner(
    is_windows: bool,
    authkey: str = "",
    hostname: str = "",
    enable_ssh: bool = False,
    qr: bool = False,
) -> str:
    """Generate a single-line copy-paste command to install and log into Tailscale on a guest VM."""
    if is_windows:
        ps = build_tailscale_windows_snippet(authkey=authkey, hostname=hostname, qr=qr)
        encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
        return f"powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}"
    script = build_tailscale_linux_snippet(
        authkey=authkey,
        hostname=hostname,
        enable_ssh=enable_ssh,
        qr=qr,
        standalone=True,
    )
    encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return f"echo '{encoded}' | base64 -d | bash"


def ensure_tailscale_daemon(ts_bin: str, wait_secs: float = 20.0) -> Dict[str, Any]:
    """Ensure the local Tailscale daemon/service is running and responding to `status --json`."""
    st = get_tailscale_status(ts_bin)
    if st["daemon_up"] and st["state"] not in ("Starting", "NoState"):
        return st

    if not st["daemon_up"]:
        log_info("Tailscale daemon is not running yet — starting it...")
        if IS_MACOS:
            if Path("/Applications/Tailscale.app").exists() or "Tailscale.app" in ts_bin:
                subprocess.run(["open", "-a", "Tailscale"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                log_info("Launched Tailscale.app (if macOS asks to approve the Network Extension, click Allow).")
            elif shutil.which("brew"):
                cmd = ["brew", "services", "start", "tailscale"]
                if os.geteuid() != 0 and shutil.which("sudo"):
                    cmd = ["sudo"] + cmd
                subprocess.run(cmd)
        elif IS_LINUX:
            prefix = ["sudo"] if (os.geteuid() != 0 and shutil.which("sudo")) else []
            if Path("/run/systemd/system").is_dir() and shutil.which("systemctl"):
                subprocess.run(prefix + ["systemctl", "enable", "--now", "tailscaled"])
            elif shutil.which("service"):
                subprocess.run(prefix + ["service", "tailscaled", "start"])
            else:
                log_warn(
                    "No systemd/init service manager detected (e.g. container or WSL without systemd). "
                    "Start the daemon manually in another terminal: `sudo tailscaled --tun=userspace-networking`"
                )
        elif IS_WINDOWS:
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Start-Service -Name Tailscale -ErrorAction SilentlyContinue"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            ipn = Path(ts_bin).parent / "tailscale-ipn.exe"
            if ipn.is_file():
                try:
                    subprocess.Popen([str(ipn)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except Exception:
                    pass

    deadline = time.time() + max(1.0, wait_secs)
    while time.time() < deadline:
        st = get_tailscale_status(ts_bin, timeout=3.0)
        if st["daemon_up"] and st["state"] not in ("Starting", "NoState"):
            return st
        time.sleep(1.0)
    return get_tailscale_status(ts_bin, timeout=3.0)


def install_tailscale() -> Optional[str]:
    """Install Tailscale using the safest official method for the current OS."""
    existing = find_tailscale_bin()
    if existing:
        return existing

    if IS_MACOS:
        if shutil.which("brew"):
            log_info("Installing Tailscale via Homebrew (`brew install --cask tailscale`)...")
            res = subprocess.run(["brew", "install", "--cask", "tailscale"])
            if res.returncode != 0:
                log_fail("Homebrew cask install failed. You can also install Tailscale from https://tailscale.com/download/mac")
                return None
        else:
            log_fail("Homebrew is not installed, so Tailscale cannot be auto-installed from the terminal on macOS.")
            log_info("Install Tailscale from the Mac App Store or https://tailscale.com/download/mac, then re-run `vmssh tailscale`.")
            return None
    elif IS_LINUX:
        if shutil.which("curl"):
            log_info("Installing Tailscale via official install script (`curl -fsSL https://tailscale.com/install.sh | sh`)...")
            res = subprocess.run(["sh", "-c", "curl -fsSL https://tailscale.com/install.sh | sh"])
        elif shutil.which("wget"):
            log_info("Installing Tailscale via official install script (`wget -qO- https://tailscale.com/install.sh | sh`)...")
            res = subprocess.run(["sh", "-c", "wget -qO- https://tailscale.com/install.sh | sh"])
        else:
            log_fail("Neither `curl` nor `wget` is installed. Install one first (e.g. `sudo apt-get install -y curl`) and re-run `vmssh tailscale`.")
            return None
        if res.returncode != 0:
            log_fail("Tailscale install script failed. See output above.")
            return None
    elif IS_WINDOWS:
        if shutil.which("winget"):
            log_info("Installing Tailscale via winget (`Tailscale.Tailscale`)...")
            res = subprocess.run(
                [
                    "winget", "install", "--id", "Tailscale.Tailscale", "-e",
                    "--accept-source-agreements", "--accept-package-agreements",
                ]
            )
            if res.returncode != 0:
                log_fail("winget install failed. Download Tailscale directly from https://tailscale.com/download/windows")
                return None
        elif shutil.which("choco"):
            log_info("Installing Tailscale via Chocolatey (`choco install tailscale -y`)...")
            res = subprocess.run(["choco", "install", "tailscale", "-y"])
            if res.returncode != 0:
                log_fail("Chocolatey install failed. Download Tailscale from https://tailscale.com/download/windows")
                return None
        else:
            log_fail("Neither `winget` nor `choco` was found.")
            log_info("Download and run the official installer from https://tailscale.com/download/windows, then re-run `vmssh tailscale`.")
            return None
    else:
        log_fail(f"Unsupported OS for automatic Tailscale install: {platform.system()}")
        return None

    return find_tailscale_bin()


def build_tailscale_up_cmd(
    ts_bin: str,
    *,
    use_sudo: bool = False,
    authkey: str = "",
    hostname: str = "",
    enable_ssh: bool = False,
    qr: bool = False,
    reauth: bool = False,
    reset: bool = False,
    operator_user: str = "",
) -> List[str]:
    """Construct a safe `tailscale up` command list."""
    cmd: List[str] = []
    if use_sudo and not IS_WINDOWS:
        cmd.append("sudo")
    cmd.extend([ts_bin, "up"])
    if authkey:
        cmd.append(f"--authkey={authkey}")
    if hostname:
        cmd.append(f"--hostname={hostname}")
    if enable_ssh and not IS_WINDOWS:
        cmd.append("--ssh")
    if qr:
        cmd.append("--qr")
    if reauth:
        cmd.append("--force-reauth")
    if reset:
        cmd.append("--reset")
    if operator_user and IS_LINUX and use_sudo:
        cmd.append(f"--operator={operator_user}")
    return cmd


def _run_streaming_capture(cmd: List[str]) -> Tuple[int, str]:
    """Run a command streaming combined stdout/stderr live while also capturing text for error recovery."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    chunks: List[str] = []
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            chunks.append(line)
    finally:
        proc.stdout.close()
    rc = proc.wait()
    return rc, "".join(chunks)


def run_tailscale_login(
    ts_bin: str,
    *,
    authkey: str = "",
    hostname: str = "",
    enable_ssh: bool = False,
    qr: bool = False,
    reauth: bool = False,
    reset: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    """Run `tailscale up` with automatic recovery for common Linux/macOS/Windows pitfalls."""
    if enable_ssh and IS_WINDOWS:
        log_warn("Tailscale SSH server (`--ssh`) is not supported on Windows; continuing without `--ssh`.")
        enable_ssh = False

    is_non_root_linux = IS_LINUX and hasattr(os, "geteuid") and os.geteuid() != 0
    current_user = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
    use_sudo = False

    if is_non_root_linux and shutil.which("sudo"):
        # Pre-authenticate sudo cleanly on the controlling TTY so streaming output is never garbled
        use_sudo = True
        log_info("Linux requires root privileges for `tailscale up` (will also grant `--operator` to your user).")
        sudo_check = subprocess.run(["sudo", "-v"])
        if sudo_check.returncode != 0:
            log_warn("`sudo` authentication failed; attempting `tailscale up` without sudo...")
            use_sudo = False

    cmd = build_tailscale_up_cmd(
        ts_bin,
        use_sudo=use_sudo,
        authkey=authkey,
        hostname=hostname,
        enable_ssh=enable_ssh,
        qr=qr,
        reauth=reauth,
        reset=reset,
        operator_user=current_user,
    )
    log_info("Connecting & authenticating with Tailscale (open the login link below if prompted)...")
    rc, out = _run_streaming_capture(cmd)
    low = out.lower()

    # Recovery 1: Non-default flags conflict -> retry cleanly with --reset
    if rc != 0 and not reset and ("non-default flags" in low or "--reset" in low):
        log_warn("Tailscale reported existing non-default flags — retrying automatically with `--reset`...")
        cmd = build_tailscale_up_cmd(
            ts_bin,
            use_sudo=use_sudo,
            authkey=authkey,
            hostname=hostname,
            enable_ssh=enable_ssh,
            qr=qr,
            reauth=reauth,
            reset=True,
            operator_user=current_user,
        )
        rc, out = _run_streaming_capture(cmd)
        low = out.lower()

    # Recovery 2: Linux access denied when sudo wasn't used -> retry with sudo + --operator
    if rc != 0 and not use_sudo and not IS_WINDOWS and ("access denied" in low or "permission denied" in low) and shutil.which("sudo"):
        log_warn("Tailscale returned Access Denied — retrying with `sudo`...")
        subprocess.run(["sudo", "-v"])
        cmd = build_tailscale_up_cmd(
            ts_bin,
            use_sudo=True,
            authkey=authkey,
            hostname=hostname,
            enable_ssh=enable_ssh,
            qr=qr,
            reauth=reauth,
            reset=reset,
            operator_user=current_user,
        )
        rc, out = _run_streaming_capture(cmd)
        low = out.lower()

    # Recovery 3: Daemon went away right before `up` -> restart daemon and retry once
    if rc != 0 and ("failed to connect to local tailscaled" in low or "tailscaled" in low and "not running" in low):
        log_warn("Lost connection to local tailscaled — restarting daemon and retrying once...")
        ensure_tailscale_daemon(ts_bin, wait_secs=15.0)
        rc, out = _run_streaming_capture(cmd)

    # Wait briefly for BackendState == Running and IPv4 assignment
    st = get_tailscale_status(ts_bin, timeout=4.0)
    if rc == 0:
        deadline = time.time() + 10.0
        while time.time() < deadline and (st["state"] != "Running" or not st["ipv4"]):
            time.sleep(1.0)
            st = get_tailscale_status(ts_bin, timeout=3.0)
    return rc, st


def _print_tailscale_summary(ts_bin: str, st: Dict[str, Any]) -> None:
    """Pretty-print Tailscale status details."""
    state = st["state"]
    state_colored = c_green(state) if state == "Running" else (c_yellow(state) if st["daemon_up"] else c_red(state))
    print(f"  Binary         : {ts_bin}")
    print(f"  State          : {state_colored}")
    if st["ipv4"]:
        print(f"  Tailscale IPv4 : {c_bold(st['ipv4'])}")
    if st["dns_name"]:
        print(f"  MagicDNS       : {st['dns_name']}")
    if st["tailnet"]:
        print(f"  Tailnet        : {st['tailnet']}")
    if st["daemon_up"]:
        print(f"  Peers          : {st['online_peers']} online / {st['total_peers']} total")
    if st["auth_url"]:
        print(f"  Login URL      : {c_cyan(st['auth_url'])}")
    if st["error"] and not st["daemon_up"]:
        print(f"  Daemon error   : {st['error']}")


def cmd_tailscale(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    """One-command bug-free Tailscale installer, daemon fixer, login helper, and peer sync."""
    action = (getattr(args, "ts_action", None) or "setup").lower()
    authkey = getattr(args, "authkey", None) or os.environ.get("TS_AUTHKEY", "")
    hostname = getattr(args, "hostname", None) or ""
    enable_ssh = bool(getattr(args, "ssh", False))
    qr = bool(getattr(args, "qr", False))
    reauth = bool(getattr(args, "reauth", False))
    reset = bool(getattr(args, "reset", False))
    no_sync = bool(getattr(args, "no_sync", False))

    # Action: generate hardened guest VM one-liner
    if action == "oneliner":
        if getattr(args, "windows", False):
            is_win = True
        elif getattr(args, "linux", False):
            is_win = False
        else:
            choice = input("Target OS for Tailscale one-liner — [1] Linux or [2] Windows [1]: ").strip()
            is_win = choice == "2" or choice.lower().startswith("w")
        oneliner = build_tailscale_oneliner(
            is_windows=is_win,
            authkey=authkey,
            hostname=hostname,
            enable_ssh=enable_ssh,
            qr=qr,
        )
        copied = copy_to_clipboard(oneliner)
        os_label = "Windows (PowerShell as Administrator)" if is_win else "Linux (Bash)"
        log_ok(f"Hardened Tailscale install + login one-liner for {os_label}:")
        print()
        print(oneliner)
        print()
        if copied:
            log_info("Copied to your clipboard! Paste it into the target machine and press Enter.")
        return 0

    # Check for macOS dual-install conflicts early
    for warn in detect_tailscale_conflicts():
        log_warn(warn)

    # Action: status
    if action == "status":
        ts_bin = find_tailscale_bin()
        if not ts_bin:
            log_warn("Tailscale is not installed. Run `vmssh tailscale` to install and log in automatically.")
            return 1
        st = get_tailscale_status(ts_bin)
        print(c_bold("Tailscale Status"))
        _print_tailscale_summary(ts_bin, st)
        if not st["daemon_up"]:
            log_info("Run `vmssh tailscale` to start the daemon and connect.")
            return 1
        if st["state"] == "NeedsLogin":
            log_info("Run `vmssh tailscale login` to sign in.")
        elif st["state"] == "Stopped":
            log_info("Run `vmssh tailscale up` to reconnect.")
        elif st["state"] == "NeedsMachineAuth":
            log_warn("This device is waiting for approval in your Tailscale Admin Console (https://login.tailscale.com/admin/machines).")
        return 0 if st["state"] == "Running" else 1

    # Action: logout / down
    if action in ("logout", "down"):
        ts_bin = find_tailscale_bin()
        if not ts_bin:
            log_warn("Tailscale is not installed.")
            return 1
        sub_cmd = "logout" if action == "logout" else "down"
        cmd = [ts_bin, sub_cmd]
        if IS_LINUX and hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo"):
            cmd = ["sudo"] + cmd
        res = subprocess.run(cmd)
        if res.returncode == 0:
            log_ok(f"Tailscale `{sub_cmd}` completed.")
        else:
            log_fail(f"Tailscale `{sub_cmd}` exited with code {res.returncode}.")
        return res.returncode

    # Actions: setup (default), install, login / up
    ts_bin = find_tailscale_bin()
    if ts_bin:
        log_ok(f"Tailscale CLI found: {ts_bin}")
    else:
        log_info("Tailscale is not installed yet — installing now...")
        ts_bin = install_tailscale()
        if not ts_bin:
            return 1
        log_ok(f"Tailscale installed: {ts_bin}")

    st = ensure_tailscale_daemon(ts_bin, wait_secs=20.0)
    if not st["daemon_up"]:
        log_fail("Tailscale daemon did not become ready in time.")
        if st["error"]:
            log_info(f"Details: {st['error']}")
        if IS_MACOS:
            log_info("On macOS: open Tailscale from Applications, approve the System/Network Extension if prompted, then re-run `vmssh tailscale`.")
        elif IS_LINUX:
            log_info("On Linux: check `sudo systemctl status tailscaled` (or start `sudo tailscaled` in containers/WSL).")
        elif IS_WINDOWS:
            log_info("On Windows: start the 'Tailscale' Windows service or open Tailscale from the Start Menu, then re-run `vmssh tailscale`.")
        return 1

    log_ok(f"Tailscale daemon is running (state: {st['state']}).")

    if action == "install":
        _print_tailscale_summary(ts_bin, st)
        if st["state"] != "Running":
            log_info("Next step: run `vmssh tailscale login` to sign in.")
        return 0

    # Determine whether we need to run `tailscale up`
    needs_up = (
        st["state"] != "Running"
        or bool(authkey)
        or bool(hostname)
        or enable_ssh
        or reauth
        or reset
    )
    if not needs_up:
        log_ok("Already logged in and connected to Tailscale!")
        _print_tailscale_summary(ts_bin, st)
    else:
        rc, st = run_tailscale_login(
            ts_bin,
            authkey=authkey,
            hostname=hostname,
            enable_ssh=enable_ssh,
            qr=qr,
            reauth=reauth,
            reset=reset,
        )
        if rc != 0:
            log_fail(f"Tailscale login did not complete cleanly (exit code {rc}).")
            _print_tailscale_summary(ts_bin, st)
            return rc or 1

        if st["state"] == "NeedsMachineAuth":
            log_warn("Signed in, but your tailnet requires admin approval for new devices.")
            log_info("Approve this machine at https://login.tailscale.com/admin/machines, then run `vmssh tailscale status`.")
            _print_tailscale_summary(ts_bin, st)
            return 0

        if st["state"] != "Running":
            log_warn(f"Tailscale finished with state '{st['state']}'. Check status with `vmssh tailscale status`.")
            _print_tailscale_summary(ts_bin, st)
            return 1

        log_ok("Tailscale is installed, logged in, and connected!")
        _print_tailscale_summary(ts_bin, st)

    # Optionally sync Tailscale peers into SSH config so `vmssh <peer>` / `ssh <peer>` works right away
    if not no_sync and st["state"] == "Running":
        ts_hosts = discover_tailscale_hosts(cfg)
        if ts_hosts:
            sync_ssh_config(ts_hosts, cfg, quiet=True)
            log_ok(f"Synced {len(ts_hosts)} online Tailscale peer(s) to SSH config (run `vmssh ls --tailscale` to view).")
        else:
            log_info("No other online Tailscale peers found yet (run `vmssh sync --tailscale` once another device joins).")
    return 0


# ---------------------------------------------------------------------------
# AI Agent Integration: VM Primitives, Built-in MCP Server & Client Setup
# ---------------------------------------------------------------------------

_AGENT_OS_CACHE: Dict[str, bool] = {}

AGENT_READONLY_TOOLS: Set[str] = {
    "vm_list",
    "vm_inspect",
    "vm_wait_ready",
    "vm_read_file",
    "vm_list_dir",
    "vm_grep",
    "vm_bg_status",
    "vm_bg_logs",
    "vm_tunnel_list",
    "vm_fix",
}

DEFAULT_SYNC_EXCLUDES: Tuple[str, ...] = (
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    ".DS_Store",
    "dist",
    "build",
    "*.pyc",
)


def get_host_workspace(cfg: Dict[str, Any], alias: str) -> str:
    ws_map = (cfg.get("agent") or {}).get("host_workspaces") or {}
    if isinstance(ws_map, dict):
        return str(ws_map.get(alias) or ws_map.get(alias.lower()) or "")
    return ""


def set_host_workspace(cfg: Dict[str, Any], alias: str, workspace: str) -> None:
    agent_cfg = cfg.setdefault("agent", {})
    ws_map = agent_cfg.setdefault("host_workspaces", {})
    if workspace:
        ws_map[alias] = workspace
    else:
        ws_map.pop(alias, None)
    save_config(cfg)


def agent_audit_log_path() -> Path:
    override = os.environ.get("VMSSH_AGENT_AUDIT_LOG")
    if override:
        return Path(override).expanduser()
    return vmssh_config_dir() / "agent-audit.jsonl"


def append_agent_audit(
    tool: str,
    host: str = "",
    ok: bool = True,
    summary: str = "",
    duration_ms: Optional[float] = None,
    error: str = "",
    log_path: Optional[Path] = None,
) -> None:
    if os.environ.get("VMSSH_AGENT_NO_AUDIT") == "1":
        return
    path = log_path or agent_audit_log_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tool": tool,
            "host": host,
            "ok": bool(ok),
            "duration_ms": round(duration_ms, 1) if duration_ms is not None else None,
            "summary": summary[:300],
            "error": error[:300] if error else "",
        }
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def read_agent_audit(
    limit: int = 30,
    host_filter: str = "",
    log_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    path = log_path or agent_audit_log_path()
    if not path.is_file():
        return []
    entries: List[Dict[str, Any]] = []
    hf = host_filter.strip().lower()
    try:
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    if hf and str(obj.get("host", "")).lower() != hf:
                        continue
                    entries.append(obj)
            except json.JSONDecodeError:
                continue
    except OSError:
        return []
    if limit > 0:
        return entries[-limit:]
    return entries


def _ps_encode(script: str) -> str:
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _ps_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _ps_cmd(script: str) -> str:
    header = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
    return f"powershell -NoProfile -NonInteractive -EncodedCommand {_ps_encode(header + script)}"


def _truncate_text(text: str, max_bytes: int) -> Tuple[str, bool]:
    if not max_bytes or max_bytes <= 0:
        return text, False
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text, False
    clipped = raw[:max_bytes].decode("utf-8", errors="ignore")
    omitted = len(raw) - max_bytes
    return f"{clipped}\n... [truncated {omitted} bytes]", True


def _is_host_windows(host: HostEntry) -> bool:
    if host.is_windows:
        return True
    if host.alias in _AGENT_OS_CACHE:
        return _AGENT_OS_CACHE[host.alias]
    if host.ssh_banner and "windows" in host.ssh_banner.lower():
        _AGENT_OS_CACHE[host.alias] = True
        return True
    return False


def filter_hosts_for_agent(
    hosts: Sequence[HostEntry],
    allow_spec: Optional[str],
    cfg: Optional[Dict[str, Any]] = None,
) -> List[HostEntry]:
    """Restrict hosts to an explicit allowlist spec (aliases, `@tag`, `source:<src>`, comma-separated)."""
    spec = (allow_spec or "").strip()
    if not spec or spec.lower() == "all" or spec == "*":
        return list(hosts)

    allowed: List[HostEntry] = []
    seen: Set[str] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        low = part.lower()
        matched: List[HostEntry] = []
        if low.startswith("@") and "@" not in part[1:]:
            tag = low[1:]
            matched = [h for h in hosts if tag in [t.lower() for t in h.tags]]
        elif low.startswith("tag:"):
            tag = low[4:]
            matched = [h for h in hosts if tag in [t.lower() for t in h.tags]]
        elif low.startswith("source:"):
            src = low[7:]
            matched = [h for h in hosts if h.source.lower() == src]
        else:
            matched = [
                h for h in hosts
                if h.alias.lower() == low
                or low in [a.lower() for a in h.extra_aliases]
            ]
            if not matched:
                matched = match_hosts(hosts, part)
        for h in matched:
            key = h.alias.lower()
            if key not in seen:
                seen.add(key)
                allowed.append(h)
    return allowed


def resolve_agent_host(
    host_query: str,
    cfg: Dict[str, Any],
    allow_spec: Optional[str] = None,
    include_stopped: bool = False,
    include_tailscale: bool = False,
) -> Tuple[Optional[HostEntry], str]:
    """Resolve a single host cleanly for agent operations without interactive prompts."""
    q = (host_query or "").strip()
    if not q:
        return None, "Host alias is required. Call `vm_list` to see available VMs/hosts."

    all_hosts = discover_all_hosts(
        cfg,
        include_stopped=include_stopped,
        probe_ssh=False,
        include_tailscale=include_tailscale,
    )
    restricted = bool((allow_spec or "").strip() and (allow_spec or "").strip().lower() not in ("all", "*"))
    pool = filter_hosts_for_agent(all_hosts, allow_spec, cfg=cfg) if restricted else all_hosts

    matches = match_hosts(pool, q)
    if len(matches) == 1:
        return matches[0], ""
    if len(matches) > 1:
        # Prefer exact alias match before reporting ambiguity
        exact = [m for m in matches if m.alias.lower() == q.lower()]
        if len(exact) == 1:
            return exact[0], ""
        names = ", ".join(m.alias for m in matches[:8])
        return None, f"Ambiguous host '{q}' matched multiple hosts: {names}. Specify an exact alias."

    if not restricted and looks_like_direct_host(q):
        return make_adhoc_host(q, cfg), ""

    if restricted:
        allowed_names = ", ".join(h.alias for h in pool[:10]) or "(none)"
        return None, f"Host '{q}' is not in the agent allowlist ({allow_spec}). Allowed hosts: {allowed_names}"
    return None, f"No host matched '{q}'. Run `vm_list` or `vm_sync` to discover available VMs."


def _build_agent_ssh_cmd(
    host: HostEntry,
    cfg: Dict[str, Any],
    user_override: Optional[str] = None,
    connect_timeout: int = 10,
) -> List[str]:
    extra: List[str] = [
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={int(connect_timeout)}",
        "-o", "NumberOfPasswordPrompts=0",
        "-o", "LogLevel=ERROR",
    ]
    if host.source in ("config", "managed", "adhoc", "tailscale"):
        strict_mode = cfg.get("strict_host_key_checking", "accept-new")
        extra.extend(["-o", f"StrictHostKeyChecking={strict_mode}"])
    if not IS_WINDOWS and cfg.get("control_master", True) and os.environ.get("VMSSH_NO_MUX") != "1":
        extra.extend([
            "-o", "ControlMaster=auto",
            "-o", "ControlPath=/tmp/vmssh-%C",
            "-o", "ControlPersist=180",
        ])
    return _build_ssh_cmd_for_host(
        host,
        cfg,
        user_override=user_override,
        extra_opts=extra,
    )


def _format_remote_exec_command(
    command: str,
    is_windows: bool,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    shell: str = "auto",
    non_interactive: bool = True,
) -> str:
    sh_mode = (shell or "auto").lower()
    use_win = is_windows or sh_mode in ("powershell", "ps", "cmd")

    if use_win:
        if sh_mode == "cmd":
            parts: List[str] = []
            if env:
                for k, v in env.items():
                    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                        parts.append(f"set {k}={v}")
            if cwd:
                parts.append(f'cd /d "{cwd}"')
            parts.append(command)
            return " && ".join(parts)

        ps_lines: List[str] = []
        if env:
            for k, v in env.items():
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                    ps_lines.append(f"$env:{k}={_ps_quote(str(v))}")
        if cwd:
            ps_lines.append(f"Set-Location -LiteralPath {_ps_quote(cwd)}")
        ps_lines.append(command)
        return _ps_cmd("\n".join(ps_lines))

    # POSIX (Linux / macOS / BSD)
    if not cwd and not env and not non_interactive and sh_mode == "auto":
        return command

    prefix_lines: List[str] = []
    if non_interactive:
        prefix_lines.append(
            "export DEBIAN_FRONTEND=noninteractive GIT_TERMINAL_PROMPT=0 PAGER=cat GIT_PAGER=cat"
        )
    if env:
        for k, v in env.items():
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                prefix_lines.append(f"export {k}={shlex.quote(str(v))}")
    if cwd:
        prefix_lines.append(f"cd {shlex.quote(cwd)} || exit $?")
    prefix_lines.append(command)
    body = "\n".join(prefix_lines)
    interp = "bash" if sh_mode == "bash" else "sh"
    return f"{interp} -c {shlex.quote(body)}"


def agent_exec_on_host(
    host: HostEntry,
    cfg: Dict[str, Any],
    command: str,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    stdin_data: Optional[str] = None,
    timeout: float = 60.0,
    max_output_bytes: int = 100_000,
    shell: str = "auto",
    non_interactive: bool = True,
    user_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute a non-interactive command on a VM/host and return a structured result dict."""
    t0 = time.monotonic()
    if not host.hostname:
        return {
            "ok": False,
            "host": host.alias,
            "hostname": "",
            "exit_code": 1,
            "stdout": "",
            "stderr": "No IP/hostname resolved for this host. Is the VM booted?",
            "duration_ms": 0.0,
            "timed_out": False,
            "truncated": False,
        }

    is_win = _is_host_windows(host)
    remote_cmd = _format_remote_exec_command(
        command,
        is_windows=is_win,
        cwd=cwd,
        env=env,
        shell=shell,
        non_interactive=non_interactive,
    )
    ssh_cmd = _build_agent_ssh_cmd(host, cfg, user_override=user_override)
    ssh_cmd.append(remote_cmd)

    try:
        res = subprocess.run(
            ssh_cmd,
            input=stdin_data if stdin_data is not None else "",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=float(timeout),
        )
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        out, out_trunc = _truncate_text(res.stdout or "", max_output_bytes)
        err, err_trunc = _truncate_text(res.stderr or "", max_output_bytes)
        payload: Dict[str, Any] = {
            "ok": res.returncode == 0,
            "host": host.alias,
            "hostname": host.hostname,
            "exit_code": res.returncode,
            "stdout": out,
            "stderr": err,
            "duration_ms": round(elapsed_ms, 1),
            "timed_out": False,
            "truncated": out_trunc or err_trunc,
        }
        if res.returncode == 255:
            payload["hint"] = (
                f"SSH transport error (exit 255). Call `vm_fix(host='{host.alias}', apply_fix=true)` "
                f"or `vm_wait_ready(host='{host.alias}')` to diagnose and recover."
            )
        return payload
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        raw_out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        raw_err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        out, out_trunc = _truncate_text(raw_out, max_output_bytes)
        err_msg = (raw_err + ("\n" if raw_err else "") + f"Command timed out after {timeout}s").strip()
        err, err_trunc = _truncate_text(err_msg, max_output_bytes)
        return {
            "ok": False,
            "host": host.alias,
            "hostname": host.hostname,
            "exit_code": 124,
            "stdout": out,
            "stderr": err,
            "duration_ms": round(elapsed_ms, 1),
            "timed_out": True,
            "truncated": out_trunc or err_trunc,
        }
    except Exception as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return {
            "ok": False,
            "host": host.alias,
            "hostname": host.hostname,
            "exit_code": 1,
            "stdout": "",
            "stderr": str(exc),
            "duration_ms": round(elapsed_ms, 1),
            "timed_out": False,
            "truncated": False,
        }


def _parse_kv_lines(text: str) -> Dict[str, str]:
    data: Dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            if k:
                data[k] = v.strip()
    return data


def agent_inspect_host(
    host: HostEntry,
    cfg: Dict[str, Any],
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Collect a compact, single-round-trip environment snapshot of a VM for an agent."""
    t0 = time.monotonic()
    is_win = _is_host_windows(host)

    posix_probe = (
        "echo OS=$(uname -s 2>/dev/null || echo unknown)\n"
        "echo KERNEL=$(uname -r 2>/dev/null || echo unknown)\n"
        "echo ARCH=$(uname -m 2>/dev/null || echo unknown)\n"
        "echo HOSTNAME=$(hostname 2>/dev/null || echo unknown)\n"
        "echo USER=$(whoami 2>/dev/null || id -un 2>/dev/null || echo unknown)\n"
        "echo UID=$(id -u 2>/dev/null || echo '')\n"
        "echo GROUPS=$(id -Gn 2>/dev/null || echo '')\n"
        "echo HOME=$HOME\n"
        "echo PWD=$(pwd 2>/dev/null || echo '')\n"
        "echo SHELL=${SHELL:-}\n"
        "if [ -f /etc/os-release ]; then\n"
        "  DISTRO=$(. /etc/os-release 2>/dev/null && printf '%s' \"${PRETTY_NAME:-$NAME}\")\n"
        "else\n"
        "  DISTRO=$(sw_vers -productName 2>/dev/null || uname -s)\n"
        "fi\n"
        "echo DISTRO=$DISTRO\n"
        "if [ \"$(id -u 2>/dev/null)\" = '0' ]; then\n"
        "  echo SUDO=root\n"
        "elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then\n"
        "  echo SUDO=nopasswd\n"
        "elif command -v sudo >/dev/null 2>&1; then\n"
        "  echo SUDO=password_required\n"
        "else\n"
        "  echo SUDO=none\n"
        "fi\n"
        "echo CPUS=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo '')\n"
        "echo MEM=$(free -h 2>/dev/null | awk '/^Mem:/ {print $2\" total, \"$7\" avail\"}' || echo '')\n"
        "echo DISK=$(df -h / 2>/dev/null | awk 'NR==2 {print $2\" total, \"$4\" avail (\"$5\" used)\"}' || echo '')\n"
        "echo IPS=$(hostname -I 2>/dev/null || ipconfig getifaddr en0 2>/dev/null || echo '')\n"
        "TOOLS=''\n"
        "for t in python3 python git docker tmux systemctl apt apt-get dnf yum brew curl wget rg jq node npm go gcc make ufw; do\n"
        "  if command -v \"$t\" >/dev/null 2>&1; then TOOLS=\"$TOOLS $t\"; fi\n"
        "done\n"
        "echo TOOLS=${TOOLS# }\n"
    )

    win_probe = (
        "$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue;"
        "$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue;"
        "$disk = Get-PSDrive C -ErrorAction SilentlyContinue;"
        "$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);"
        "$tools = @('python','python3','git','docker','curl','rg','node','npm','go','winget','choco','pwsh') | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue };"
        "$ips = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -ExpandProperty IPAddress) -join ' ';"
        "Write-Output 'OS=Windows';"
        "Write-Output ('DISTRO=' + ($os.Caption -as [string]));"
        "Write-Output ('KERNEL=' + ($os.Version -as [string]));"
        "Write-Output ('ARCH=' + $env:PROCESSOR_ARCHITECTURE);"
        "Write-Output ('HOSTNAME=' + $env:COMPUTERNAME);"
        "Write-Output ('USER=' + $env:USERNAME);"
        "Write-Output ('HOME=' + $env:USERPROFILE);"
        "Write-Output ('PWD=' + (Get-Location).Path);"
        "Write-Output ('SUDO=' + ($(if ($isAdmin) {'admin'} else {'standard'})));"
        "Write-Output ('CPUS=' + $env:NUMBER_OF_PROCESSORS);"
        "if ($os) { Write-Output ('MEM=' + [math]::Round($os.TotalVisibleMemorySize/1MB,1) + 'G total, ' + [math]::Round($os.FreePhysicalMemory/1MB,1) + 'G avail') };"
        "if ($disk) { Write-Output ('DISK=' + [math]::Round(($disk.Used+$disk.Free)/1GB,1) + 'G total, ' + [math]::Round($disk.Free/1GB,1) + 'G avail') };"
        "Write-Output ('IPS=' + $ips);"
        "Write-Output ('TOOLS=' + ($tools -join ' '));"
    )

    if is_win:
        res = agent_exec_on_host(host, cfg, win_probe, timeout=timeout, shell="powershell", non_interactive=False)
    else:
        b64_probe = base64.b64encode(posix_probe.encode("utf-8")).decode("ascii")
        res = agent_exec_on_host(
            host,
            cfg,
            f"echo {b64_probe} | (base64 -d 2>/dev/null || base64 -D) | sh",
            timeout=timeout,
            shell="auto",
            non_interactive=False,
        )
        # Auto-fallback to Windows PowerShell if host turned out to be Windows OpenSSH
        if not res["ok"] or "OS=" not in res["stdout"]:
            win_res = agent_exec_on_host(host, cfg, win_probe, timeout=timeout, shell="powershell", non_interactive=False)
            if win_res["ok"] and "OS=Windows" in win_res["stdout"]:
                is_win = True
                _AGENT_OS_CACHE[host.alias] = True
                res = win_res

    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if not res["ok"]:
        return {
            "ok": False,
            "host": host.alias,
            "hostname": host.hostname or "",
            "source": host.source,
            "tags": host.tags,
            "error": res["stderr"] or f"SSH probe exited {res['exit_code']}",
            "hint": f"Run `vm_fix` (or `vmssh fix {host.alias} --fix`) to diagnose SSH issues.",
            "duration_ms": round(elapsed_ms, 1),
        }

    kv = _parse_kv_lines(res["stdout"])
    detected_win = is_win or kv.get("OS", "").lower().startswith("win")
    _AGENT_OS_CACHE[host.alias] = detected_win

    return {
        "ok": True,
        "host": host.alias,
        "hostname": host.hostname or "",
        "port": host.port,
        "source": host.source,
        "tags": host.tags,
        "is_windows": detected_win,
        "can_snapshot": bool(host.vmx_path),
        "vmx_path": host.vmx_path,
        "os": kv.get("OS", "Windows" if detected_win else "Linux"),
        "distro": kv.get("DISTRO", ""),
        "kernel": kv.get("KERNEL", ""),
        "arch": kv.get("ARCH", ""),
        "remote_hostname": kv.get("HOSTNAME", ""),
        "user": kv.get("USER", host.user),
        "uid": kv.get("UID", ""),
        "groups": [g for g in kv.get("GROUPS", "").split() if g],
        "sudo": kv.get("SUDO", ""),
        "home": kv.get("HOME", ""),
        "cwd": kv.get("PWD", ""),
        "workspace": get_host_workspace(cfg, host.alias),
        "shell": kv.get("SHELL", "powershell" if detected_win else ""),
        "cpus": kv.get("CPUS", ""),
        "memory": kv.get("MEM", ""),
        "disk": kv.get("DISK", ""),
        "ips": [ip for ip in kv.get("IPS", "").split() if ip],
        "tools": [t for t in kv.get("TOOLS", "").split() if t],
        "duration_ms": round(elapsed_ms, 1),
    }


def agent_read_file(
    host: HostEntry,
    cfg: Dict[str, Any],
    path: str,
    start_line: int = 1,
    end_line: Optional[int] = None,
    max_bytes: int = 100_000,
    sudo: bool = False,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Read a remote text file with optional 1-indexed line range and safe byte cap."""
    if not path or not path.strip():
        return {"ok": False, "host": host.alias, "error": "File path is required."}
    start_n = max(1, int(start_line or 1))
    end_n = int(end_line) if end_line is not None else 0
    if end_n and end_n < start_n:
        return {"ok": False, "host": host.alias, "path": path, "error": f"end_line ({end_n}) must be >= start_line ({start_n})."}

    is_win = _is_host_windows(host)
    if is_win:
        ps = (
            f"$p = {_ps_quote(path)};"
            "if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Write-Error \"File not found: $p\"; exit 2 };"
            "$fi = Get-Item -LiteralPath $p;"
            "$lines = @(Get-Content -LiteralPath $p -Encoding UTF8);"
            "$total = $lines.Count;"
            f"$s = {start_n}; $e = {end_n};"
            "if ($e -le 0 -or $e -gt $total) { $e = $total };"
            "Write-Output (\"VMSSH_META:\" + $fi.Length + \":\" + $total);"
            "if ($total -gt 0 -and $s -le $total) { $lines[($s-1)..($e-1)] -join \"`n\" }"
        )
        res = agent_exec_on_host(host, cfg, ps, timeout=timeout, max_output_bytes=0, shell="powershell", non_interactive=False)
    else:
        path_b64 = base64.b64encode(path.encode("utf-8")).decode("ascii")
        read_cmd = "sudo -n cat" if sudo else "cat"
        test_cmd = "sudo -n test" if sudo else "test"
        script = (
            f"P=$(printf '%s' {path_b64} | (base64 -d 2>/dev/null || base64 -D))\n"
            f"if ! {test_cmd} -f \"$P\"; then echo \"File not found: $P\" >&2; exit 2; fi\n"
            f"SZ=$({read_cmd} \"$P\" | wc -c | tr -d ' ')\n"
            f"TL=$({read_cmd} \"$P\" | wc -l | tr -d ' ')\n"
            "printf 'VMSSH_META:%s:%s\\n' \"$SZ\" \"$TL\"\n"
            f"if [ {end_n} -gt 0 ]; then\n"
            f"  {read_cmd} \"$P\" | sed -n '{start_n},{end_n}p'\n"
            "else\n"
            f"  {read_cmd} \"$P\" | tail -n +{start_n}\n"
            "fi\n"
        )
        b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        res = agent_exec_on_host(
            host,
            cfg,
            f"echo {b64} | (base64 -d 2>/dev/null || base64 -D) | sh",
            timeout=timeout,
            max_output_bytes=0,
            shell="auto",
            non_interactive=False,
        )

    if not res["ok"]:
        return {
            "ok": False,
            "host": host.alias,
            "path": path,
            "exit_code": res["exit_code"],
            "error": res["stderr"].strip() or f"Failed to read {path}",
        }

    raw_out = res["stdout"]
    size_bytes = 0
    total_lines = 0
    body = raw_out
    if raw_out.startswith("VMSSH_META:"):
        first, _, rest = raw_out.partition("\n")
        parts = first.split(":")
        if len(parts) >= 3:
            try:
                size_bytes = int(parts[1])
                total_lines = int(parts[2])
            except ValueError:
                pass
        body = rest

    content, truncated = _truncate_text(body, max_bytes)
    actual_lines = len(body.splitlines()) if body else 0
    return {
        "ok": True,
        "host": host.alias,
        "path": path,
        "start_line": start_n,
        "end_line": end_n if end_n else (start_n + actual_lines - 1 if actual_lines else start_n),
        "total_lines": total_lines,
        "size_bytes": size_bytes,
        "truncated": truncated,
        "content": content,
    }


def agent_write_file(
    host: HostEntry,
    cfg: Dict[str, Any],
    path: str,
    content: str,
    append: bool = False,
    mode: Optional[str] = None,
    sudo: bool = False,
    backup: bool = False,
    create_dirs: bool = True,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Write or append UTF-8 text to a remote file safely with zero shell-escaping bugs."""
    if not path or not path.strip():
        return {"ok": False, "host": host.alias, "error": "File path is required."}

    if mode and not re.fullmatch(r"[0-7]{3,4}", str(mode).strip()):
        return {"ok": False, "host": host.alias, "path": path, "error": f"Invalid octal file mode '{mode}'."}

    is_win = _is_host_windows(host)
    byte_count = len(content.encode("utf-8"))

    if is_win:
        ps = (
            f"$p = {_ps_quote(path)};"
            "$dir = Split-Path -Parent $p;"
            + ("if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null };" if create_dirs else "")
            + ("if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p -Destination ($p + '.bak') -Force };" if backup else "")
            + "$sr = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8);"
            "$data = $sr.ReadToEnd();"
            "$utf8 = [System.Text.UTF8Encoding]::new($false);"
            + (
                "[System.IO.File]::AppendAllText($p, $data, $utf8);"
                if append
                else "[System.IO.File]::WriteAllText($p, $data, $utf8);"
            )
            + "Write-Output 'VMSSH_WRITE_OK';"
        )
        res = agent_exec_on_host(
            host,
            cfg,
            ps,
            stdin_data=content,
            timeout=timeout,
            shell="powershell",
            non_interactive=False,
        )
    else:
        path_b64 = base64.b64encode(path.encode("utf-8")).decode("ascii")
        mode_arg = str(mode).strip() if mode else ""
        # Static script with NO user strings embedded; content arrives cleanly via stdin.
        sh_script = (
            'P=$(printf "%s" "$1" | (base64 -d 2>/dev/null || base64 -D)); '
            'APP="$2"; MKD="$3"; BAK="$4"; SU="$5"; MOD="$6"; '
            'D=$(dirname "$P"); '
            'if [ "$MKD" = "1" ]; then '
            '  if [ "$SU" = "1" ]; then sudo -n mkdir -p "$D"; else mkdir -p "$D"; fi; '
            'fi; '
            'if [ "$BAK" = "1" ]; then '
            '  if [ "$SU" = "1" ]; then sudo -n test -f "$P" && sudo -n cp -p "$P" "$P.bak"; '
            '  else [ -f "$P" ] && cp -p "$P" "$P.bak"; fi; '
            'fi; '
            'if [ "$SU" = "1" ]; then '
            '  if [ "$APP" = "1" ]; then sudo -n tee -a "$P" >/dev/null; else sudo -n tee "$P" >/dev/null; fi; '
            'else '
            '  if [ "$APP" = "1" ]; then cat >> "$P"; else cat > "$P"; fi; '
            'fi; '
            'if [ -n "$MOD" ]; then '
            '  if [ "$SU" = "1" ]; then sudo -n chmod "$MOD" "$P"; else chmod "$MOD" "$P"; fi; '
            'fi; '
            'echo VMSSH_WRITE_OK'
        )
        remote_cmd = (
            f"sh -c {shlex.quote(sh_script)} _ "
            f"{path_b64} {'1' if append else '0'} {'1' if create_dirs else '0'} "
            f"{'1' if backup else '0'} {'1' if sudo else '0'} {shlex.quote(mode_arg)}"
        )
        res = agent_exec_on_host(
            host,
            cfg,
            remote_cmd,
            stdin_data=content,
            timeout=timeout,
            shell="auto",
            non_interactive=False,
        )

    if not res["ok"]:
        return {
            "ok": False,
            "host": host.alias,
            "path": path,
            "exit_code": res["exit_code"],
            "error": res["stderr"].strip() or f"Failed to write {path}",
        }

    return {
        "ok": True,
        "host": host.alias,
        "path": path,
        "bytes_written": byte_count,
        "append": append,
        "backup_path": f"{path}.bak" if backup else "",
        "duration_ms": res["duration_ms"],
    }


def agent_edit_file(
    host: HostEntry,
    cfg: Dict[str, Any],
    path: str,
    old_text: str,
    new_text: str,
    replace_all: bool = False,
    sudo: bool = False,
    backup: bool = True,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Perform an exact search-and-replace edit on a remote file and return a unified diff."""
    if not old_text:
        return {"ok": False, "host": host.alias, "path": path, "error": "old_text must be non-empty."}

    read_res = agent_read_file(
        host,
        cfg,
        path,
        start_line=1,
        end_line=None,
        max_bytes=2_000_000,
        sudo=sudo,
        timeout=timeout,
    )
    if not read_res["ok"]:
        return read_res
    if read_res.get("truncated"):
        return {
            "ok": False,
            "host": host.alias,
            "path": path,
            "error": "Remote file exceeds 2MB edit safety limit; use a script or vm_exec instead.",
        }

    original = read_res["content"]
    count = original.count(old_text)
    if count == 0:
        return {
            "ok": False,
            "host": host.alias,
            "path": path,
            "error": "Target text (old_text) was not found in the remote file.",
        }
    if count > 1 and not replace_all:
        return {
            "ok": False,
            "host": host.alias,
            "path": path,
            "matches": count,
            "error": f"Target text matched {count} times. Include more surrounding context or set replace_all=true.",
        }

    updated = original.replace(old_text, new_text) if replace_all else original.replace(old_text, new_text, 1)
    replaced = count if replace_all else 1

    write_res = agent_write_file(
        host,
        cfg,
        path,
        updated,
        append=False,
        sudo=sudo,
        backup=backup,
        create_dirs=False,
        timeout=timeout,
    )
    if not write_res["ok"]:
        return write_res

    diff_lines = list(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            n=2,
        )
    )
    diff_text, _ = _truncate_text("".join(diff_lines), 20_000)
    return {
        "ok": True,
        "host": host.alias,
        "path": path,
        "replacements": replaced,
        "backup_path": write_res.get("backup_path", ""),
        "diff": diff_text,
    }


def agent_list_dir(
    host: HostEntry,
    cfg: Dict[str, Any],
    path: str = ".",
    max_depth: int = 2,
    max_entries: int = 200,
    timeout: float = 20.0,
) -> Dict[str, Any]:
    """List files and subdirectories inside a VM path."""
    target = path or "."
    depth = max(1, min(6, int(max_depth or 2)))
    limit = max(1, min(1000, int(max_entries or 200)))
    is_win = _is_host_windows(host)

    if is_win:
        ps = (
            f"$p = {_ps_quote(target)};"
            "if (-not (Test-Path -LiteralPath $p)) { Write-Error \"Path not found: $p\"; exit 2 };"
            f"Get-ChildItem -LiteralPath $p -Depth {depth - 1} -Force -ErrorAction SilentlyContinue | Select-Object -First {limit} | ForEach-Object {{"
            "  $t = if ($_.PSIsContainer) {'dir'} else {'file'};"
            "  $sz = if ($_.PSIsContainer) {0} else {$_.Length};"
            "  Write-Output ($t + \"`t\" + $sz + \"`t\" + $_.FullName);"
            "}"
        )
        res = agent_exec_on_host(host, cfg, ps, timeout=timeout, shell="powershell", non_interactive=False)
    else:
        path_b64 = base64.b64encode(target.encode("utf-8")).decode("ascii")
        script = (
            f"P=$(printf '%s' {path_b64} | (base64 -d 2>/dev/null || base64 -D))\n"
            "if [ ! -e \"$P\" ]; then echo \"Path not found: $P\" >&2; exit 2; fi\n"
            f"find \"$P\" -maxdepth {depth} -mindepth 1 2>/dev/null | head -n {limit} | while IFS= read -r f; do\n"
            "  if [ -d \"$f\" ]; then t=dir; sz=0\n"
            "  elif [ -L \"$f\" ]; then t=link; sz=0\n"
            "  else t=file; sz=$(wc -c < \"$f\" 2>/dev/null | tr -d ' '); fi\n"
            "  printf '%s\\t%s\\t%s\\n' \"$t\" \"${sz:-0}\" \"$f\"\n"
            "done\n"
        )
        b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        res = agent_exec_on_host(
            host,
            cfg,
            f"echo {b64} | (base64 -d 2>/dev/null || base64 -D) | sh",
            timeout=timeout,
            shell="auto",
            non_interactive=False,
        )

    if not res["ok"]:
        return {
            "ok": False,
            "host": host.alias,
            "path": target,
            "error": res["stderr"].strip() or f"Failed to list {target}",
        }

    entries: List[Dict[str, Any]] = []
    for ln in res["stdout"].splitlines():
        parts = ln.split("\t", 2)
        if len(parts) == 3:
            try:
                sz_i = int(parts[1])
            except ValueError:
                sz_i = 0
            entries.append({"type": parts[0], "size": sz_i, "path": parts[2]})

    return {
        "ok": True,
        "host": host.alias,
        "path": target,
        "count": len(entries),
        "truncated": len(entries) >= limit,
        "entries": entries,
    }


def agent_grep(
    host: HostEntry,
    cfg: Dict[str, Any],
    pattern: str,
    path: str = ".",
    glob: Optional[str] = None,
    case_sensitive: bool = True,
    max_results: int = 100,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Search text or regex across files inside a VM."""
    if not pattern:
        return {"ok": False, "host": host.alias, "error": "Search pattern is required."}
    target = path or "."
    limit = max(1, min(500, int(max_results or 100)))
    is_win = _is_host_windows(host)

    if is_win:
        cs_flag = "-CaseSensitive" if case_sensitive else ""
        inc = f"-Filter {_ps_quote(glob)}" if glob else ""
        ps = (
            f"$p = {_ps_quote(target)};"
            f"$pat = {_ps_quote(pattern)};"
            f"Get-ChildItem -Path $p -Recurse -File {inc} -ErrorAction SilentlyContinue | "
            f"Select-String -Pattern $pat {cs_flag} -ErrorAction SilentlyContinue | "
            f"Select-Object -First {limit} | ForEach-Object {{ Write-Output ($_.Path + ':' + $_.LineNumber + ':' + $_.Line) }}"
        )
        res = agent_exec_on_host(host, cfg, ps, timeout=timeout, shell="powershell", non_interactive=False)
    else:
        pat_b64 = base64.b64encode(pattern.encode("utf-8")).decode("ascii")
        path_b64 = base64.b64encode(target.encode("utf-8")).decode("ascii")
        glob_b64 = base64.b64encode((glob or "").encode("utf-8")).decode("ascii")
        ic = "" if case_sensitive else "-i"
        script = (
            f"PAT=$(printf '%s' {pat_b64} | (base64 -d 2>/dev/null || base64 -D))\n"
            f"P=$(printf '%s' {path_b64} | (base64 -d 2>/dev/null || base64 -D))\n"
            f"G=$(printf '%s' {glob_b64} | (base64 -d 2>/dev/null || base64 -D))\n"
            "if command -v rg >/dev/null 2>&1; then\n"
            f"  if [ -n \"$G\" ]; then rg -n --no-heading {ic} -g \"$G\" -- \"$PAT\" \"$P\" 2>/dev/null | head -n {limit}\n"
            f"  else rg -n --no-heading {ic} -- \"$PAT\" \"$P\" 2>/dev/null | head -n {limit}; fi\n"
            "else\n"
            f"  if [ -n \"$G\" ]; then grep -rnE {ic} --include=\"$G\" -- \"$PAT\" \"$P\" 2>/dev/null | head -n {limit}\n"
            f"  else grep -rnE {ic} -- \"$PAT\" \"$P\" 2>/dev/null | head -n {limit}; fi\n"
            "fi\n"
            "exit 0\n"
        )
        b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        res = agent_exec_on_host(
            host,
            cfg,
            f"echo {b64} | (base64 -d 2>/dev/null || base64 -D) | sh",
            timeout=timeout,
            shell="auto",
            non_interactive=False,
        )

    if not res["ok"] and res["exit_code"] not in (0, 1):
        return {
            "ok": False,
            "host": host.alias,
            "path": target,
            "error": res["stderr"].strip() or f"Search failed (exit {res['exit_code']})",
        }

    matches = [ln for ln in res["stdout"].splitlines() if ln.strip()]
    return {
        "ok": True,
        "host": host.alias,
        "path": target,
        "pattern": pattern,
        "count": len(matches),
        "truncated": len(matches) >= limit,
        "matches": matches,
    }


def _sanitize_job_id(job_id: Optional[str]) -> str:
    if job_id:
        clean = re.sub(r"[^a-zA-Z0-9_-]+", "-", job_id.strip()).strip("-")
        if clean:
            return clean[:48]
    return f"job-{uuid.uuid4().hex[:8]}"


def agent_bg_start(
    host: HostEntry,
    cfg: Dict[str, Any],
    command: str,
    cwd: Optional[str] = None,
    job_id: Optional[str] = None,
    timeout: float = 20.0,
) -> Dict[str, Any]:
    """Start a detached background job inside a VM (returns job_id and remote PID)."""
    if not command or not command.strip():
        return {"ok": False, "host": host.alias, "error": "Command is required."}
    jid = _sanitize_job_id(job_id)
    is_win = _is_host_windows(host)

    if is_win:
        inner = (f"Set-Location -LiteralPath {_ps_quote(cwd)}; " if cwd else "") + command
        wrap_script = (
            f"$base = Join-Path (Join-Path $env:TEMP 'vmssh-jobs') {_ps_quote(jid)};"
            "try { " + inner + " } catch { Write-Error $_; exit 1 } "
            "finally { Set-Content -LiteralPath ($base + '.exit') -Value $LASTEXITCODE }"
        )
        wrap_enc = _ps_encode(wrap_script)
        ps = (
            "$jdir = Join-Path $env:TEMP 'vmssh-jobs';"
            "New-Item -ItemType Directory -Force -Path $jdir | Out-Null;"
            f"$base = Join-Path $jdir {_ps_quote(jid)};"
            f"$enc = {_ps_quote(wrap_enc)};"
            "$p = Start-Process -FilePath powershell.exe -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand',$enc) -RedirectStandardOutput ($base + '.log') -RedirectStandardError ($base + '.err') -PassThru -WindowStyle Hidden;"
            "Set-Content -LiteralPath ($base + '.pid') -Value $p.Id;"
            "Write-Output ('PID=' + $p.Id);"
        )
        res = agent_exec_on_host(host, cfg, ps, timeout=timeout, shell="powershell", non_interactive=False)
    else:
        cmd_b64 = base64.b64encode(command.encode("utf-8")).decode("ascii")
        cwd_b64 = base64.b64encode((cwd or "").encode("utf-8")).decode("ascii")
        script = (
            "JDIR=/tmp/vmssh-jobs\n"
            "mkdir -p \"$JDIR\"\n"
            f"JID={jid}\n"
            "CMD_FILE=\"$JDIR/$JID.sh\"\n"
            "LOG_FILE=\"$JDIR/$JID.log\"\n"
            "PID_FILE=\"$JDIR/$JID.pid\"\n"
            "EXIT_FILE=\"$JDIR/$JID.exit\"\n"
            "rm -f \"$EXIT_FILE\"\n"
            f"CWD=$(printf '%s' {cwd_b64} | (base64 -d 2>/dev/null || base64 -D))\n"
            "{\n"
            "  echo '#!/bin/sh'\n"
            "  echo 'export DEBIAN_FRONTEND=noninteractive GIT_TERMINAL_PROMPT=0 PAGER=cat GIT_PAGER=cat'\n"
            "  if [ -n \"$CWD\" ]; then printf 'cd %s || exit $?\\n' \"$(printf '%s' \"$CWD\" | sed \"s/'/'\\\\\\\\''/g; s/^/'/; s/$/'/\")\"; fi\n"
            f"  printf '%s' {cmd_b64} | (base64 -d 2>/dev/null || base64 -D)\n"
            "  echo ''\n"
            "} > \"$CMD_FILE\"\n"
            "chmod +x \"$CMD_FILE\"\n"
            "nohup sh -c '\"$1\"; rc=$?; echo $rc > \"$2\"' _ \"$CMD_FILE\" \"$EXIT_FILE\" </dev/null >\"$LOG_FILE\" 2>&1 &\n"
            "PID=$!\n"
            "echo \"$PID\" > \"$PID_FILE\"\n"
            "echo \"PID=$PID\"\n"
            "echo \"LOG=$LOG_FILE\"\n"
        )
        b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        res = agent_exec_on_host(
            host,
            cfg,
            f"echo {b64} | (base64 -d 2>/dev/null || base64 -D) | sh",
            timeout=timeout,
            shell="auto",
            non_interactive=False,
        )

    if not res["ok"]:
        return {
            "ok": False,
            "host": host.alias,
            "job_id": jid,
            "error": res["stderr"].strip() or "Failed to start background job.",
        }

    kv = _parse_kv_lines(res["stdout"])
    return {
        "ok": True,
        "host": host.alias,
        "job_id": jid,
        "pid": int(kv["PID"]) if kv.get("PID", "").isdigit() else None,
        "log_file": kv.get("LOG", f"/tmp/vmssh-jobs/{jid}.log"),
    }


def agent_bg_status(
    host: HostEntry,
    cfg: Dict[str, Any],
    job_id: str,
    tail_lines: int = 30,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Check running status, exit code, and recent log lines of a remote background job."""
    jid = _sanitize_job_id(job_id)
    lines_n = max(1, min(500, int(tail_lines or 30)))
    is_win = _is_host_windows(host)

    if is_win:
        ps = (
            f"$base = Join-Path (Join-Path $env:TEMP 'vmssh-jobs') {_ps_quote(jid)};"
            "if (-not (Test-Path -LiteralPath ($base + '.pid'))) { Write-Error 'Job not found'; exit 2 };"
            "$pidv = (Get-Content -LiteralPath ($base + '.pid') -Raw).Trim();"
            "$alive = [bool](Get-Process -Id ([int]$pidv) -ErrorAction SilentlyContinue);"
            "$ec = if (Test-Path -LiteralPath ($base + '.exit')) { (Get-Content -LiteralPath ($base + '.exit') -Raw).Trim() } else { '' };"
            "Write-Output ('PID=' + $pidv);"
            "Write-Output ('RUNNING=' + ($(if ($alive) {'1'} else {'0'})));"
            "Write-Output ('EXIT=' + $ec);"
            "Write-Output '---LOG---';"
            f"if (Test-Path -LiteralPath ($base + '.log')) {{ Get-Content -LiteralPath ($base + '.log') -Tail {lines_n} }};"
            f"if (Test-Path -LiteralPath ($base + '.err')) {{ Get-Content -LiteralPath ($base + '.err') -Tail {lines_n} }};"
        )
        res = agent_exec_on_host(host, cfg, ps, timeout=timeout, shell="powershell", non_interactive=False)
    else:
        script = (
            f"BASE=/tmp/vmssh-jobs/{jid}\n"
            "if [ ! -f \"$BASE.pid\" ]; then echo 'Job not found' >&2; exit 2; fi\n"
            "PID=$(cat \"$BASE.pid\" 2>/dev/null)\n"
            "if [ -n \"$PID\" ] && kill -0 \"$PID\" 2>/dev/null; then RUNNING=1; else RUNNING=0; fi\n"
            "EC=''; [ -f \"$BASE.exit\" ] && EC=$(cat \"$BASE.exit\" 2>/dev/null)\n"
            "echo \"PID=$PID\"\n"
            "echo \"RUNNING=$RUNNING\"\n"
            "echo \"EXIT=$EC\"\n"
            "echo '---LOG---'\n"
            f"[ -f \"$BASE.log\" ] && tail -n {lines_n} \"$BASE.log\" || true\n"
        )
        b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        res = agent_exec_on_host(
            host,
            cfg,
            f"echo {b64} | (base64 -d 2>/dev/null || base64 -D) | sh",
            timeout=timeout,
            shell="auto",
            non_interactive=False,
        )

    if not res["ok"]:
        return {"ok": False, "host": host.alias, "job_id": jid, "error": res["stderr"].strip() or "Job not found."}

    head, _, log_tail = res["stdout"].partition("---LOG---\n")
    kv = _parse_kv_lines(head)
    running = kv.get("RUNNING") == "1"
    ec_raw = kv.get("EXIT", "").strip()
    exit_code: Optional[int] = int(ec_raw) if re.fullmatch(r"-?\d+", ec_raw) else None
    return {
        "ok": True,
        "host": host.alias,
        "job_id": jid,
        "pid": int(kv["PID"]) if kv.get("PID", "").isdigit() else None,
        "running": running,
        "exit_code": exit_code,
        "log_tail": log_tail,
    }


def agent_bg_logs(
    host: HostEntry,
    cfg: Dict[str, Any],
    job_id: str,
    lines: int = 100,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    res = agent_bg_status(host, cfg, job_id, tail_lines=lines, timeout=timeout)
    if not res["ok"]:
        return res
    return {
        "ok": True,
        "host": host.alias,
        "job_id": res["job_id"],
        "running": res["running"],
        "exit_code": res["exit_code"],
        "logs": res["log_tail"],
    }


def agent_bg_stop(
    host: HostEntry,
    cfg: Dict[str, Any],
    job_id: str,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Stop a running remote background job."""
    jid = _sanitize_job_id(job_id)
    is_win = _is_host_windows(host)
    if is_win:
        ps = (
            f"$base = Join-Path (Join-Path $env:TEMP 'vmssh-jobs') {_ps_quote(jid)};"
            "if (-not (Test-Path -LiteralPath ($base + '.pid'))) { Write-Error 'Job not found'; exit 2 };"
            "$pidv = [int]((Get-Content -LiteralPath ($base + '.pid') -Raw).Trim());"
            "Stop-Process -Id $pidv -Force -ErrorAction SilentlyContinue;"
            "Write-Output 'STOPPED=1';"
        )
        res = agent_exec_on_host(host, cfg, ps, timeout=timeout, shell="powershell", non_interactive=False)
    else:
        script = (
            f"BASE=/tmp/vmssh-jobs/{jid}\n"
            "if [ ! -f \"$BASE.pid\" ]; then echo 'Job not found' >&2; exit 2; fi\n"
            "PID=$(cat \"$BASE.pid\" 2>/dev/null)\n"
            "if [ -n \"$PID\" ]; then\n"
            "  pkill -P \"$PID\" 2>/dev/null || true\n"
            "  kill \"$PID\" 2>/dev/null || true\n"
            "  sleep 0.3\n"
            "  kill -9 \"$PID\" 2>/dev/null || true\n"
            "fi\n"
            "echo 'STOPPED=1'\n"
        )
        b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        res = agent_exec_on_host(
            host,
            cfg,
            f"echo {b64} | (base64 -d 2>/dev/null || base64 -D) | sh",
            timeout=timeout,
            shell="auto",
            non_interactive=False,
        )
    if not res["ok"]:
        return {"ok": False, "host": host.alias, "job_id": jid, "error": res["stderr"].strip() or "Failed to stop job."}
    return {"ok": True, "host": host.alias, "job_id": jid, "stopped": True}


def agent_push_path(
    host: HostEntry,
    cfg: Dict[str, Any],
    local_path: str,
    remote_path: str = "",
    timeout: float = 120.0,
) -> Dict[str, Any]:
    src = Path(local_path).expanduser()
    if not src.exists():
        return {"ok": False, "host": host.alias, "error": f"Local path not found: {src}"}
    if not host.hostname:
        return {"ok": False, "host": host.alias, "error": "Host has no resolved IP/hostname."}
    cmd, host_prefix = _scp_base(host, cfg, recursive=src.is_dir())
    cmd[1:1] = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    dest = remote_path or ("." if _is_host_windows(host) else "~")
    cmd.extend([str(src), f"{host_prefix}:{dest}"])
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        return {
            "ok": res.returncode == 0,
            "host": host.alias,
            "local_path": str(src),
            "remote_path": dest,
            "exit_code": res.returncode,
            "stderr": res.stderr.strip(),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "host": host.alias, "error": f"Upload timed out after {timeout}s"}


def agent_pull_path(
    host: HostEntry,
    cfg: Dict[str, Any],
    remote_path: str,
    local_path: str = ".",
    recursive: bool = False,
    timeout: float = 120.0,
) -> Dict[str, Any]:
    if not remote_path:
        return {"ok": False, "host": host.alias, "error": "remote_path is required."}
    if not host.hostname:
        return {"ok": False, "host": host.alias, "error": "Host has no resolved IP/hostname."}
    dest = Path(local_path).expanduser()
    cmd, host_prefix = _scp_base(host, cfg, recursive=recursive)
    cmd[1:1] = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    cmd.extend([f"{host_prefix}:{remote_path}", str(dest)])
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        return {
            "ok": res.returncode == 0,
            "host": host.alias,
            "remote_path": remote_path,
            "local_path": str(dest),
            "exit_code": res.returncode,
            "stderr": res.stderr.strip(),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "host": host.alias, "error": f"Download timed out after {timeout}s"}


def agent_tunnel_list() -> Dict[str, Any]:
    tunnels = load_tunnels()
    items: List[Dict[str, Any]] = []
    for name, info in sorted(tunnels.items()):
        pid = int(info.get("pid") or 0)
        alive = is_pid_alive(pid)
        items.append({
            "name": name,
            "kind": info.get("kind", "local"),
            "host": info.get("host", ""),
            "display": info.get("display", ""),
            "bind": info.get("bind", "127.0.0.1"),
            "local_port": info.get("local_port"),
            "remote_port": info.get("remote_port"),
            "pid": pid,
            "active": alive,
            "reconnect": bool(info.get("reconnect", False)),
        })
    return {"ok": True, "tunnels": items}


def agent_tunnel_start(
    host: HostEntry,
    cfg: Dict[str, Any],
    kind: str = "local",
    spec_str: str = "",
    name: Optional[str] = None,
    bind: str = "127.0.0.1",
) -> Dict[str, Any]:
    if kind not in ("local", "remote", "socks"):
        return {"ok": False, "error": f"Invalid tunnel kind '{kind}' (expected local, remote, or socks)."}
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    ns = argparse.Namespace(
        tunnel_action=kind,
        host=host.alias,
        spec=spec_str,
        name=name,
        bg=True,
        no_reconnect=False,
        bind=bind,
        user=None,
        lines=40,
    )
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = cmd_tunnel(ns, cfg)
    if rc != 0:
        return {
            "ok": False,
            "host": host.alias,
            "error": (buf_err.getvalue() or buf_out.getvalue()).strip() or "Failed to start tunnel.",
        }
    tunnels = load_tunnels()
    matched = [v for v in tunnels.values() if v.get("host") == host.alias and (not name or v.get("name") == sanitize_alias(name))]
    return {
        "ok": True,
        "host": host.alias,
        "tunnel": matched[-1] if matched else {},
        "message": buf_out.getvalue().strip(),
    }


def agent_tunnel_stop(name: str) -> Dict[str, Any]:
    if not name:
        return {"ok": False, "error": "Tunnel name (or 'all') is required."}
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    ns = argparse.Namespace(tunnel_action="stop", name=name, host=None)
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = cmd_tunnel(ns, {})
    return {
        "ok": rc == 0,
        "name": name,
        "message": (buf_out.getvalue() or buf_err.getvalue()).strip(),
    }


def agent_power_action(
    host: HostEntry,
    cfg: Dict[str, Any],
    action: str,
    snapshot_name: Optional[str] = None,
    nogui: bool = True,
    hard: bool = False,
) -> Dict[str, Any]:
    allowed_actions = {"start", "stop", "suspend", "reset", "snapshot", "revert", "snapshots"}
    if action not in allowed_actions:
        return {"ok": False, "host": host.alias, "error": f"Invalid power action '{action}'."}
    vmrun_path = find_vmrun(cfg)
    if not vmrun_path:
        return {"ok": False, "host": host.alias, "error": "VMware vmrun not found on host."}
    if not host.vmx_path:
        return {"ok": False, "host": host.alias, "error": f"Host '{host.alias}' does not have an associated VMware .vmx file."}
    provider = detect_provider(vmrun_path, cfg)

    snap_used = snapshot_name
    if action == "start":
        vargs = ["start", host.vmx_path, "nogui" if nogui else "gui"]
    elif action == "stop":
        vargs = ["stop", host.vmx_path, "hard" if hard else "soft"]
    elif action == "suspend":
        vargs = ["suspend", host.vmx_path]
    elif action == "reset":
        vargs = ["reset", host.vmx_path, "hard" if hard else "soft"]
    elif action == "snapshot":
        snap_used = snapshot_name or f"vmssh-agent-{time.strftime('%Y%m%d-%H%M%S')}"
        vargs = ["snapshot", host.vmx_path, snap_used]
    elif action == "revert":
        if not snapshot_name:
            return {"ok": False, "host": host.alias, "error": "snapshot_name is required for action='revert'."}
        vargs = ["revertToSnapshot", host.vmx_path, snapshot_name]
    else:
        vargs = ["listSnapshots", host.vmx_path]

    res = run_vmrun(vmrun_path, provider, vargs, timeout=60.0)
    if res.returncode != 0:
        return {
            "ok": False,
            "host": host.alias,
            "action": action,
            "error": res.stderr.strip() or res.stdout.strip() or f"vmrun exited {res.returncode}",
        }
    if action in ("start", "revert"):
        time.sleep(1.0)
        refreshed = discover_dynamic_hosts(cfg, include_stopped=False, probe_ssh=False)
        sync_ssh_config(refreshed, cfg, quiet=True)
    return {
        "ok": True,
        "host": host.alias,
        "action": action,
        "snapshot_name": snap_used or "",
        "output": res.stdout.strip(),
    }


def agent_fix_host(
    host: HostEntry,
    cfg: Dict[str, Any],
    apply_fix: bool = False,
) -> Dict[str, Any]:
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = diagnose_host(host.alias, cfg, apply_fix=apply_fix, json_out=True, verbose=False)
    raw = buf_out.getvalue().strip()
    try:
        report = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        report = {"raw": raw}
    return {
        "ok": rc == 0,
        "host": host.alias,
        "report": report,
    }


def agent_wait_ready(
    host_query: str,
    cfg: Dict[str, Any],
    timeout: float = 90.0,
    sync: bool = True,
    allow_spec: Optional[str] = None,
    interval: float = 2.0,
) -> Dict[str, Any]:
    """Wait until a VM is booted and accepting real SSH commands (re-syncs local VM IPs if needed)."""
    t0 = time.monotonic()
    deadline = t0 + max(1.0, float(timeout))
    last_err = "Timed out waiting for host"
    attempts = 0

    while True:
        attempts += 1
        host, err = resolve_agent_host(
            host_query,
            cfg,
            allow_spec=allow_spec,
            include_stopped=True,
            include_tailscale=True,
        )
        if not host:
            last_err = err
        elif host.hostname:
            tcp_ok = True if host.proxy_jump else probe_tcp(host.hostname, host.port, timeout=2.0)
            if tcp_ok:
                probe = agent_exec_on_host(
                    host,
                    cfg,
                    "echo VMSSH_READY",
                    timeout=min(10.0, max(3.0, deadline - time.monotonic())),
                    non_interactive=False,
                )
                if probe["ok"] and "VMSSH_READY" in probe["stdout"]:
                    return {
                        "ok": True,
                        "host": host.alias,
                        "hostname": host.hostname,
                        "port": host.port,
                        "attempts": attempts,
                        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
                    }
                last_err = probe["stderr"].strip() or f"SSH probe exited {probe['exit_code']}"
            else:
                last_err = f"TCP {host.hostname}:{host.port} not reachable yet"
        else:
            last_err = f"Host '{host.alias}' has no IP resolved yet"

        if time.monotonic() >= deadline:
            return {
                "ok": False,
                "host": host.alias if host else host_query,
                "attempts": attempts,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
                "error": f"Timed out after {timeout}s: {last_err}",
            }

        if sync and attempts % 3 == 0:
            try:
                dyn = discover_dynamic_hosts(cfg, include_stopped=False, probe_ssh=False)
                if dyn:
                    sync_ssh_config(dyn, cfg, quiet=True)
            except Exception:
                pass
        time.sleep(min(interval, max(0.2, deadline - time.monotonic())))


def _matches_any_exclude(rel_path: str, patterns: Sequence[str]) -> bool:
    parts = [p for p in Path(rel_path).parts if p not in (".", "")]
    for pat in patterns:
        if fnmatch.fnmatch(rel_path, pat):
            return True
        if any(fnmatch.fnmatch(part, pat) for part in parts):
            return True
    return False


def agent_sync_dir(
    host: HostEntry,
    cfg: Dict[str, Any],
    local_dir: str,
    remote_dir: str,
    direction: str = "push",
    excludes: Optional[Sequence[str]] = None,
    timeout: float = 120.0,
) -> Dict[str, Any]:
    """Fast filtered directory sync between local disk and a Linux/macOS VM via tar-over-SSH."""
    t0 = time.monotonic()
    dir_mode = (direction or "push").lower()
    if dir_mode not in ("push", "pull"):
        return {"ok": False, "host": host.alias, "error": f"Invalid direction '{direction}' (expected 'push' or 'pull')."}
    if not host.hostname:
        return {"ok": False, "host": host.alias, "error": "Host has no resolved IP/hostname."}
    if _is_host_windows(host):
        return {
            "ok": False,
            "host": host.alias,
            "error": "sync_dir uses POSIX tar-over-SSH; use vm_push / vm_pull for Windows VMs.",
        }

    ex_list = list(excludes) if excludes is not None else list(DEFAULT_SYNC_EXCLUDES)
    loc = Path(local_dir).expanduser().resolve()
    rdir = (remote_dir or "").strip() or get_host_workspace(cfg, host.alias) or "/workspace"

    if dir_mode == "push":
        if not loc.is_dir():
            return {"ok": False, "host": host.alias, "error": f"Local directory not found: {loc}"}
        buf = io.BytesIO()
        file_count = 0
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for root, dirs, files in os.walk(loc):
                rel_root = Path(root).relative_to(loc)
                dirs[:] = [
                    d for d in sorted(dirs)
                    if not _matches_any_exclude(str((rel_root / d).as_posix()), ex_list)
                ]
                for fname in sorted(files):
                    fpath = Path(root) / fname
                    rel = (rel_root / fname).as_posix()
                    if _matches_any_exclude(rel, ex_list):
                        continue
                    if fpath.is_symlink():
                        continue
                    tf.add(fpath, arcname=rel, recursive=False)
                    file_count += 1
        tar_bytes = buf.getvalue()
        rdir_b64 = base64.b64encode(rdir.encode("utf-8")).decode("ascii")
        remote_cmd = (
            f"sh -c 'D=$(printf \"%s\" \"$1\" | (base64 -d 2>/dev/null || base64 -D)); "
            f"mkdir -p \"$D\" && tar -xzf - -C \"$D\"' _ {rdir_b64}"
        )
        ssh_cmd = _build_agent_ssh_cmd(host, cfg)
        ssh_cmd.append(remote_cmd)
        try:
            res = subprocess.run(ssh_cmd, input=tar_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=float(timeout))
        except subprocess.TimeoutExpired:
            return {"ok": False, "host": host.alias, "error": f"sync_dir push timed out after {timeout}s"}
        if res.returncode != 0:
            return {
                "ok": False,
                "host": host.alias,
                "error": res.stderr.decode("utf-8", errors="replace").strip() or f"tar extract failed (exit {res.returncode})",
            }
        return {
            "ok": True,
            "host": host.alias,
            "direction": "push",
            "local_dir": str(loc),
            "remote_dir": rdir,
            "files_synced": file_count,
            "archive_bytes": len(tar_bytes),
            "excludes": ex_list,
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }

    # direction == "pull"
    loc.mkdir(parents=True, exist_ok=True)
    rdir_b64 = base64.b64encode(rdir.encode("utf-8")).decode("ascii")
    ex_flags = " ".join(f"--exclude={shlex.quote(p)}" for p in ex_list)
    remote_cmd = (
        f"sh -c 'D=$(printf \"%s\" \"$1\" | (base64 -d 2>/dev/null || base64 -D)); "
        f"if [ ! -d \"$D\" ]; then echo \"Remote directory not found: $D\" >&2; exit 2; fi; "
        f"tar -czf - {ex_flags} -C \"$D\" .' _ {rdir_b64}"
    )
    ssh_cmd = _build_agent_ssh_cmd(host, cfg)
    ssh_cmd.append(remote_cmd)
    try:
        res = subprocess.run(ssh_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=float(timeout))
    except subprocess.TimeoutExpired:
        return {"ok": False, "host": host.alias, "error": f"sync_dir pull timed out after {timeout}s"}
    if res.returncode != 0:
        return {
            "ok": False,
            "host": host.alias,
            "error": res.stderr.decode("utf-8", errors="replace").strip() or f"remote tar failed (exit {res.returncode})",
        }
    extracted = 0
    with tarfile.open(fileobj=io.BytesIO(res.stdout), mode="r:gz") as tf:
        for member in tf.getmembers():
            # Prevent path traversal outside target local_dir
            member_path = (loc / member.name).resolve()
            if not (member_path == loc or loc in member_path.parents):
                continue
            if member.issym() or member.islnk():
                continue
            tf.extract(member, path=loc)
            if member.isfile():
                extracted += 1
    return {
        "ok": True,
        "host": host.alias,
        "direction": "pull",
        "local_dir": str(loc),
        "remote_dir": rdir,
        "files_synced": extracted,
        "archive_bytes": len(res.stdout),
        "excludes": ex_list,
        "duration_ms": round((time.monotonic() - t0) * 1000.0, 1),
    }


def agent_prep_host(
    host: HostEntry,
    cfg: Dict[str, Any],
    workspace: Optional[str] = None,
    snapshot_name: str = "vmssh-ai-baseline",
    no_snapshot: bool = False,
    tag: str = "ai",
    install_tools: bool = False,
) -> Dict[str, Any]:
    """Prepare any existing VM for fast, safe AI agent work (fix SSH, mux, inspect, snapshot, workspace, tag)."""
    steps: List[Dict[str, Any]] = []

    # 1. Enable fast SSH ControlMaster defaults on POSIX so repeated agent calls are ~10x faster
    if not IS_WINDOWS and not ssh_defaults_conf_path().is_file():
        write_ssh_defaults_conf(cfg)
        steps.append({"step": "ssh_multiplexing", "ok": True, "detail": f"Enabled fast ControlMaster defaults in {ssh_defaults_conf_path()}"})
    else:
        steps.append({"step": "ssh_multiplexing", "ok": True, "detail": "Already enabled" if not IS_WINDOWS else "Skipped on Windows"})

    # 2. Verify SSH & auto-fix local issues if needed
    info = agent_inspect_host(host, cfg, timeout=15.0)
    if not info["ok"]:
        fix_res = agent_fix_host(host, cfg, apply_fix=True)
        steps.append({"step": "ssh_auto_fix", "ok": fix_res["ok"], "detail": "Ran vmssh fix --fix"})
        info = agent_inspect_host(host, cfg, timeout=15.0)

    if not info["ok"]:
        return {
            "ok": False,
            "host": host.alias,
            "error": info.get("error", "Could not connect to VM over SSH."),
            "hint": f"Ensure SSH is enabled on '{host.alias}' (try `vmssh bootstrap {host.alias}` or `vmssh fix {host.alias}`).",
            "steps": steps,
        }
    steps.append({"step": "inspect", "ok": True, "detail": f"{info['os']} ({info['distro'] or info['arch']}), user={info['user']}, sudo={info['sudo']}"})

    # 3. Optional baseline VMware safety snapshot
    snap_created = ""
    if host.vmx_path and not no_snapshot:
        snap_res = agent_power_action(host, cfg, action="snapshot", snapshot_name=snapshot_name)
        if snap_res["ok"]:
            snap_created = snap_res.get("snapshot_name", snapshot_name)
            steps.append({"step": "snapshot", "ok": True, "detail": f"Created VMware checkpoint '{snap_created}'"})
        else:
            steps.append({"step": "snapshot", "ok": False, "detail": snap_res.get("error", "Snapshot failed")})

    # 4. Optional install of common AI agent CLI tools on Linux
    if install_tools and not info.get("is_windows"):
        inst_script = (
            "SU=''; [ \"$(id -u)\" -eq 0 ] || { command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null && SU='sudo -n'; }; "
            "if command -v apt-get >/dev/null 2>&1; then "
            "  DEBIAN_FRONTEND=noninteractive $SU apt-get update -qq && "
            "  DEBIAN_FRONTEND=noninteractive $SU apt-get install -y -qq git curl jq tmux ripgrep python3 >/dev/null 2>&1 || true; "
            "elif command -v dnf >/dev/null 2>&1; then "
            "  $SU dnf install -y -q git curl jq tmux ripgrep python3 >/dev/null 2>&1 || true; "
            "elif command -v apk >/dev/null 2>&1; then "
            "  $SU apk add --no-cache git curl jq tmux ripgrep python3 >/dev/null 2>&1 || true; "
            "fi"
        )
        t_res = agent_exec_on_host(host, cfg, inst_script, timeout=180.0)
        steps.append({"step": "install_tools", "ok": t_res["ok"], "detail": "Installed agent essentials (git, curl, jq, tmux, ripgrep, python3)" if t_res["ok"] else t_res["stderr"]})
        info = agent_inspect_host(host, cfg, timeout=15.0)

    # 5. Create & save default workspace if specified
    ws_saved = get_host_workspace(cfg, host.alias)
    if workspace:
        if info.get("is_windows"):
            mk_res = agent_exec_on_host(host, cfg, f"New-Item -ItemType Directory -Force -Path {_ps_quote(workspace)} | Out-Null", shell="powershell")
        else:
            mk_res = agent_exec_on_host(host, cfg, f"mkdir -p {shlex.quote(workspace)}")
        if mk_res["ok"]:
            set_host_workspace(cfg, host.alias, workspace)
            ws_saved = workspace
            steps.append({"step": "workspace", "ok": True, "detail": f"Workspace ready: {workspace}"})
        else:
            steps.append({"step": "workspace", "ok": False, "detail": mk_res["stderr"]})

    # 6. Tag host (default `@ai`) for clean `--hosts @ai` allowlist scoping
    clean_tag = tag.lstrip("@").strip().lower() if tag else ""
    if clean_tag:
        tag_store = cfg.setdefault("host_tags", {})
        cur_tags = list(dict.fromkeys([t.lower() for t in (tag_store.get(host.alias) or host.tags)]))
        if clean_tag not in cur_tags:
            cur_tags.append(clean_tag)
            tag_store[host.alias] = cur_tags
            if host.alias in cfg.get("hosts", {}):
                cfg["hosts"][host.alias]["tags"] = cur_tags
                write_managed_hosts_conf(cfg)
            save_config(cfg)
        steps.append({"step": "tag", "ok": True, "detail": f"Tagged @{clean_tag} (scope agents with `--hosts @{clean_tag}`)"})

    info["workspace"] = ws_saved
    return {
        "ok": True,
        "host": host.alias,
        "hostname": host.hostname or "",
        "inspect": info,
        "snapshot": snap_created,
        "workspace": ws_saved,
        "tag": clean_tag,
        "steps": steps,
    }


# --- 1-Command Isolated AI VM Sandboxes (`vmssh sandbox create|ls|rm`) ---


def _pick_free_local_port(start: int = 2222, end: int = 2299) -> int:
    for port in range(start, end + 1):
        if not is_local_port_in_use("127.0.0.1", port):
            return port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _build_docker_sandbox_init_script(pubkey: str, workspace: str = "/workspace") -> str:
    pub_b64 = base64.b64encode(pubkey.strip().encode("utf-8")).decode("ascii")
    return (
        "set -e\n"
        "if ! command -v sshd >/dev/null 2>&1; then\n"
        "  if command -v apt-get >/dev/null 2>&1; then\n"
        "    export DEBIAN_FRONTEND=noninteractive\n"
        "    apt-get update -qq && apt-get install -y -qq openssh-server git curl jq python3 ca-certificates >/dev/null\n"
        "  elif command -v apk >/dev/null 2>&1; then\n"
        "    apk add --no-cache openssh git curl jq python3 bash >/dev/null\n"
        "  elif command -v dnf >/dev/null 2>&1; then\n"
        "    dnf install -y -q openssh-server git curl jq python3 >/dev/null\n"
        "  fi\n"
        "fi\n"
        "mkdir -p /run/sshd /var/run/sshd /root/.ssh " + shlex.quote(workspace) + "\n"
        "chmod 700 /root/.ssh\n"
        f"printf '%s' {pub_b64} | base64 -d > /root/.ssh/authorized_keys\n"
        "chmod 600 /root/.ssh/authorized_keys\n"
        "ssh-keygen -A >/dev/null 2>&1 || true\n"
        "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config 2>/dev/null || true\n"
        "grep -q '^PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null || echo 'PermitRootLogin prohibit-password' >> /etc/ssh/sshd_config\n"
        "grep -q '^PubkeyAuthentication' /etc/ssh/sshd_config 2>/dev/null || echo 'PubkeyAuthentication yes' >> /etc/ssh/sshd_config\n"
        "exec /usr/sbin/sshd -D -e\n"
    )


def _build_multipass_cloud_init(pubkey: str, workspace: str = "/workspace") -> str:
    pk = pubkey.strip()
    return (
        "#cloud-config\n"
        "ssh_authorized_keys:\n"
        f"  - {pk}\n"
        "package_update: true\n"
        "packages:\n"
        "  - git\n"
        "  - curl\n"
        "  - jq\n"
        "  - tmux\n"
        "  - ripgrep\n"
        "  - python3\n"
        "runcmd:\n"
        f"  - mkdir -p {shlex.quote(workspace)}\n"
        f"  - chown ubuntu:ubuntu {shlex.quote(workspace)}\n"
    )


def sandbox_list(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    sb_map = (cfg.get("agent") or {}).get("sandboxes") or {}
    items: List[Dict[str, Any]] = []
    for alias, meta in sorted(sb_map.items()):
        if not isinstance(meta, dict):
            continue
        host = str(meta.get("hostname") or "")
        port = int(meta.get("port") or 22)
        alive = probe_tcp(host, port, timeout=0.6) if host else False
        items.append({
            "alias": alias,
            "driver": meta.get("driver", ""),
            "container_or_vm": meta.get("resource_name", ""),
            "image": meta.get("image", ""),
            "hostname": host,
            "port": port,
            "user": meta.get("user", ""),
            "workspace": meta.get("workspace", "/workspace"),
            "mount": meta.get("mount", ""),
            "ssh_open": alive,
        })
    return items


def sandbox_create(
    cfg: Dict[str, Any],
    name: str = "ai-sandbox",
    driver: str = "auto",
    image: str = "",
    cpus: int = 2,
    memory: str = "2G",
    disk: str = "10G",
    port: Optional[int] = None,
    workspace: str = "/workspace",
    mount: Optional[str] = None,
    tag: str = "ai",
) -> Dict[str, Any]:
    """Create a fresh, SSH-ready isolated Linux VM/container sandbox specifically for AI agents."""
    alias = sanitize_alias(name or "ai-sandbox")
    mp_bin = shutil.which("multipass")
    docker_bin = shutil.which("docker")

    chosen = (driver or "auto").lower()
    if chosen == "auto":
        if mp_bin:
            chosen = "multipass"
        elif docker_bin:
            chosen = "docker"
        else:
            return {
                "ok": False,
                "error": "Neither `multipass` nor `docker` was found on PATH. Install Docker or Multipass (or prep an existing VM with `vmssh agent prep <host>`).",
            }
    elif chosen == "multipass" and not mp_bin:
        return {"ok": False, "error": "`multipass` not found on PATH."}
    elif chosen == "docker" and not docker_bin:
        return {"ok": False, "error": "`docker` not found on PATH."}

    key_path = ensure_ssh_key(Path(cfg.get("identity_file") or default_key_path()).expanduser())
    ensure_ssh_config_include()
    pubkey = Path(f"{key_path}.pub").read_text(encoding="utf-8").strip()
    clean_tag = tag.lstrip("@").strip().lower() if tag else "ai"
    tags_list = list(dict.fromkeys([clean_tag, "sandbox"]))

    if chosen == "multipass":
        img = image or "24.04"
        ci_yaml = _build_multipass_cloud_init(pubkey, workspace=workspace)
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            tf.write(ci_yaml)
            ci_path = Path(tf.name)
        try:
            cmd = [
                str(mp_bin), "launch", img,
                "--name", alias,
                "--cpus", str(cpus),
                "--memory", str(memory),
                "--disk", str(disk),
                "--cloud-init", str(ci_path),
            ]
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=300)
            if res.returncode != 0:
                return {"ok": False, "driver": "multipass", "error": res.stderr.strip() or res.stdout.strip() or "multipass launch failed"}
        finally:
            try:
                ci_path.unlink()
            except OSError:
                pass

        if mount:
            mp_src = str(Path(mount).expanduser().resolve())
            subprocess.run([str(mp_bin), "mount", mp_src, f"{alias}:{workspace}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)

        info_res = subprocess.run([str(mp_bin), "info", alias, "--format", "json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=20)
        ip_addr = ""
        if info_res.returncode == 0:
            try:
                info_j = json.loads(info_res.stdout)
                ips = (info_j.get("info", {}).get(alias) or {}).get("ipv4") or []
                if ips:
                    ip_addr = str(ips[0])
            except Exception:
                pass
        if not ip_addr:
            return {"ok": False, "driver": "multipass", "error": f"Sandbox '{alias}' launched, but no IPv4 address was reported."}

        cfg.setdefault("hosts", {})[alias] = {
            "hostname": ip_addr,
            "user": "ubuntu",
            "port": 22,
            "identity_file": str(key_path),
            "identities_only": True,
            "tags": tags_list,
            "description": f"AI VM sandbox (multipass {img})",
        }
        cfg.setdefault("host_tags", {})[alias] = tags_list
        cfg.setdefault("agent", {}).setdefault("sandboxes", {})[alias] = {
            "driver": "multipass",
            "resource_name": alias,
            "image": img,
            "hostname": ip_addr,
            "port": 22,
            "user": "ubuntu",
            "workspace": workspace,
            "mount": str(Path(mount).expanduser().resolve()) if mount else "",
        }
        set_host_workspace(cfg, alias, workspace)
        write_managed_hosts_conf(cfg)
        return {
            "ok": True,
            "alias": alias,
            "driver": "multipass",
            "image": img,
            "hostname": ip_addr,
            "port": 22,
            "user": "ubuntu",
            "workspace": workspace,
            "tags": tags_list,
        }

    # Driver: Docker
    img = image or "ubuntu:24.04"
    host_port = int(port) if port else _pick_free_local_port(2222, 2299)
    cname = f"vmssh-sb-{alias}"
    init_script = _build_docker_sandbox_init_script(pubkey, workspace=workspace)
    cmd = [
        str(docker_bin), "run", "-d",
        "--name", cname,
        "--hostname", alias,
        "--label", "vmssh.sandbox=true",
        "--label", f"vmssh.alias={alias}",
        "-p", f"127.0.0.1:{host_port}:22",
    ]
    if mount:
        cmd.extend(["-v", f"{Path(mount).expanduser().resolve()}:{workspace}"])
    cmd.extend([img, "sh", "-c", init_script])

    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    if res.returncode != 0:
        return {"ok": False, "driver": "docker", "error": res.stderr.strip() or res.stdout.strip() or "docker run failed"}

    # Clear any stale known_hosts entry for 127.0.0.1:<host_port>
    for kh in (ssh_system_known_hosts_path(), ssh_known_hosts_path()):
        if kh.is_file():
            remove_known_hosts_entries(kh, [f"[127.0.0.1]:{host_port}"])

    cfg.setdefault("hosts", {})[alias] = {
        "hostname": "127.0.0.1",
        "user": "root",
        "port": host_port,
        "identity_file": str(key_path),
        "identities_only": True,
        "tags": tags_list,
        "description": f"AI Linux sandbox (docker {img})",
    }
    cfg.setdefault("host_tags", {})[alias] = tags_list
    cfg.setdefault("agent", {}).setdefault("sandboxes", {})[alias] = {
        "driver": "docker",
        "resource_name": cname,
        "image": img,
        "hostname": "127.0.0.1",
        "port": host_port,
        "user": "root",
        "workspace": workspace,
        "mount": str(Path(mount).expanduser().resolve()) if mount else "",
    }
    set_host_workspace(cfg, alias, workspace)
    write_managed_hosts_conf(cfg)

    # Wait briefly for sshd inside the container to boot and emit an SSH banner
    ready_ok = False
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        ok, _, banner, _ = probe_ssh_endpoint("127.0.0.1", host_port, timeout=1.5, grab_banner=True)
        if ok and banner.startswith("SSH-"):
            ready_ok = True
            break
        time.sleep(1.5)

    return {
        "ok": True,
        "alias": alias,
        "driver": "docker",
        "container": cname,
        "image": img,
        "hostname": "127.0.0.1",
        "port": host_port,
        "user": "root",
        "workspace": workspace,
        "tags": tags_list,
        "ssh_ready": ready_ok,
    }


def sandbox_remove(cfg: Dict[str, Any], name: str) -> Dict[str, Any]:
    alias = sanitize_alias(name)
    sb_map = cfg.setdefault("agent", {}).setdefault("sandboxes", {})
    meta = sb_map.get(alias) or sb_map.get(name)
    if not isinstance(meta, dict):
        return {"ok": False, "alias": alias, "error": f"No managed AI sandbox named '{name}'."}

    driver = str(meta.get("driver") or "")
    rname = str(meta.get("resource_name") or alias)
    port = int(meta.get("port") or 22)
    host = str(meta.get("hostname") or "")

    if driver == "docker":
        docker_bin = shutil.which("docker")
        if docker_bin:
            subprocess.run([docker_bin, "rm", "-f", rname], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    elif driver == "multipass":
        mp_bin = shutil.which("multipass")
        if mp_bin:
            subprocess.run([mp_bin, "delete", "--purge", rname], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)

    sb_map.pop(alias, None)
    sb_map.pop(name, None)
    cfg.get("hosts", {}).pop(alias, None)
    cfg.get("host_tags", {}).pop(alias, None)
    (cfg.get("agent") or {}).get("host_workspaces", {}).pop(alias, None)
    save_config(cfg)
    write_managed_hosts_conf(cfg)

    if host:
        pat = f"[{host}]:{port}" if port != 22 else host
        for kh in (ssh_system_known_hosts_path(), ssh_known_hosts_path()):
            if kh.is_file():
                remove_known_hosts_entries(kh, [pat])

    return {"ok": True, "alias": alias, "driver": driver, "removed": rname}


def cmd_wait(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    res = agent_wait_ready(args.target, cfg, timeout=args.timeout, sync=not args.no_sync)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if res["ok"]:
        log_ok(f"Host '{res['host']}' ({res['hostname']}:{res['port']}) is SSH-ready ({res['elapsed_ms']:.0f}ms, {res['attempts']} check(s)).")
        return 0
    log_fail(res.get("error", "Timed out waiting for host."))
    return 1


def cmd_sync_dir(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    if ":" not in args.remote:
        log_fail("Remote spec must be <host>:<remote-dir>, e.g. `vmssh sync-dir ./app ub22:/workspace/app`")
        return 2
    alias_q, rdir = args.remote.split(":", 1)
    host, err = resolve_agent_host(alias_q, cfg, include_tailscale=True)
    if not host:
        if args.json:
            print(json.dumps({"ok": False, "error": err}, indent=2))
        else:
            log_fail(err)
        return 1
    excludes = list(DEFAULT_SYNC_EXCLUDES) + list(args.exclude or []) if not args.no_default_excludes else list(args.exclude or [])
    res = agent_sync_dir(
        host,
        cfg,
        local_dir=args.local_dir,
        remote_dir=rdir,
        direction="pull" if args.pull else "push",
        excludes=excludes,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if not res["ok"]:
        log_fail(res.get("error", "Directory sync failed."))
        return 1
    arrow = "<-" if args.pull else "->"
    log_ok(f"Synced {res['files_synced']} file(s) ({res['archive_bytes']} bytes) {args.local_dir} {arrow} {host.alias}:{rdir} in {res['duration_ms']:.0f}ms")
    return 0


def cmd_sandbox(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    action = getattr(args, "sandbox_action", "ls") or "ls"
    if action in ("ls", "list"):
        items = sandbox_list(cfg)
        if args.json:
            print(json.dumps({"ok": True, "sandboxes": items}, indent=2))
            return 0
        if not items:
            log_info("No AI sandboxes yet. Create one in 1 command: `vmssh sandbox create ai-box`")
            return 0
        headers = ["ALIAS", "DRIVER", "IMAGE", "ENDPOINT", "WORKSPACE", "SSH"]
        rows = [
            [
                i["alias"],
                i["driver"],
                i["image"],
                f"{i['user']}@{i['hostname']}:{i['port']}",
                i["workspace"],
                c_green("READY") if i["ssh_open"] else c_red("DOWN"),
            ]
            for i in items
        ]
        print_table(headers, rows)
        return 0

    if action == "create":
        sb_name = getattr(args, "name", None) or "ai-sandbox"
        if not args.json:
            log_info(f"Creating isolated AI sandbox '{sb_name}' (driver: {args.driver}) ...")
        res = sandbox_create(
            cfg,
            name=sb_name,
            driver=args.driver,
            image=args.image or "",
            cpus=args.cpus,
            memory=args.memory,
            disk=args.disk,
            port=args.port,
            workspace=args.workspace or "/workspace",
            mount=args.mount,
            tag=args.tag or "ai",
        )
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res["ok"] else 1
        if not res["ok"]:
            log_fail(res.get("error", "Sandbox creation failed."))
            return 1
        log_ok(
            f"AI sandbox '{res['alias']}' is ready! "
            f"({res['driver']} {res['image']} -> {res['user']}@{res['hostname']}:{res['port']}, workspace: {res['workspace']})"
        )
        log_info(f"Connect your AI agent(s): `vmssh agent setup --hosts @{args.tag or 'ai'}`")
        log_info(f"Or shell in directly:     `vmssh {res['alias']}`")
        return 0

    if action in ("rm", "remove", "delete", "destroy"):
        sb_name = getattr(args, "name", None) or ""
        if not sb_name:
            log_fail("Specify a sandbox name to remove: `vmssh sandbox rm <name>`")
            return 2
        res = sandbox_remove(cfg, sb_name)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res["ok"] else 1
        if not res["ok"]:
            log_fail(res.get("error", "Failed to remove sandbox."))
            return 1
        log_ok(f"Destroyed AI sandbox '{res['alias']}' ({res['driver']}).")
        return 0

    log_fail(f"Unknown sandbox action '{action}'.")
    return 2


# --- CLI Commands for Working in VMs (`inspect`, `read`, `write`, `edit`, `bg`) ---


def _parse_host_path_spec(spec: str) -> Tuple[str, str]:
    if ":" not in spec:
        return "", ""
    h, p = spec.split(":", 1)
    return h.strip(), p


def cmd_inspect(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    host, err = resolve_agent_host(args.target, cfg, include_stopped=False, include_tailscale=True)
    if not host:
        if args.json:
            print(json.dumps({"ok": False, "error": err}, indent=2))
        else:
            log_fail(err)
        return 1
    info = agent_inspect_host(host, cfg, timeout=args.timeout)
    if args.json:
        print(json.dumps(info, indent=2))
        return 0 if info["ok"] else 1
    if not info["ok"]:
        log_fail(f"Inspect '{host.alias}' failed: {info.get('error')}")
        if info.get("hint"):
            log_info(info["hint"])
        return 1

    print(c_bold(f"VM Inspect: {info['host']}") + f" ({info['hostname']}:{info['port']}) [{format_source_badge(info['source'])}]")
    print(f"  OS / Distro : {info['os']} — {info['distro'] or '-'} ({info['arch'] or '-'}, kernel {info['kernel'] or '-'})")
    print(f"  User / Sudo : {info['user']} (sudo: {info['sudo'] or 'unknown'})")
    print(f"  Home / CWD  : {info['home'] or '-'} | {info['cwd'] or '-'}")
    print(f"  Resources   : {info['cpus'] or '?'} CPU | Mem: {info['memory'] or '-'} | Disk: {info['disk'] or '-'}")
    if info.get("ips"):
        print(f"  IPs         : {', '.join(info['ips'])}")
    if info.get("tools"):
        print(f"  Tools       : {', '.join(info['tools'])}")
    if info.get("can_snapshot"):
        print(f"  Snapshots   : Supported (`vmssh power {info['host']} snapshot <name>`)")
    return 0


def cmd_read(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    alias_q, rpath = _parse_host_path_spec(args.target)
    if not alias_q or not rpath:
        log_fail("Target must be <host>:<remote-path>, e.g. `vmssh read ub22:/etc/ssh/sshd_config`")
        return 2
    host, err = resolve_agent_host(alias_q, cfg, include_tailscale=True)
    if not host:
        if args.json:
            print(json.dumps({"ok": False, "error": err}, indent=2))
        else:
            log_fail(err)
        return 1
    res = agent_read_file(
        host,
        cfg,
        rpath,
        start_line=args.start,
        end_line=args.end,
        max_bytes=args.max_bytes,
        sudo=args.sudo,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if not res["ok"]:
        log_fail(res.get("error", "Read failed."))
        return 1
    sys.stdout.write(res["content"])
    if res["content"] and not res["content"].endswith("\n"):
        sys.stdout.write("\n")
    return 0


def cmd_write(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    alias_q, rpath = _parse_host_path_spec(args.target)
    if not alias_q or not rpath:
        log_fail("Target must be <host>:<remote-path>, e.g. `vmssh write ub22:/tmp/test.txt --content 'hi'`")
        return 2
    if args.from_file:
        fp = Path(args.from_file).expanduser()
        if not fp.is_file():
            log_fail(f"Local file not found: {fp}")
            return 2
        content = fp.read_text(encoding="utf-8")
    elif args.content is not None:
        content = args.content
    else:
        content = sys.stdin.read()

    host, err = resolve_agent_host(alias_q, cfg, include_tailscale=True)
    if not host:
        if args.json:
            print(json.dumps({"ok": False, "error": err}, indent=2))
        else:
            log_fail(err)
        return 1

    res = agent_write_file(
        host,
        cfg,
        rpath,
        content,
        append=args.append,
        mode=args.mode,
        sudo=args.sudo,
        backup=args.backup,
        create_dirs=not args.no_mkdir,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if not res["ok"]:
        log_fail(res.get("error", "Write failed."))
        return 1
    log_ok(f"Wrote {res['bytes_written']} bytes -> {host.alias}:{rpath}")
    return 0


def cmd_edit(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    alias_q, rpath = _parse_host_path_spec(args.target)
    if not alias_q or not rpath:
        log_fail("Target must be <host>:<remote-path>, e.g. `vmssh edit ub22:/etc/app.conf --find foo --replace bar`")
        return 2
    host, err = resolve_agent_host(alias_q, cfg, include_tailscale=True)
    if not host:
        if args.json:
            print(json.dumps({"ok": False, "error": err}, indent=2))
        else:
            log_fail(err)
        return 1
    res = agent_edit_file(
        host,
        cfg,
        rpath,
        old_text=args.find,
        new_text=args.replace,
        replace_all=args.all,
        sudo=args.sudo,
        backup=not args.no_backup,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if not res["ok"]:
        log_fail(res.get("error", "Edit failed."))
        return 1
    log_ok(f"Edited {host.alias}:{rpath} ({res['replacements']} replacement(s))")
    if res.get("diff"):
        print(res["diff"].rstrip("\n"))
    return 0


def cmd_bg(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    host, err = resolve_agent_host(args.target, cfg, include_tailscale=True)
    if not host:
        if args.json:
            print(json.dumps({"ok": False, "error": err}, indent=2))
        else:
            log_fail(err)
        return 1

    action = args.bg_action
    if action == "start":
        cmd_parts = list(args.command or [])
        if cmd_parts and cmd_parts[0] == "--":
            cmd_parts = cmd_parts[1:]
        if not cmd_parts:
            log_fail("Provide a command to run in background, e.g.: vmssh bg start ub22 -- python3 -m http.server")
            return 2
        remote_cmd = " ".join(cmd_parts) if len(cmd_parts) > 1 else cmd_parts[0]
        res = agent_bg_start(host, cfg, remote_cmd, cwd=args.cwd, job_id=args.job_id)
    elif action == "status":
        if not args.job_id:
            log_fail("Specify a --job / job_id: vmssh bg status <host> --job <id>")
            return 2
        res = agent_bg_status(host, cfg, args.job_id, tail_lines=args.lines)
    elif action == "logs":
        if not args.job_id:
            log_fail("Specify a --job / job_id: vmssh bg logs <host> --job <id>")
            return 2
        res = agent_bg_logs(host, cfg, args.job_id, lines=args.lines)
    elif action == "stop":
        if not args.job_id:
            log_fail("Specify a --job / job_id: vmssh bg stop <host> --job <id>")
            return 2
        res = agent_bg_stop(host, cfg, args.job_id)
    else:
        log_fail(f"Unknown bg action: {action}")
        return 2

    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    if not res.get("ok"):
        log_fail(res.get("error", "Background job action failed."))
        return 1
    if action == "start":
        log_ok(f"Started job '{res['job_id']}' on {host.alias} (PID {res.get('pid')})")
        log_info(f"Check status: `vmssh bg status {host.alias} --job {res['job_id']}`")
    elif action == "status":
        st = c_green("RUNNING") if res["running"] else c_yellow(f"EXITED ({res['exit_code']})")
        print(f"Job {c_bold(res['job_id'])} on {host.alias} (PID {res.get('pid')}): {st}")
        if res.get("log_tail"):
            print(res["log_tail"].rstrip("\n"))
    elif action == "logs":
        if res.get("logs"):
            print(res["logs"].rstrip("\n"))
    elif action == "stop":
        log_ok(f"Stopped job '{res['job_id']}' on {host.alias}.")
    return 0


# --- Portable Agent Skill & Prompt Generators ---


def render_agent_skill_md() -> str:
    return """---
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
"""


def render_agent_prompt(
    host: Optional[HostEntry] = None,
    use_mcp: bool = True,
    task: str = "",
    allow_hosts: str = "",
    readonly: bool = False,
) -> str:
    lines: List[str] = []
    lines.append("# VM Agent Access Handoff (`vmssh`)")
    lines.append("")
    if host:
        os_label = "Windows" if _is_host_windows(host) else "Linux/POSIX"
        lines.append(f"- **Target VM Alias**: `{host.alias}`")
        if host.hostname:
            lines.append(f"- **Endpoint**: `{host.user + '@' if host.user else ''}{host.hostname}:{host.port}` (source: `{host.source}`)")
        lines.append(f"- **OS Hint**: {os_label}" + (f" ({host.guest_os})" if host.guest_os else ""))
        if host.tags:
            lines.append(f"- **Tags**: {', '.join('@' + t for t in host.tags)}")
        if host.vmx_path:
            lines.append("- **VMware Snapshots**: Available (`snapshot` / `revert` supported)")
    else:
        lines.append("- **Target VMs**: Discover available hosts first via " + ("`vm_list`" if use_mcp else "`vmssh ls --json`"))
    if allow_hosts:
        lines.append(f"- **Allowed Host Scope**: `{allow_hosts}`")
    if readonly:
        lines.append("- **Mode**: Read-only (mutations disabled)")
    lines.append("")

    if use_mcp:
        lines.append("## How to Work in This VM (MCP Tools)")
        lines.append("- Start with `vm_inspect(host=...)` to learn OS, user, sudo access, and installed tools in one call.")
        lines.append("- Run commands with `vm_exec(host=..., command=..., cwd=...)` (always non-interactive).")
        lines.append("- Inspect & edit files with `vm_read_file`, `vm_edit_file`, `vm_write_file`, `vm_list_dir`, and `vm_grep`.")
        lines.append("- Run long-lived servers/builds with `vm_bg_start` / `vm_bg_status` / `vm_bg_logs` / `vm_bg_stop`.")
        lines.append("- Expose VM ports to localhost with `vm_tunnel_start`; transfer directories with `vm_push` / `vm_pull`.")
        lines.append("- Take VMware checkpoints before risky system changes with `vm_power(..., action='snapshot')`.")
        lines.append("- If SSH fails, diagnose/repair with `vm_fix(host=..., apply_fix=true)`.")
    else:
        t_alias = host.alias if host else "<host>"
        lines.append("## How to Work in This VM (`vmssh` CLI)")
        lines.append(f"- Inspect VM environment: `vmssh inspect {t_alias} --json`")
        lines.append(f"- Run commands: `vmssh exec {t_alias} --json -- '<command>'` (supports `--cwd`, `--env KEY=VAL`, `--timeout N`)")
        lines.append(f"- Read files: `vmssh read {t_alias}:/path/to/file --start 1 --end 200 --json`")
        lines.append(f"- Edit files safely: `vmssh edit {t_alias}:/path/to/file --find 'OLD' --replace 'NEW' --json`")
        lines.append(f"- Write files: `vmssh write {t_alias}:/path/to/file --from-file ./local.txt --json`")
        lines.append(f"- Background jobs: `vmssh bg start {t_alias} -- '<cmd>'` | `vmssh bg status {t_alias} --job <id> --json`")
        lines.append(f"- Transfer files: `vmssh push ./local {t_alias} /tmp` | `vmssh pull {t_alias}:/remote/file ./`")
        lines.append(f"- Diagnose/fix SSH: `vmssh fix {t_alias} --fix`")

    lines.append("")
    lines.append("## Safety Rules")
    lines.append("- Never run interactive editors (`vim`, `nano`, `less`) or commands that wait for TTY/password input.")
    lines.append("- Before modifying `sshd_config` or firewall rules, verify syntax (`sshd -t`) and keep SSH access open.")
    if task:
        lines.append("")
        lines.append("## Task")
        lines.append(task.strip())
    return "\n".join(lines) + "\n"


# --- Built-in Zero-Dependency MCP Server (`vmssh mcp` / `vmssh agent mcp`) ---


def _mcp_tool_definitions(readonly: bool = False) -> List[Dict[str, Any]]:
    all_tools: List[Dict[str, Any]] = [
        {
            "name": "vm_list",
            "description": "List available VMs and SSH hosts managed or discovered by vmssh (VMware, Docker, VirtualBox, Multipass, UTM, Tailscale, and ~/.ssh/config). Respects any configured host allowlist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_stopped": {"type": "boolean", "description": "Include stopped local VMs (default false)."},
                    "probe": {"type": "boolean", "description": "Probe live TCP SSH reachability & latency (default false)."},
                    "tag": {"type": "string", "description": "Filter by tag name (with or without leading @)."},
                    "source": {"type": "string", "description": "Filter by source: config, managed, vmware, docker, vbox, multipass, utm, tailscale."},
                    "include_tailscale": {"type": "boolean", "description": "Also include Tailscale peers (default false)."},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_sync",
            "description": "Re-discover running local VMs/containers (VMware, Docker, VirtualBox, Multipass, UTM, and optionally Tailscale) and sync ~/.ssh/config.d/vmssh.conf.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_tailscale": {"type": "boolean", "description": "Also discover Tailscale peers."},
                    "wait": {"type": "boolean", "description": "Wait briefly for VMware Tools to report guest IPs."},
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_inspect",
            "description": "Inspect a VM in a single fast round-trip: returns OS, distro, kernel, arch, user, sudo capability, home/cwd, CPU/memory/disk, IPs, installed tools, and snapshot support. Call this first when starting work in a VM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name from vm_list."},
                    "timeout": {"type": "number", "description": "Timeout in seconds (default 15)."},
                },
                "required": ["host"],
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_exec",
            "description": "Run a non-interactive shell command inside a VM over multiplexed SSH. Returns structured stdout, stderr, exit_code, duration_ms, timed_out, and truncated flags. Supports both Linux (sh/bash) and Windows (powershell/cmd).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "command": {"type": "string", "description": "Command or script to execute inside the VM."},
                    "cwd": {"type": "string", "description": "Working directory inside the VM."},
                    "env": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "description": "Optional environment variables to export for the command.",
                    },
                    "stdin": {"type": "string", "description": "Optional stdin text to pipe to the command."},
                    "timeout": {"type": "number", "description": "Command timeout in seconds (default 60)."},
                    "shell": {
                        "type": "string",
                        "enum": ["auto", "sh", "bash", "powershell", "cmd"],
                        "description": "Shell interpreter inside the VM (default auto).",
                    },
                    "max_output_bytes": {"type": "integer", "description": "Max stdout/stderr bytes to return (default 100000)."},
                    "user": {"type": "string", "description": "Optional SSH username override."},
                },
                "required": ["host", "command"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False},
        },
        {
            "name": "vm_read_file",
            "description": "Read a text file from a VM with optional 1-indexed start_line/end_line slicing and byte limit. Works on Linux and Windows.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "path": {"type": "string", "description": "Absolute or relative file path inside the VM."},
                    "start_line": {"type": "integer", "description": "1-indexed first line to read (default 1)."},
                    "end_line": {"type": "integer", "description": "1-indexed last line to read (inclusive)."},
                    "max_bytes": {"type": "integer", "description": "Maximum bytes to return (default 100000)."},
                    "sudo": {"type": "boolean", "description": "Use passwordless sudo on Linux to read privileged files (default false)."},
                },
                "required": ["host", "path"],
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_write_file",
            "description": "Write or append UTF-8 text to a file inside a VM safely with zero shell-escaping bugs. Auto-creates parent directories by default.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "path": {"type": "string", "description": "Destination file path inside the VM."},
                    "content": {"type": "string", "description": "Text content to write."},
                    "append": {"type": "boolean", "description": "Append instead of overwriting (default false)."},
                    "mode": {"type": "string", "description": "Optional POSIX octal mode (e.g. '0644' or '0755')."},
                    "sudo": {"type": "boolean", "description": "Use passwordless sudo on Linux (default false)."},
                    "backup": {"type": "boolean", "description": "Create a .bak copy if the file already exists (default false)."},
                    "create_dirs": {"type": "boolean", "description": "Create missing parent directories (default true)."},
                },
                "required": ["host", "path", "content"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False},
        },
        {
            "name": "vm_edit_file",
            "description": "Perform an exact search-and-replace edit on a file inside a VM, creating a .bak backup by default and returning a unified diff. Refuses ambiguous multi-matches unless replace_all=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "path": {"type": "string", "description": "File path inside the VM."},
                    "old_text": {"type": "string", "description": "Exact existing text to replace."},
                    "new_text": {"type": "string", "description": "Replacement text."},
                    "replace_all": {"type": "boolean", "description": "Replace every occurrence (default false)."},
                    "sudo": {"type": "boolean", "description": "Use passwordless sudo on Linux (default false)."},
                    "backup": {"type": "boolean", "description": "Save a .bak backup before overwriting (default true)."},
                },
                "required": ["host", "path", "old_text", "new_text"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False},
        },
        {
            "name": "vm_list_dir",
            "description": "List files and subdirectories inside a VM directory with file type and size.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "path": {"type": "string", "description": "Directory path inside the VM (default '.')."},
                    "max_depth": {"type": "integer", "description": "Maximum traversal depth 1-6 (default 2)."},
                    "max_entries": {"type": "integer", "description": "Maximum entries to return (default 200)."},
                },
                "required": ["host"],
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_grep",
            "description": "Search for a text or regex pattern across files inside a VM (uses rg if installed, else grep / PowerShell Select-String).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "pattern": {"type": "string", "description": "Text or regex pattern to search for."},
                    "path": {"type": "string", "description": "Directory or file path inside the VM (default '.')."},
                    "glob": {"type": "string", "description": "Optional filename glob filter (e.g. '*.conf' or '*.py')."},
                    "case_sensitive": {"type": "boolean", "description": "Case-sensitive search (default true)."},
                    "max_results": {"type": "integer", "description": "Maximum matching lines to return (default 100)."},
                },
                "required": ["host", "pattern"],
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_push",
            "description": "Upload a local file or directory to a VM via scp.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "local_path": {"type": "string", "description": "Path to local file or directory."},
                    "remote_path": {"type": "string", "description": "Destination path on the VM (default '~')."},
                },
                "required": ["host", "local_path"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False},
        },
        {
            "name": "vm_pull",
            "description": "Download a file or directory from a VM to the local machine via scp.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "remote_path": {"type": "string", "description": "Source path on the VM."},
                    "local_path": {"type": "string", "description": "Local destination path (default '.')."},
                    "recursive": {"type": "boolean", "description": "Copy directory recursively (default false)."},
                },
                "required": ["host", "remote_path"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
        },
        {
            "name": "vm_bg_start",
            "description": "Start a detached background command/server/build inside a VM without blocking. Returns a job_id and remote PID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "command": {"type": "string", "description": "Command to launch in the background inside the VM."},
                    "cwd": {"type": "string", "description": "Optional working directory inside the VM."},
                    "job_id": {"type": "string", "description": "Optional friendly job ID (auto-generated if omitted)."},
                },
                "required": ["host", "command"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False},
        },
        {
            "name": "vm_bg_status",
            "description": "Check whether a background job inside a VM is still running, its exit code, and recent log lines.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "job_id": {"type": "string", "description": "Job ID returned by vm_bg_start."},
                    "tail_lines": {"type": "integer", "description": "Recent log lines to include (default 30)."},
                },
                "required": ["host", "job_id"],
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_bg_logs",
            "description": "Read tail logs from a background job inside a VM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "job_id": {"type": "string", "description": "Job ID returned by vm_bg_start."},
                    "lines": {"type": "integer", "description": "Number of tail lines to read (default 100)."},
                },
                "required": ["host", "job_id"],
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_bg_stop",
            "description": "Stop a running background job inside a VM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "job_id": {"type": "string", "description": "Job ID returned by vm_bg_start."},
                },
                "required": ["host", "job_id"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True},
        },
        {
            "name": "vm_tunnel_start",
            "description": "Start a managed background SSH port forward (local, remote, or socks5) with auto-reconnect.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "kind": {"type": "string", "enum": ["local", "remote", "socks"], "description": "Tunnel direction (default 'local')."},
                    "spec": {"type": "string", "description": "Port mapping, e.g. '15432:5432' or '3000' or '1080'."},
                    "name": {"type": "string", "description": "Optional friendly tunnel name."},
                    "bind": {"type": "string", "description": "Bind address (default '127.0.0.1')."},
                },
                "required": ["host", "spec"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
        },
        {
            "name": "vm_tunnel_list",
            "description": "List active and stopped managed SSH tunnels.",
            "inputSchema": {"type": "object", "properties": {}},
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_tunnel_stop",
            "description": "Stop a managed background SSH tunnel by name (or 'all').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Tunnel name from vm_tunnel_list, or 'all'."},
                },
                "required": ["name"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True},
        },
        {
            "name": "vm_power",
            "description": "Control VMware VM power state or manage safety snapshots (start, stop, suspend, reset, snapshot, revert, snapshots).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VMware VM alias."},
                    "action": {
                        "type": "string",
                        "enum": ["start", "stop", "suspend", "reset", "snapshot", "revert", "snapshots"],
                        "description": "Power or snapshot action.",
                    },
                    "snapshot_name": {"type": "string", "description": "Snapshot name (for snapshot or revert)."},
                    "nogui": {"type": "boolean", "description": "Start headless (default true)."},
                    "hard": {"type": "boolean", "description": "Force hard stop/reset (default false)."},
                },
                "required": ["host", "action"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False},
        },
        {
            "name": "vm_fix",
            "description": "Diagnose SSH connectivity problems for a VM (DNS, TCP, ssh -vvv trace analysis) and optionally apply safe local fixes (permissions, stale known_hosts, IdentitiesOnly, legacy algorithms).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "apply_fix": {"type": "boolean", "description": "Automatically apply safe local fixes (default false; ignored in read-only mode)."},
                },
                "required": ["host"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_wait_ready",
            "description": "Wait until a VM is booted and accepting SSH commands (auto-resyncs local VM IPs if DHCP changed). Use after starting, rebooting, or reverting a VM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "timeout": {"type": "number", "description": "Maximum seconds to wait (default 90)."},
                    "sync": {"type": "boolean", "description": "Re-discover local VM IPs while waiting (default true)."},
                },
                "required": ["host"],
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "vm_sync_dir",
            "description": "Fast filtered directory sync between local disk and a Linux/macOS VM via tar-over-SSH (automatically skips .git, node_modules, __pycache__, .venv, dist, build).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "VM alias or host name."},
                    "local_dir": {"type": "string", "description": "Local directory path."},
                    "remote_dir": {"type": "string", "description": "Remote directory path inside the VM (defaults to saved host workspace or /workspace)."},
                    "direction": {"type": "string", "enum": ["push", "pull"], "description": "Sync direction: 'push' (local -> VM) or 'pull' (VM -> local). Default 'push'."},
                    "excludes": {"type": "array", "items": {"type": "string"}, "description": "Optional list of glob patterns to exclude (defaults to .git, node_modules, __pycache__, .venv, dist, build)."},
                },
                "required": ["host", "local_dir"],
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True},
        },
    ]
    if readonly:
        return [t for t in all_tools if t["name"] in AGENT_READONLY_TOOLS]
    return all_tools


class VmsshMCPServer:
    """Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server."""

    SUPPORTED_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}

    def __init__(
        self,
        cfg: Optional[Dict[str, Any]] = None,
        allow_hosts: str = "",
        readonly: bool = False,
        enable_audit: bool = True,
        audit_log: Optional[Path] = None,
    ) -> None:
        self.cfg = cfg if cfg is not None else load_config()
        env_hosts = os.environ.get("VMSSH_AGENT_HOSTS", "")
        cfg_hosts = str((self.cfg.get("agent") or {}).get("allowed_hosts") or "")
        self.allow_hosts = (allow_hosts or env_hosts or cfg_hosts).strip()
        self.readonly = bool(readonly or os.environ.get("VMSSH_AGENT_READONLY") == "1")
        self.enable_audit = bool(enable_audit and os.environ.get("VMSSH_AGENT_NO_AUDIT") != "1")
        self.audit_log = audit_log or agent_audit_log_path()
        self._use_content_length = False

    def _allowed_hosts(
        self,
        include_stopped: bool = False,
        probe: bool = False,
        include_tailscale: bool = False,
        source: Optional[str] = None,
        tag: Optional[str] = None,
    ) -> List[HostEntry]:
        hosts = discover_all_hosts(
            self.cfg,
            include_stopped=include_stopped,
            probe_ssh=probe,
            include_tailscale=include_tailscale,
            source_filter=source,
        )
        hosts = filter_hosts_for_agent(hosts, self.allow_hosts, cfg=self.cfg)
        if tag:
            wanted = tag.lstrip("@").strip().lower()
            hosts = [h for h in hosts if wanted in [t.lower() for t in h.tags]]
        return hosts

    def _resolve_host(self, host_query: str, include_stopped: bool = False) -> Tuple[Optional[HostEntry], str]:
        return resolve_agent_host(
            host_query,
            self.cfg,
            allow_spec=self.allow_hosts,
            include_stopped=include_stopped,
            include_tailscale=True,
        )

    def _audit(self, tool: str, host: str, ok: bool, summary: str, duration_ms: float, error: str = "") -> None:
        if not self.enable_audit:
            return
        append_agent_audit(
            tool=tool,
            host=host,
            ok=ok,
            summary=summary,
            duration_ms=duration_ms,
            error=error,
            log_path=self.audit_log,
        )

    def _execute_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.monotonic()
        args = arguments if isinstance(arguments, dict) else {}
        host_arg = str(args.get("host") or "")

        if self.readonly and name not in AGENT_READONLY_TOOLS:
            err = f"Read-only mode is enabled; tool '{name}' is disabled."
            self._audit(name, host_arg, False, "blocked (readonly)", 0.0, err)
            return {"ok": False, "error": err}

        # Redirect any stray stdout from helper functions to stderr so stdio JSON-RPC stays clean
        with contextlib.redirect_stdout(sys.stderr):
            try:
                result = self._dispatch_tool(name, args)
            except Exception as exc:
                result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        ok = bool(result.get("ok", True))
        summary = self._summarize_call(name, args)
        err_str = str(result.get("error") or result.get("stderr") or "") if not ok else ""
        self._audit(name, str(result.get("host") or host_arg), ok, summary, elapsed_ms, err_str)
        return result

    def _summarize_call(self, name: str, args: Dict[str, Any]) -> str:
        if name == "vm_exec":
            return f"cmd={str(args.get('command', ''))[:120]}"
        if name in ("vm_read_file", "vm_write_file", "vm_edit_file", "vm_list_dir"):
            return f"path={args.get('path', '')}"
        if name == "vm_grep":
            return f"pattern={args.get('pattern', '')} path={args.get('path', '.')}"
        if name == "vm_power":
            return f"action={args.get('action', '')} snapshot={args.get('snapshot_name', '')}"
        if name.startswith("vm_bg_"):
            return f"job_id={args.get('job_id', '')} cmd={str(args.get('command', ''))[:80]}"
        if name.startswith("vm_tunnel_"):
            return f"kind={args.get('kind', '')} spec={args.get('spec', '')} name={args.get('name', '')}"
        return ""

    def _dispatch_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "vm_list":
            hosts = self._allowed_hosts(
                include_stopped=bool(args.get("include_stopped", False)),
                probe=bool(args.get("probe", False)),
                include_tailscale=bool(args.get("include_tailscale", False)),
                source=args.get("source"),
                tag=args.get("tag"),
            )
            return {
                "ok": True,
                "count": len(hosts),
                "scoped_allowlist": self.allow_hosts or None,
                "readonly": self.readonly,
                "hosts": [h.to_dict() for h in hosts],
            }

        if name == "vm_sync":
            dyn = discover_dynamic_hosts(
                self.cfg,
                include_stopped=False,
                probe_ssh=False,
                wait_ip=bool(args.get("wait", False)),
                include_tailscale=bool(args.get("include_tailscale", False)),
            )
            sync_ssh_config(dyn, self.cfg, quiet=True)
            allowed = filter_hosts_for_agent(dyn, self.allow_hosts, cfg=self.cfg)
            return {"ok": True, "synced_count": len(allowed), "hosts": [h.to_dict() for h in allowed]}

        if name == "vm_tunnel_list":
            return agent_tunnel_list()

        if name == "vm_tunnel_stop":
            return agent_tunnel_stop(str(args.get("name") or ""))

        if name == "vm_wait_ready":
            return agent_wait_ready(
                str(args.get("host") or ""),
                self.cfg,
                timeout=float(args.get("timeout") or 90.0),
                sync=bool(args.get("sync", True)),
                allow_spec=self.allow_hosts,
            )

        # Tools that operate on a target host
        host_q = str(args.get("host") or "")
        include_stopped = name == "vm_power"
        host, err = self._resolve_host(host_q, include_stopped=include_stopped)
        if not host:
            return {"ok": False, "host": host_q, "error": err}

        default_ws = get_host_workspace(self.cfg, host.alias) or None

        if name == "vm_inspect":
            return agent_inspect_host(host, self.cfg, timeout=float(args.get("timeout") or 15.0))

        if name == "vm_exec":
            command = str(args.get("command") or "")
            if not command.strip():
                return {"ok": False, "host": host.alias, "error": "command is required."}
            env_arg = args.get("env")
            env_map = {str(k): str(v) for k, v in env_arg.items()} if isinstance(env_arg, dict) else None
            return agent_exec_on_host(
                host,
                self.cfg,
                command=command,
                cwd=args.get("cwd") or default_ws,
                env=env_map,
                stdin_data=args.get("stdin"),
                timeout=float(args.get("timeout") or 60.0),
                max_output_bytes=int(args.get("max_output_bytes") or 100_000),
                shell=str(args.get("shell") or "auto"),
                user_override=args.get("user"),
                non_interactive=True,
            )

        if name == "vm_read_file":
            return agent_read_file(
                host,
                self.cfg,
                path=str(args.get("path") or ""),
                start_line=int(args.get("start_line") or 1),
                end_line=int(args["end_line"]) if args.get("end_line") is not None else None,
                max_bytes=int(args.get("max_bytes") or 100_000),
                sudo=bool(args.get("sudo", False)),
            )

        if name == "vm_write_file":
            return agent_write_file(
                host,
                self.cfg,
                path=str(args.get("path") or ""),
                content=str(args.get("content", "")),
                append=bool(args.get("append", False)),
                mode=args.get("mode"),
                sudo=bool(args.get("sudo", False)),
                backup=bool(args.get("backup", False)),
                create_dirs=bool(args.get("create_dirs", True)),
            )

        if name == "vm_edit_file":
            return agent_edit_file(
                host,
                self.cfg,
                path=str(args.get("path") or ""),
                old_text=str(args.get("old_text") or ""),
                new_text=str(args.get("new_text", "")),
                replace_all=bool(args.get("replace_all", False)),
                sudo=bool(args.get("sudo", False)),
                backup=bool(args.get("backup", True)),
            )

        if name == "vm_list_dir":
            return agent_list_dir(
                host,
                self.cfg,
                path=str(args.get("path") or default_ws or "."),
                max_depth=int(args.get("max_depth") or 2),
                max_entries=int(args.get("max_entries") or 200),
            )

        if name == "vm_grep":
            return agent_grep(
                host,
                self.cfg,
                pattern=str(args.get("pattern") or ""),
                path=str(args.get("path") or default_ws or "."),
                glob=args.get("glob"),
                case_sensitive=bool(args.get("case_sensitive", True)),
                max_results=int(args.get("max_results") or 100),
            )

        if name == "vm_sync_dir":
            ex = args.get("excludes")
            ex_list = [str(x) for x in ex] if isinstance(ex, list) else None
            return agent_sync_dir(
                host,
                self.cfg,
                local_dir=str(args.get("local_dir") or ""),
                remote_dir=str(args.get("remote_dir") or default_ws or "/workspace"),
                direction=str(args.get("direction") or "push"),
                excludes=ex_list,
            )

        if name == "vm_push":
            return agent_push_path(
                host,
                self.cfg,
                local_path=str(args.get("local_path") or ""),
                remote_path=str(args.get("remote_path") or ""),
            )

        if name == "vm_pull":
            return agent_pull_path(
                host,
                self.cfg,
                remote_path=str(args.get("remote_path") or ""),
                local_path=str(args.get("local_path") or "."),
                recursive=bool(args.get("recursive", False)),
            )

        if name == "vm_bg_start":
            return agent_bg_start(
                host,
                self.cfg,
                command=str(args.get("command") or ""),
                cwd=args.get("cwd") or default_ws,
                job_id=args.get("job_id"),
            )

        if name == "vm_bg_status":
            return agent_bg_status(
                host,
                self.cfg,
                job_id=str(args.get("job_id") or ""),
                tail_lines=int(args.get("tail_lines") or 30),
            )

        if name == "vm_bg_logs":
            return agent_bg_logs(
                host,
                self.cfg,
                job_id=str(args.get("job_id") or ""),
                lines=int(args.get("lines") or 100),
            )

        if name == "vm_bg_stop":
            return agent_bg_stop(
                host,
                self.cfg,
                job_id=str(args.get("job_id") or ""),
            )

        if name == "vm_tunnel_start":
            return agent_tunnel_start(
                host,
                self.cfg,
                kind=str(args.get("kind") or "local"),
                spec_str=str(args.get("spec") or ""),
                name=args.get("name"),
                bind=str(args.get("bind") or "127.0.0.1"),
            )

        if name == "vm_power":
            return agent_power_action(
                host,
                self.cfg,
                action=str(args.get("action") or ""),
                snapshot_name=args.get("snapshot_name"),
                nogui=bool(args.get("nogui", True)),
                hard=bool(args.get("hard", False)),
            )

        if name == "vm_fix":
            do_fix = False if self.readonly else bool(args.get("apply_fix", False))
            return agent_fix_host(host, self.cfg, apply_fix=do_fix)

        return {"ok": False, "error": f"Unknown tool: '{name}'"}

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a single JSON-RPC 2.0 request or notification; returns response dict or None."""
        method = msg.get("method")
        req_id = msg.get("id")
        is_notification = "id" not in msg
        params = msg.get("params") or {}

        if is_notification:
            # Notifications (e.g. notifications/initialized, notifications/cancelled) expect no reply
            return None

        def _ok(result: Any) -> Dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        def _err(code: int, message: str) -> Dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

        if method == "initialize":
            client_ver = str(params.get("protocolVersion") or "2025-03-26")
            proto_ver = client_ver if client_ver in self.SUPPORTED_VERSIONS else "2025-03-26"
            return _ok({
                "protocolVersion": proto_ver,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {
                    "name": "vmssh",
                    "version": VERSION,
                },
                "instructions": (
                    "vmssh MCP server for working inside local and remote VMs over SSH. "
                    "Call vm_list to see available VMs, vm_inspect once to learn the VM's OS/user/tools, "
                    "vm_read_file/vm_edit_file/vm_write_file for safe file edits, and vm_exec for non-interactive commands."
                ),
            })

        if method == "ping":
            return _ok({})

        if method == "tools/list":
            return _ok({"tools": _mcp_tool_definitions(readonly=self.readonly)})

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            if not tool_name:
                return _err(-32602, "Missing required parameter: name")
            known = {t["name"] for t in _mcp_tool_definitions(readonly=False)}
            if tool_name not in known:
                return _err(-32601, f"Unknown tool: {tool_name}")
            res = self._execute_tool(tool_name, tool_args)
            return _ok({
                "content": [{"type": "text", "text": json.dumps(res, indent=2, ensure_ascii=False)}],
                "isError": not bool(res.get("ok", True)),
            })

        if method == "resources/list":
            return _ok({
                "resources": [
                    {
                        "uri": "vmssh://hosts",
                        "name": "Available VMs & SSH Hosts",
                        "description": "Live JSON inventory of VMs and SSH hosts accessible to this agent.",
                        "mimeType": "application/json",
                    },
                    {
                        "uri": "vmssh://guide",
                        "name": "vmssh Agent Operating Guide",
                        "description": "Best practices for inspecting, editing, and running commands inside VMs.",
                        "mimeType": "text/markdown",
                    },
                ]
            })

        if method == "resources/read":
            uri = str(params.get("uri") or "")
            if uri == "vmssh://hosts":
                with contextlib.redirect_stdout(sys.stderr):
                    hosts = self._allowed_hosts(include_stopped=True, probe=False, include_tailscale=True)
                payload = json.dumps([h.to_dict() for h in hosts], indent=2)
                return _ok({
                    "contents": [{"uri": uri, "mimeType": "application/json", "text": payload}]
                })
            if uri == "vmssh://guide":
                return _ok({
                    "contents": [{"uri": uri, "mimeType": "text/markdown", "text": render_agent_skill_md()}]
                })
            return _err(-32002, f"Unknown resource URI: {uri}")

        if method == "prompts/list":
            return _ok({
                "prompts": [
                    {
                        "name": "work-in-vm",
                        "description": "Orient an agent to work safely and efficiently inside a specific VM.",
                        "arguments": [
                            {"name": "host", "description": "Optional target VM alias", "required": False},
                            {"name": "task", "description": "Optional task description", "required": False},
                        ],
                    }
                ]
            })

        if method == "prompts/get":
            prompt_name = str(params.get("name") or "")
            pargs = params.get("arguments") or {}
            if prompt_name != "work-in-vm":
                return _err(-32602, f"Unknown prompt: {prompt_name}")
            host_obj: Optional[HostEntry] = None
            hq = str(pargs.get("host") or "").strip()
            if hq:
                with contextlib.redirect_stdout(sys.stderr):
                    host_obj, _ = self._resolve_host(hq, include_stopped=True)
            prompt_text = render_agent_prompt(
                host=host_obj,
                use_mcp=True,
                task=str(pargs.get("task") or ""),
                allow_hosts=self.allow_hosts,
                readonly=self.readonly,
            )
            return _ok({
                "description": "VM agent handoff prompt",
                "messages": [{"role": "user", "content": {"type": "text", "text": prompt_text}}],
            })

        return _err(-32601, f"Method not found: {method}")

    def _read_message(self, stream: Any) -> Optional[Dict[str, Any]]:
        while True:
            line = stream.readline()
            if not line:
                return None
            if isinstance(line, str):
                line_bytes = line.encode("utf-8")
            else:
                line_bytes = line
            stripped = line_bytes.strip()
            if not stripped:
                continue
            # Support LSP/Content-Length framing if a client sends it
            if stripped.lower().startswith(b"content-length:"):
                self._use_content_length = True
                try:
                    length = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    continue
                while True:
                    hdr = stream.readline()
                    if not hdr or hdr in (b"\r\n", b"\n", "\r\n", "\n"):
                        break
                body = stream.read(length)
                if not body:
                    return None
                raw_text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
                return json.loads(raw_text)
            # Standard MCP stdio: newline-delimited JSON-RPC 2.0
            raw_text = stripped.decode("utf-8", errors="replace")
            return json.loads(raw_text)

    def _write_message(self, stream: Any, payload: Dict[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if self._use_content_length:
            header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
            stream.write(header + encoded)
        else:
            stream.write(encoded + b"\n")
        stream.flush()

    def serve_stdio(self, in_stream: Any = None, out_stream: Any = None) -> int:
        r_stream = in_stream if in_stream is not None else sys.stdin.buffer
        w_stream = out_stream if out_stream is not None else sys.stdout.buffer
        while True:
            try:
                msg = self._read_message(r_stream)
            except json.JSONDecodeError as exc:
                self._write_message(w_stream, {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                })
                continue
            except KeyboardInterrupt:
                return 0
            if msg is None:
                return 0
            if not isinstance(msg, dict):
                self._write_message(w_stream, {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"},
                })
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                self._write_message(w_stream, resp)


def cmd_mcp(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    server = VmsshMCPServer(
        cfg=cfg,
        allow_hosts=getattr(args, "hosts", "") or "",
        readonly=bool(getattr(args, "readonly", False)),
        enable_audit=not bool(getattr(args, "no_audit", False)),
        audit_log=Path(args.audit_log).expanduser() if getattr(args, "audit_log", None) else None,
    )
    return server.serve_stdio()


# --- 1-Command Agent Client Setup & Management (`vmssh agent`) ---

AGENT_CLIENTS = (
    "claude-code",
    "claude-desktop",
    "cursor",
    "windsurf",
    "vscode",
    "codex",
    "gemini",
    "antigravity",
)


def _agent_mcp_command_spec(
    allow_hosts: str = "",
    readonly: bool = False,
    no_audit: bool = False,
) -> Tuple[str, List[str]]:
    """
    Build an absolute command + args tuple for launching `vmssh mcp`.
    Uses sys.executable + resolved vmssh.py so GUI apps (Claude Desktop, Cursor,
    Windsurf, VS Code) never fail when ~/.local/bin is missing from their GUI PATH.
    """
    py_exe = sys.executable or shutil.which("python3") or "python3"
    script_path = str(Path(__file__).resolve())
    args: List[str] = [script_path, "mcp"]
    if allow_hosts:
        args.extend(["--hosts", allow_hosts])
    if readonly:
        args.append("--readonly")
    if no_audit:
        args.append("--no-audit")
    return py_exe, args


def _agent_client_specs() -> Dict[str, Dict[str, Any]]:
    home = home_dir()
    if IS_MACOS:
        claude_desktop_cfg = home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        claude_desktop_detect = home / "Library" / "Application Support" / "Claude"
    elif IS_WINDOWS:
        appdata = Path(os.environ.get("APPDATA") or str(home / "AppData" / "Roaming"))
        claude_desktop_cfg = appdata / "Claude" / "claude_desktop_config.json"
        claude_desktop_detect = appdata / "Claude"
    else:
        xdg = Path(os.environ.get("XDG_CONFIG_HOME") or str(home / ".config"))
        claude_desktop_cfg = xdg / "Claude" / "claude_desktop_config.json"
        claude_desktop_detect = xdg / "Claude"

    return {
        "claude-code": {
            "label": "Claude Code",
            "path": home / ".claude.json",
            "format": "json",
            "root_key": "mcpServers",
            "include_type": True,
            "detect_paths": [home / ".claude.json", home / ".claude"],
            "detect_bins": ["claude"],
        },
        "claude-desktop": {
            "label": "Claude Desktop",
            "path": claude_desktop_cfg,
            "format": "json",
            "root_key": "mcpServers",
            "include_type": False,
            "detect_paths": [claude_desktop_cfg, claude_desktop_detect],
            "detect_bins": [],
        },
        "cursor": {
            "label": "Cursor",
            "path": home / ".cursor" / "mcp.json",
            "format": "json",
            "root_key": "mcpServers",
            "include_type": False,
            "detect_paths": [home / ".cursor"],
            "detect_bins": ["cursor"],
        },
        "windsurf": {
            "label": "Windsurf",
            "path": home / ".codeium" / "windsurf" / "mcp_config.json",
            "format": "json",
            "root_key": "mcpServers",
            "include_type": False,
            "detect_paths": [home / ".codeium" / "windsurf"],
            "detect_bins": ["windsurf"],
        },
        "vscode": {
            "label": "VS Code (workspace .vscode/mcp.json)",
            "path": Path.cwd() / ".vscode" / "mcp.json",
            "format": "json",
            "root_key": "servers",
            "include_type": True,
            "detect_paths": [Path.cwd() / ".vscode"],
            "detect_bins": [],
        },
        "codex": {
            "label": "OpenAI Codex CLI",
            "path": home / ".codex" / "config.toml",
            "format": "toml",
            "root_key": "mcp_servers",
            "include_type": False,
            "detect_paths": [home / ".codex"],
            "detect_bins": ["codex"],
        },
        "gemini": {
            "label": "Gemini CLI",
            "path": home / ".gemini" / "settings.json",
            "format": "json",
            "root_key": "mcpServers",
            "include_type": False,
            "detect_paths": [home / ".gemini" / "settings.json"],
            "detect_bins": ["gemini"],
        },
        "antigravity": {
            "label": "Antigravity",
            "path": home / ".gemini" / "antigravity" / "mcp_config.json",
            "format": "json",
            "root_key": "mcpServers",
            "include_type": False,
            "detect_paths": [home / ".gemini" / "antigravity"],
            "detect_bins": ["agy"],
        },
    }


def _toml_escape(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _upsert_toml_mcp_server(content: str, server_name: str, command: str, args: Sequence[str]) -> str:
    header = f"[mcp_servers.{server_name}]"
    args_lit = "[" + ", ".join(_toml_escape(a) for a in args) + "]"
    block_lines = [
        header,
        f"command = {_toml_escape(command)}",
        f"args = {args_lit}",
    ]
    lines = content.splitlines()
    out: List[str] = []
    i = 0
    replaced = False
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped == header:
            replaced = True
            out.extend(block_lines)
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("["):
                i += 1
            continue
        out.append(lines[i])
        i += 1
    if not replaced:
        if out and out[-1].strip():
            out.append("")
        out.extend(block_lines)
    return "\n".join(out).rstrip("\n") + "\n"


def _remove_toml_mcp_server(content: str, server_name: str) -> Tuple[str, bool]:
    header = f"[mcp_servers.{server_name}]"
    lines = content.splitlines()
    out: List[str] = []
    i = 0
    removed = False
    while i < len(lines):
        if lines[i].strip() == header:
            removed = True
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("["):
                i += 1
            continue
        out.append(lines[i])
        i += 1
    return ("\n".join(out).rstrip("\n") + "\n") if out else "", removed


def _read_client_mcp_entry(spec: Dict[str, Any], server_name: str) -> Optional[Dict[str, Any]]:
    path: Path = spec["path"]
    if not path.is_file():
        return None
    if spec["format"] == "json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        bucket = data.get(spec["root_key"])
        if isinstance(bucket, dict) and isinstance(bucket.get(server_name), dict):
            return bucket[server_name]
        return None
    # TOML
    text = path.read_text(encoding="utf-8", errors="replace")
    header = f"[mcp_servers.{server_name}]"
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if ln.strip() == header:
            info: Dict[str, Any] = {"configured": True}
            for sub in lines[i + 1:]:
                s = sub.strip()
                if s.startswith("["):
                    break
                if s.startswith("command") and "=" in s:
                    info["command"] = s.split("=", 1)[1].strip().strip('"')
                elif s.startswith("args") and "=" in s:
                    info["args_raw"] = s.split("=", 1)[1].strip()
            return info
    return None


def configure_agent_client(
    client_id: str,
    server_name: str = "vmssh",
    allow_hosts: str = "",
    readonly: bool = False,
    no_audit: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    specs = _agent_client_specs()
    if client_id not in specs:
        return {"ok": False, "client": client_id, "error": f"Unknown client '{client_id}'."}
    spec = specs[client_id]
    path: Path = spec["path"]
    command, args = _agent_mcp_command_spec(allow_hosts=allow_hosts, readonly=readonly, no_audit=no_audit)

    entry: Dict[str, Any] = {"command": command, "args": args}
    if spec.get("include_type"):
        entry = {"type": "stdio", "command": command, "args": args}

    if spec["format"] == "json":
        data: Dict[str, Any] = {}
        if path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                if not dry_run:
                    shutil.copy2(path, path.with_suffix(path.suffix + ".bak"))
        root_key = spec["root_key"]
        if not isinstance(data.get(root_key), dict):
            data[root_key] = {}
        data[root_key][server_name] = entry
        rendered = json.dumps(data, indent=2) + "\n"
    else:
        existing = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
        rendered = _upsert_toml_mcp_server(existing, server_name, command, args)

    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(rendered, encoding="utf-8")
        os.replace(tmp, path)

    return {
        "ok": True,
        "client": client_id,
        "label": spec["label"],
        "path": str(path),
        "server_name": server_name,
        "command": command,
        "args": args,
        "dry_run": dry_run,
    }


def unconfigure_agent_client(
    client_id: str,
    server_name: str = "vmssh",
    dry_run: bool = False,
) -> Dict[str, Any]:
    specs = _agent_client_specs()
    if client_id not in specs:
        return {"ok": False, "client": client_id, "error": f"Unknown client '{client_id}'."}
    spec = specs[client_id]
    path: Path = spec["path"]
    if not path.is_file():
        return {"ok": True, "client": client_id, "removed": False, "path": str(path)}

    if spec["format"] == "json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            return {"ok": False, "client": client_id, "error": f"Could not parse {path}: {exc}"}
        root_key = spec["root_key"]
        bucket = data.get(root_key) if isinstance(data, dict) else None
        if not isinstance(bucket, dict) or server_name not in bucket:
            return {"ok": True, "client": client_id, "removed": False, "path": str(path)}
        del bucket[server_name]
        if not dry_run:
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, path)
        return {"ok": True, "client": client_id, "removed": True, "path": str(path)}

    existing = path.read_text(encoding="utf-8", errors="replace")
    updated, removed = _remove_toml_mcp_server(existing, server_name)
    if removed and not dry_run:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(updated, encoding="utf-8")
        os.replace(tmp, path)
    return {"ok": True, "client": client_id, "removed": removed, "path": str(path)}


def default_agent_skill_path(custom_dir: Optional[str] = None) -> Path:
    if custom_dir:
        p = Path(custom_dir).expanduser()
        return p if p.name.lower() == "skill.md" else (p / "vmssh" / "SKILL.md")
    return home_dir() / ".agents" / "skills" / "vmssh" / "SKILL.md"


def install_agent_skill(custom_dir: Optional[str] = None, dry_run: bool = False) -> Path:
    target = default_agent_skill_path(custom_dir)
    if not dry_run:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render_agent_skill_md(), encoding="utf-8")
    return target


def _print_mcp_snippets(server_name: str, allow_hosts: str, readonly: bool, no_audit: bool) -> None:
    command, args = _agent_mcp_command_spec(allow_hosts=allow_hosts, readonly=readonly, no_audit=no_audit)
    cli_flags = []
    if allow_hosts:
        cli_flags.extend(["--hosts", allow_hosts])
    if readonly:
        cli_flags.append("--readonly")
    if no_audit:
        cli_flags.append("--no-audit")
    flag_str = (" " + " ".join(shlex.quote(x) for x in cli_flags)) if cli_flags else ""

    json_snippet = json.dumps(
        {"mcpServers": {server_name: {"command": command, "args": args}}},
        indent=2,
    )
    vscode_snippet = json.dumps(
        {"servers": {server_name: {"type": "stdio", "command": command, "args": args}}},
        indent=2,
    )
    toml_snippet = _upsert_toml_mcp_server("", server_name, command, args).strip()

    print(c_bold("1. Claude Code (CLI):"))
    print(f"   claude mcp add {server_name} -- vmssh mcp{flag_str}")
    print()
    print(c_bold("2. Cursor / Claude Desktop / Windsurf / Gemini CLI / Antigravity (JSON):"))
    print(json_snippet)
    print()
    print(c_bold("3. VS Code (.vscode/mcp.json):"))
    print(vscode_snippet)
    print()
    print(c_bold("4. OpenAI Codex (~/.codex/config.toml):"))
    print(toml_snippet)


def cmd_agent(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    action = getattr(args, "agent_action", "status") or "status"

    if action == "mcp":
        return cmd_mcp(args, cfg)

    if action in ("prep", "prepare", "ready"):
        target = getattr(args, "client", None) or ""
        if not target:
            log_fail("Specify a VM/host alias to prepare: `vmssh agent prep <host>`")
            return 2
        host_obj, err = resolve_agent_host(target, cfg, include_stopped=False, include_tailscale=True)
        if not host_obj:
            if getattr(args, "json", False):
                print(json.dumps({"ok": False, "error": err}, indent=2))
            else:
                log_fail(err)
            return 1
        res = agent_prep_host(
            host_obj,
            cfg,
            workspace=getattr(args, "workspace", None),
            snapshot_name=getattr(args, "snapshot", None) or "vmssh-ai-baseline",
            no_snapshot=bool(getattr(args, "no_snapshot", False)),
            tag=getattr(args, "tag", "ai") or "ai",
            install_tools=bool(getattr(args, "install_tools", False)),
        )
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res["ok"] else 1
        if not res["ok"]:
            log_fail(res.get("error", f"Failed to prepare '{host_obj.alias}'."))
            if res.get("hint"):
                log_info(res["hint"])
            return 1
        print(c_bold(f"AI VM Ready: {res['host']}") + f" ({res['hostname']})")
        for st in res.get("steps", []):
            badge = c_green("[ OK ]") if st["ok"] else c_yellow("[WARN]")
            print(f"  {badge} {st['step']}: {st['detail']}")
        print()
        tag_s = f"@{res['tag']}" if res.get("tag") else res["host"]
        log_info(f"Connect your AI agent(s) scoped to this VM: `vmssh agent setup --hosts {tag_s}`")
        log_info(f"Generate a copy-paste handoff prompt:       `vmssh agent prompt {res['host']}`")
        return 0

    if action in ("setup", "connect", "install"):
        client = (getattr(args, "client", None) or "auto").strip().lower()
        server_name = sanitize_alias(getattr(args, "name", None) or "vmssh")
        allow_hosts = (getattr(args, "hosts", None) or "").strip()
        readonly = bool(getattr(args, "readonly", False))
        no_audit = bool(getattr(args, "no_audit", False))
        dry_run = bool(getattr(args, "dry_run", False))

        if client == "print":
            _print_mcp_snippets(server_name, allow_hosts, readonly, no_audit)
            return 0

        specs = _agent_client_specs()
        selected: List[str] = []
        if client == "all":
            selected = list(AGENT_CLIENTS)
        elif client == "auto":
            for cid, sp in specs.items():
                if cid == "vscode":
                    # Only auto-include workspace .vscode if it already exists
                    if (Path.cwd() / ".vscode").is_dir():
                        selected.append(cid)
                    continue
                found_path = any(Path(p).exists() for p in sp["detect_paths"])
                found_bin = any(shutil.which(b) for b in sp["detect_bins"])
                if found_path or found_bin:
                    selected.append(cid)
        elif client in specs:
            selected = [client]
        else:
            log_fail(f"Unknown client '{client}'. Choose one of: auto, {', '.join(AGENT_CLIENTS)}, all, print")
            return 2

        if allow_hosts and not dry_run:
            cfg.setdefault("agent", {})["allowed_hosts"] = allow_hosts
            save_config(cfg)

        if getattr(args, "defaults", False) and not dry_run:
            write_ssh_defaults_conf(cfg)
            log_ok("Installed fast SSH multiplexing & keepalive defaults (~/.ssh/config.d/zz-vmssh-defaults.conf).")

        configured_results: List[Dict[str, Any]] = []
        if selected:
            for cid in selected:
                res = configure_agent_client(
                    cid,
                    server_name=server_name,
                    allow_hosts=allow_hosts,
                    readonly=readonly,
                    no_audit=no_audit,
                    dry_run=dry_run,
                )
                configured_results.append(res)
                if res["ok"]:
                    verb = "Would configure" if dry_run else "Configured"
                    log_ok(f"{verb} {c_bold(res['label'])} -> {res['path']}")
                else:
                    log_fail(f"Failed to configure {cid}: {res.get('error')}")
        else:
            log_warn("No AI agent client config directories detected automatically.")
            print()
            _print_mcp_snippets(server_name, allow_hosts, readonly, no_audit)
            print()
            log_info("Or target a specific client directly, e.g.: `vmssh agent setup cursor` or `vmssh agent setup claude-code`")

        if not getattr(args, "no_skill", False):
            skill_path = install_agent_skill(custom_dir=getattr(args, "skill_dir", None), dry_run=dry_run)
            verb = "Would install" if dry_run else "Installed"
            log_ok(f"{verb} portable Agent Skill -> {skill_path}")

        if not dry_run and not ssh_defaults_conf_path().is_file() and not IS_WINDOWS:
            log_info("Tip: run `vmssh fix --defaults` once to enable SSH ControlMaster multiplexing (makes agent commands ~10x faster).")
        if allow_hosts:
            log_info(f"Host allowlist scope applied: {c_bold(allow_hosts)}")
        if readonly:
            log_info("Read-only mode enabled (write/exec/power tools disabled).")
        if selected and not dry_run:
            log_info("Restart or reload your AI agent client to pick up the new `vmssh` MCP tools.")
        return 0

    if action == "uninstall":
        client = (getattr(args, "client", None) or "all").strip().lower()
        server_name = sanitize_alias(getattr(args, "name", None) or "vmssh")
        dry_run = bool(getattr(args, "dry_run", False))
        specs = _agent_client_specs()
        targets = list(AGENT_CLIENTS) if client in ("all", "auto") else [client]
        removed_any = False
        for cid in targets:
            if cid not in specs:
                log_fail(f"Unknown client '{cid}'.")
                return 2
            res = unconfigure_agent_client(cid, server_name=server_name, dry_run=dry_run)
            if res.get("removed"):
                removed_any = True
                verb = "Would remove" if dry_run else "Removed"
                log_ok(f"{verb} '{server_name}' from {specs[cid]['label']} ({res['path']})")
        if getattr(args, "remove_skill", False):
            sp = default_agent_skill_path(getattr(args, "skill_dir", None))
            if sp.is_file():
                if not dry_run:
                    sp.unlink()
                log_ok(f"{'Would remove' if dry_run else 'Removed'} Agent Skill: {sp}")
                removed_any = True
        if not removed_any:
            log_info(f"No '{server_name}' MCP entries found to remove.")
        return 0

    if action == "skill":
        sub = (getattr(args, "client", None) or "install").strip().lower()
        if sub == "print":
            sys.stdout.write(render_agent_skill_md())
            return 0
        if sub == "install":
            sp = install_agent_skill(custom_dir=getattr(args, "skill_dir", None), dry_run=bool(getattr(args, "dry_run", False)))
            log_ok(f"Installed vmssh Agent Skill -> {sp}")
            log_info("Agents with skill discovery (Claude Code, Codex, Antigravity, Cursor, etc.) will automatically load it.")
            return 0
        log_fail(f"Unknown skill action '{sub}'. Use `vmssh agent skill install` or `vmssh agent skill print`.")
        return 2

    if action == "prompt":
        target = getattr(args, "client", None) or getattr(args, "target", None) or ""
        host_obj: Optional[HostEntry] = None
        if target:
            host_obj, err = resolve_agent_host(target, cfg, include_stopped=True, include_tailscale=True)
            if not host_obj:
                log_fail(err)
                return 1
        use_mcp = not bool(getattr(args, "cli", False))
        prompt_text = render_agent_prompt(
            host=host_obj,
            use_mcp=use_mcp,
            task=getattr(args, "task", "") or "",
            allow_hosts=(getattr(args, "hosts", None) or "").strip(),
            readonly=bool(getattr(args, "readonly", False)),
        )
        print(prompt_text)
        if not getattr(args, "no_copy", False) and copy_to_clipboard(prompt_text):
            log_ok("Copied agent handoff prompt to clipboard!")
        return 0

    if action == "audit":
        lp = agent_audit_log_path()
        if getattr(args, "clear", False):
            if lp.is_file():
                lp.unlink()
                log_ok(f"Cleared agent audit log: {lp}")
            else:
                log_info("Agent audit log is already empty.")
            return 0
        entries = read_agent_audit(
            limit=int(getattr(args, "tail", 30) or 30),
            host_filter=getattr(args, "host_filter", "") or "",
            log_path=lp,
        )
        if getattr(args, "json", False):
            print(json.dumps({"log_path": str(lp), "entries": entries}, indent=2))
            return 0
        if not entries:
            log_info(f"No agent audit entries recorded yet ({lp}).")
            return 0
        headers = ["TIME (UTC)", "TOOL", "HOST", "STATUS", "MS", "SUMMARY"]
        rows: List[List[str]] = []
        for e in entries:
            st = c_green("OK") if e.get("ok") else c_red("ERR")
            ms = f"{e['duration_ms']:.0f}" if e.get("duration_ms") is not None else "-"
            summ = str(e.get("summary") or e.get("error") or "-")
            if len(summ) > 64:
                summ = summ[:61] + "..."
            rows.append([str(e.get("ts", "-")), str(e.get("tool", "-")), str(e.get("host") or "-"), st, ms, summ])
        print_table(headers, rows)
        log_info(f"Audit log: {lp}")
        return 0

    # Default: `vmssh agent status`
    server_name = sanitize_alias(getattr(args, "name", None) or "vmssh")
    specs = _agent_client_specs()
    client_rows: List[Dict[str, Any]] = []
    for cid, sp in specs.items():
        entry = _read_client_mcp_entry(sp, server_name)
        detected = any(Path(p).exists() for p in sp["detect_paths"]) or any(shutil.which(b) for b in sp["detect_bins"])
        client_rows.append({
            "client": cid,
            "label": sp["label"],
            "detected": detected,
            "configured": entry is not None,
            "path": str(sp["path"]),
            "entry": entry,
        })

    skill_path = default_agent_skill_path()
    skill_installed = skill_path.is_file()
    mux_enabled = ssh_defaults_conf_path().is_file()
    allow_cfg = os.environ.get("VMSSH_AGENT_HOSTS") or str((cfg.get("agent") or {}).get("allowed_hosts") or "")
    all_hosts = discover_all_hosts(cfg, include_stopped=False, probe_ssh=False, include_tailscale=True)
    allowed_hosts = filter_hosts_for_agent(all_hosts, allow_cfg, cfg=cfg)
    audit_entries = read_agent_audit(limit=0)

    if getattr(args, "json", False):
        print(json.dumps({
            "clients": client_rows,
            "skill_installed": skill_installed,
            "skill_path": str(skill_path),
            "multiplexing_defaults": mux_enabled,
            "allowed_hosts_scope": allow_cfg or "all",
            "reachable_hosts_count": len(allowed_hosts),
            "audit_log_path": str(agent_audit_log_path()),
            "audit_entries_count": len(audit_entries),
        }, indent=2))
        return 0

    print(c_bold("vmssh AI Agent Status"))
    print()
    headers = ["CLIENT", "STATUS", "CONFIG PATH"]
    rows = []
    for cr in client_rows:
        if cr["configured"]:
            st = c_green("CONFIGURED")
        elif cr["detected"]:
            st = c_yellow("DETECTED (not wired)")
        else:
            st = c_dim("not detected")
        rows.append([cr["client"], st, cr["path"]])
    print_table(headers, rows)
    print()
    print(f"  Agent Skill   : {c_green('INSTALLED') if skill_installed else c_yellow('NOT INSTALLED')} ({skill_path})")
    print(f"  SSH Fast Mux  : {c_green('ENABLED') if mux_enabled else c_yellow('OPTIONAL')} (`vmssh fix --defaults` speeds up repeated agent commands)")
    print(f"  Host Scope    : {c_bold(allow_cfg) if allow_cfg else 'all'} ({len(allowed_hosts)} host(s) currently visible)")
    print(f"  Audit Log     : {len(audit_entries)} call(s) recorded ({agent_audit_log_path()})")
    if not any(cr["configured"] for cr in client_rows):
        print()
        log_info("Connect your AI agent(s) in one command: `vmssh agent setup`  (or `vmssh agent setup --hosts source:vmware`)")
    return 0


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
    "inspect", "read", "write", "edit", "bg",
    "wait", "sync-dir", "sandbox", "sb",
    "mcp", "agent",
    "alias", "bootstrap", "power", "forget",
    "tailscale", "ts",
}

TUNNEL_ACTIONS = {"local", "remote", "socks", "ls", "list", "status", "stop", "logs"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vmssh",
        description="AI VM setup, built-in zero-dependency MCP server, and cross-platform SSH toolkit.",
        epilog=(
            "AI VM Setup & Usage workflows:\n"
            "  vmssh sandbox create ai-box           Spin up an isolated SSH-ready AI Linux VM/sandbox (Multipass/Docker)\n"
            "  vmssh agent prep <host>               Prepare any existing VM for AI (fix SSH, mux, snapshot, workspace, @ai)\n"
            "  vmssh agent setup [--hosts @ai]       Wire Claude/Cursor/Codex/Windsurf/VS Code/Gemini/Antigravity via MCP\n"
            "  vmssh mcp [--hosts @ai] [--readonly]  Run built-in zero-dependency MCP stdio server (22 VM tools)\n"
            "  vmssh inspect <host> --json           Single-call OS/user/sudo/workspace/tools snapshot of a VM\n"
            "  vmssh exec <host> --json -- <cmd>     Run non-interactive commands with structured JSON output\n"
            "  vmssh edit <host>:/path --find A --replace B  Safe exact-match remote file edit with unified diff\n"
            "  vmssh sync-dir ./app <host>:/workspace Fast filtered directory sync over SSH (skips .git/node_modules)\n"
            "  vmssh wait <host>                     Wait until a booting/reverted VM accepts SSH commands\n"
            "\nGeneral SSH & VM workflows:\n"
            "  vmssh                                 Interactive fuzzy picker across all SSH hosts & local VMs\n"
            "  vmssh fix <host> [--fix]              Diagnose broken SSH (ssh -vvv parser) & auto-fix local issues\n"
            "  vmssh tunnel <host> 15432:5432 -d     Start a background auto-reconnecting port forward\n"
            "  vmssh tailscale                       Install Tailscale, start daemon, log in cleanly, and sync peers\n"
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
    sp.add_argument("--cwd", help="Working directory inside the VM/remote host")
    sp.add_argument("--env", action="append", metavar="KEY=VAL", help="Environment variable to export (repeatable)")
    sp.add_argument("--script", help="Execute a local script file on the remote host(s)")
    sp.add_argument("--stdin", action="store_true", help="Pipe local stdin to the remote command")
    sp.add_argument("--shell", choices=["auto", "sh", "bash", "powershell", "cmd"], default="auto", help="Remote shell interpreter")
    sp.add_argument("--max-output", type=int, default=0, help="Max stdout/stderr bytes per host (0 = unlimited)")
    sp.add_argument("--json", action="store_true", help="Output structured JSON (ideal for AI agents & scripts)")
    sp.add_argument("--raw", action="store_true", help="Output raw stdout/stderr without decorative banners")
    sp.add_argument("command", nargs="*", help="Command to execute (prefix with --)")

    # inspect
    sp = sub.add_parser("inspect", help="Gather a single-call OS, user, sudo, hardware, and tools summary of a VM")
    sp.add_argument("target", help="Host alias or user@host")
    sp.add_argument("--timeout", type=float, default=15.0, help="Probe timeout in seconds")
    sp.add_argument("--json", action="store_true", help="Output structured JSON")

    # read
    sp = sub.add_parser("read", help="Read a text file from a VM (`<host>:<path>`) with optional line range")
    sp.add_argument("target", help="Remote file as <host>:<path>")
    sp.add_argument("--start", type=int, default=1, help="1-indexed first line to read (default: 1)")
    sp.add_argument("--end", type=int, default=None, help="1-indexed last line to read (inclusive)")
    sp.add_argument("--max-bytes", type=int, default=100_000, help="Maximum bytes to return (default: 100000)")
    sp.add_argument("--sudo", action="store_true", help="Use passwordless sudo on Linux")
    sp.add_argument("--json", action="store_true", help="Output structured JSON")

    # write
    sp = sub.add_parser("write", help="Safely write or append text to a remote file (`<host>:<path>`)")
    sp.add_argument("target", help="Remote file as <host>:<path>")
    sp.add_argument("--content", default=None, help="Text content to write (reads stdin if omitted)")
    sp.add_argument("--from-file", help="Read content from a local UTF-8 file")
    sp.add_argument("--append", action="store_true", help="Append instead of overwriting")
    sp.add_argument("--mode", help="Optional POSIX octal mode (e.g. 0644 or 0755)")
    sp.add_argument("--sudo", action="store_true", help="Use passwordless sudo on Linux")
    sp.add_argument("--backup", action="store_true", help="Create a .bak copy if the file exists")
    sp.add_argument("--no-mkdir", action="store_true", help="Do not create missing parent directories")
    sp.add_argument("--json", action="store_true", help="Output structured JSON")

    # edit
    sp = sub.add_parser("edit", help="Safe exact-match search-and-replace edit of a remote file (`<host>:<path>`)")
    sp.add_argument("target", help="Remote file as <host>:<path>")
    sp.add_argument("--find", required=True, help="Exact existing text to replace")
    sp.add_argument("--replace", required=True, help="Replacement text")
    sp.add_argument("--all", action="store_true", help="Replace all occurrences instead of requiring a unique match")
    sp.add_argument("--sudo", action="store_true", help="Use passwordless sudo on Linux")
    sp.add_argument("--no-backup", action="store_true", help="Skip creating a .bak backup file")
    sp.add_argument("--json", action="store_true", help="Output structured JSON with unified diff")

    # bg (remote background jobs)
    sp = sub.add_parser("bg", help="Start, check, view logs, or stop detached background jobs inside a VM")
    sp.add_argument("bg_action", choices=["start", "status", "logs", "stop"], help="Background job action")
    sp.add_argument("target", help="Host alias")
    sp.add_argument("--job", dest="job_id", help="Job ID (optional for start; required for status/logs/stop)")
    sp.add_argument("--cwd", help="Working directory inside the VM (for start)")
    sp.add_argument("--lines", type=int, default=40, help="Log lines to return (for status/logs)")
    sp.add_argument("--json", action="store_true", help="Output structured JSON")
    sp.add_argument("command", nargs="*", help="Command to run in background (for start, prefix with --)")

    # mcp (built-in zero-dependency MCP stdio server)
    sp = sub.add_parser("mcp", help="Run the built-in zero-dependency MCP server over stdio for AI agents")
    sp.add_argument("--hosts", help="Restrict agent access to matching hosts/tags/sources (e.g. source:vmware,@lab)")
    sp.add_argument("--readonly", action="store_true", help="Expose only read-only tools (disables exec/write/edit/power)")
    sp.add_argument("--audit-log", help="Custom JSONL audit log path (default: ~/.config/vmssh/agent-audit.jsonl)")
    sp.add_argument("--no-audit", action="store_true", help="Disable agent tool call audit logging")

    # wait
    sp = sub.add_parser("wait", help="Wait until a VM is booted and accepting real SSH commands")
    sp.add_argument("target", help="Host alias")
    sp.add_argument("--timeout", type=float, default=90.0, help="Max seconds to wait (default: 90)")
    sp.add_argument("--no-sync", action="store_true", help="Do not re-discover local VM IPs while waiting")
    sp.add_argument("--json", action="store_true", help="Output structured JSON")

    # sync-dir
    sp = sub.add_parser("sync-dir", help="Fast filtered directory sync over SSH (skips .git, node_modules, __pycache__, .venv)")
    sp.add_argument("local_dir", help="Local directory path")
    sp.add_argument("remote", help="Remote target as <host>:<remote-dir>")
    sp.add_argument("--pull", action="store_true", help="Sync from VM -> local instead of local -> VM")
    sp.add_argument("--exclude", action="append", help="Extra glob pattern to exclude (repeatable)")
    sp.add_argument("--no-default-excludes", action="store_true", help="Do not apply default excludes (.git, node_modules, etc.)")
    sp.add_argument("--timeout", type=float, default=120.0, help="Sync timeout in seconds (default: 120)")
    sp.add_argument("--json", action="store_true", help="Output structured JSON")

    # sandbox / sb (1-command isolated AI VM sandboxes via Multipass or Docker)
    sp = sub.add_parser("sandbox", aliases=["sb"], help="Create, list, or destroy isolated SSH-ready AI VM sandboxes (Multipass / Docker)")
    sp.add_argument("sandbox_action", nargs="?", default="ls", choices=["create", "ls", "list", "rm", "remove", "delete", "destroy"], help="Sandbox action (default: ls)")
    sp.add_argument("name", nargs="?", help="Sandbox alias (default: ai-sandbox)")
    sp.add_argument("--driver", choices=["auto", "multipass", "docker"], default="auto", help="Sandbox backend (default: auto)")
    sp.add_argument("--image", help="OS image (default: 24.04 for Multipass, ubuntu:24.04 for Docker)")
    sp.add_argument("--cpus", type=int, default=2, help="vCPUs for Multipass VM (default: 2)")
    sp.add_argument("--memory", default="2G", help="RAM for Multipass VM (default: 2G)")
    sp.add_argument("--disk", default="10G", help="Disk size for Multipass VM (default: 10G)")
    sp.add_argument("--port", type=int, help="Local SSH port for Docker sandbox (auto-picked if omitted)")
    sp.add_argument("--workspace", default="/workspace", help="Default workspace directory inside sandbox (default: /workspace)")
    sp.add_argument("--mount", help="Optional local folder to mount into the sandbox workspace")
    sp.add_argument("--tag", default="ai", help="Tag to assign to sandbox (default: ai)")
    sp.add_argument("--json", action="store_true", help="Output structured JSON")

    # agent (1-command agent client onboarding, VM prep, skill, prompt, audit, status)
    sp = sub.add_parser("agent", help="Connect AI agents to VMs (prep, setup, status, handoff prompt, skill, audit)")
    sp.add_argument(
        "agent_action",
        nargs="?",
        default="status",
        choices=["prep", "prepare", "ready", "setup", "connect", "install", "status", "prompt", "skill", "audit", "uninstall", "mcp"],
        help="Action: prep/ready, setup/connect, status, prompt, skill, audit, uninstall, mcp",
    )
    sp.add_argument(
        "client",
        nargs="?",
        help="Host for prep/prompt, client for setup/uninstall (auto|claude-code|claude-desktop|cursor|windsurf|vscode|codex|gemini|antigravity|all|print), or install|print for skill",
    )
    sp.add_argument("--hosts", help="Restrict MCP server to matching hosts/tags/sources (e.g. @ai, source:vmware)")
    sp.add_argument("--readonly", action="store_true", help="Configure MCP server in read-only mode")
    sp.add_argument("--name", default="vmssh", help="MCP server entry name in client configs (default: vmssh)")
    sp.add_argument("--defaults", action="store_true", help="Also install fast SSH multiplexing defaults during setup")
    sp.add_argument("--workspace", help="Default remote workspace directory to create & save (for `agent prep`)")
    sp.add_argument("--snapshot", default="vmssh-ai-baseline", help="VMware baseline snapshot name (for `agent prep`)")
    sp.add_argument("--no-snapshot", action="store_true", help="Skip creating a VMware checkpoint during `agent prep`")
    sp.add_argument("--tag", default="ai", help="Tag to assign during `agent prep` (default: ai)")
    sp.add_argument("--install-tools", action="store_true", help="Install git/curl/jq/tmux/ripgrep/python3 on Linux during `agent prep`")
    sp.add_argument("--no-skill", action="store_true", help="Skip installing the portable Agent Skill during setup")
    sp.add_argument("--remove-skill", action="store_true", help="Also remove the installed Agent Skill during uninstall")
    sp.add_argument("--skill-dir", help="Custom skills directory (default: ~/.agents/skills)")
    sp.add_argument("--dry-run", action="store_true", help="Preview config changes without writing files")
    sp.add_argument("--cli", action="store_true", help="Generate CLI-mode instructions instead of MCP (for `agent prompt`)")
    sp.add_argument("--task", help="Optional task description to include in `agent prompt`")
    sp.add_argument("--no-copy", action="store_true", help="Do not copy generated prompt to clipboard")
    sp.add_argument("--tail", type=int, default=30, help="Number of audit entries to display (for `agent audit`)")
    sp.add_argument("--host", dest="host_filter", help="Filter audit log entries by host alias")
    sp.add_argument("--clear", action="store_true", help="Clear the agent audit log (for `agent audit`)")
    sp.add_argument("--audit-log", help="Custom JSONL audit log path (for `agent mcp`)")
    sp.add_argument("--no-audit", action="store_true", help="Disable agent audit logging")
    sp.add_argument("--json", action="store_true", help="Output structured JSON")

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

    # tailscale (bug-free install, daemon recovery, login & peer sync)
    sp = sub.add_parser(
        "tailscale",
        aliases=["ts"],
        help="Install Tailscale, start/fix daemon, log in cleanly, and sync peers",
    )
    sp.add_argument(
        "ts_action",
        nargs="?",
        default="setup",
        choices=["setup", "install", "login", "up", "status", "logout", "down", "oneliner"],
        help="Action: setup (default: install + login + sync), install, login/up, status, logout/down, oneliner",
    )
    sp.add_argument("--authkey", help="Tailscale auth key for headless/non-interactive login (or set TS_AUTHKEY)")
    sp.add_argument("--hostname", help="Custom device hostname on your tailnet")
    sp.add_argument("--ssh", action="store_true", help="Enable Tailscale SSH server (Linux/macOS)")
    sp.add_argument("--qr", action="store_true", help="Show a QR code for the login link")
    sp.add_argument("--reauth", action="store_true", help="Force re-authentication even if already logged in")
    sp.add_argument("--reset", action="store_true", help="Reset non-default Tailscale settings on login")
    sp.add_argument("--no-sync", action="store_true", help="Skip syncing Tailscale peers into SSH config after login")
    sp.add_argument("--linux", action="store_true", help="Generate Linux guest one-liner (with `oneliner`)")
    sp.add_argument("--windows", action="store_true", help="Generate Windows guest one-liner (with `oneliner`)")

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

    trailing_cmd: Optional[List[str]] = None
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
    elif first_pos_idx is not None and raw_argv[first_pos_idx] in ("exec", "run", "bg"):
        sub_tok = raw_argv[first_pos_idx]
        if "--" in raw_argv[first_pos_idx + 1:]:
            dash_idx = raw_argv.index("--", first_pos_idx + 1)
            trailing_cmd = raw_argv[dash_idx + 1:]
            raw_argv = raw_argv[:dash_idx]
        else:
            if sub_tok in ("exec", "run"):
                val_flags = {"-u", "--user", "--source", "--timeout", "--cwd", "--env", "--script", "--shell", "--max-output"}
                bool_flags = {"--stdin", "--json", "--raw", "-h", "--help"}
                needed_pos = 1
            else:
                val_flags = {"--job", "--cwd", "--lines"}
                bool_flags = {"--json", "-h", "--help"}
                needed_pos = 2
            pos_seen = 0
            skip_val = False
            for tidx in range(first_pos_idx + 1, len(raw_argv)):
                tok = raw_argv[tidx]
                if skip_val:
                    skip_val = False
                    continue
                if tok in val_flags:
                    skip_val = True
                    continue
                if tok in bool_flags or any(tok.startswith(f + "=") for f in val_flags):
                    continue
                if tok.startswith("-") and pos_seen < needed_pos:
                    continue
                pos_seen += 1
                if pos_seen > needed_pos:
                    trailing_cmd = raw_argv[tidx:]
                    raw_argv = raw_argv[:tidx]
                    break

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if trailing_cmd is not None and hasattr(args, "command"):
        args.command = trailing_cmd
    cfg = load_config()
    if args.provider:
        cfg["provider"] = args.provider

    sub = args.subcommand
    try:
        if sub == "init":
            return cmd_init(args, cfg)
        if sub == "path":
            return cmd_path(args, cfg)
        if sub in ("tailscale", "ts"):
            return cmd_tailscale(args, cfg)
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
        if sub == "inspect":
            return cmd_inspect(args, cfg)
        if sub == "read":
            return cmd_read(args, cfg)
        if sub == "write":
            return cmd_write(args, cfg)
        if sub == "edit":
            return cmd_edit(args, cfg)
        if sub == "bg":
            return cmd_bg(args, cfg)
        if sub == "wait":
            return cmd_wait(args, cfg)
        if sub == "sync-dir":
            return cmd_sync_dir(args, cfg)
        if sub in ("sandbox", "sb"):
            return cmd_sandbox(args, cfg)
        if sub == "mcp":
            return cmd_mcp(args, cfg)
        if sub == "agent":
            return cmd_agent(args, cfg)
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
