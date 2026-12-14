import base64
import io
import json
import os
import platform
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
import vmssh  # noqa: E402


class TestVmsshUnit(unittest.TestCase):
    def test_normalize_mac(self):
        self.assertEqual(vmssh.normalize_mac("00:0C:29:AA:BB:01"), "00:0c:29:aa:bb:01")
        self.assertEqual(vmssh.normalize_mac("00-0c-29-aa-bb-02"), "00:0c:29:aa:bb:02")
        self.assertEqual(vmssh.normalize_mac("0:c:29:a:b:3"), "00:0c:29:0a:0b:03")
        self.assertIsNone(vmssh.normalize_mac("not-a-mac"))

    def test_sanitize_alias(self):
        self.assertEqual(vmssh.sanitize_alias("Ubuntu 22.04 Server"), "ubuntu-22-04-server")
        self.assertEqual(vmssh.sanitize_alias("  Windows 11 (ARM64) "), "windows-11-arm64")
        self.assertEqual(vmssh.sanitize_alias("---"), "vm")

    def test_parse_vmx_os_detection(self):
        with tempfile.TemporaryDirectory() as td:
            p_ub = Path(td) / "ubuntu.vmx"
            p_ub.write_text(
                'displayName = "Ubuntu 22.04"\nguestOS = "ubuntu-64"\n'
                'ethernet0.generatedAddress = "00:0c:29:11:22:33"\n',
                encoding="utf-8",
            )
            meta = vmssh.parse_vmx(p_ub)
            self.assertFalse(meta["is_windows"])
            self.assertEqual(meta["macs"], ["00:0c:29:11:22:33"])

            p_win = Path(td) / "win11.vmx"
            p_win.write_text('displayName = "Win11"\nguestOS = "windows11-64"\n', encoding="utf-8")
            self.assertTrue(vmssh.parse_vmx(p_win)["is_windows"])

    def test_usable_ip(self):
        self.assertTrue(vmssh.is_usable_ip("192.168.50.11"))
        self.assertFalse(vmssh.is_usable_ip("127.0.0.1"))
        self.assertFalse(vmssh.is_usable_ip("169.254.1.5"))
        self.assertFalse(vmssh.is_usable_ip("999.1.1.1"))
        self.assertFalse(vmssh.is_usable_ip("Error: tools not running"))

    def test_parse_target_spec(self):
        self.assertEqual(
            vmssh.parse_target_spec("ubuntu@203.0.113.10:2222"),
            {"user": "ubuntu", "hostname": "203.0.113.10", "port": 2222},
        )
        self.assertEqual(
            vmssh.parse_target_spec("ssh://admin@my.server.dev:2200"),
            {"user": "admin", "hostname": "my.server.dev", "port": 2200},
        )
        self.assertEqual(
            vmssh.parse_target_spec("root@[::1]:2222"),
            {"user": "root", "hostname": "::1", "port": 2222},
        )
        self.assertEqual(
            vmssh.parse_target_spec("10.0.0.5"),
            {"user": "", "hostname": "10.0.0.5", "port": None},
        )

    def test_parse_tunnel_spec(self):
        s1 = vmssh.parse_tunnel_spec("local", "5432")
        self.assertEqual(s1["ssh_flag"], "-L")
        self.assertEqual(s1["ssh_arg"], "127.0.0.1:5432:127.0.0.1:5432")

        s2 = vmssh.parse_tunnel_spec("local", "15432:rds.internal:5432")
        self.assertEqual(s2["ssh_arg"], "127.0.0.1:15432:rds.internal:5432")

        s3 = vmssh.parse_tunnel_spec("remote", "8080:3000")
        self.assertEqual(s3["ssh_flag"], "-R")
        self.assertEqual(s3["ssh_arg"], "127.0.0.1:8080:127.0.0.1:3000")

        s4 = vmssh.parse_tunnel_spec("socks", "")
        self.assertEqual(s4["ssh_flag"], "-D")
        self.assertEqual(s4["ssh_arg"], "127.0.0.1:1080")

        with self.assertRaises(ValueError):
            vmssh.parse_tunnel_spec("local", "not-a-port")

    def test_analyze_ssh_debug_traces(self):
        # 1. Host key changed
        hk_trace = (
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
            "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
            "Offending ED25519 key in /home/me/.ssh/known_hosts:42\n"
            "Host key verification failed.\n"
        )
        issues = vmssh.analyze_ssh_debug_output(hk_trace, target="prod")
        codes = [i.code for i in issues]
        self.assertIn("HOST_KEY_CHANGED", codes)
        self.assertNotIn("HOST_KEY_UNKNOWN", codes)
        self.assertTrue(issues[0].fixable)
        self.assertEqual(issues[0].fix_data["line"], "42")

        # 2. Unprotected private key
        perm_trace = "Permissions 0644 for '/home/me/.ssh/id_prod' are too open.\n"
        issues = vmssh.analyze_ssh_debug_output(perm_trace, target="prod")
        self.assertEqual([i.code for i in issues], ["UNPROTECTED_KEY"])
        self.assertTrue(issues[0].fixable)

        # 3. Too many authentication failures
        tmaf_trace = (
            "debug1: Offering public key: /home/me/.ssh/k1 ED25519\n"
            "debug1: Offering public key: /home/me/.ssh/k2 ED25519\n"
            "Received disconnect from 1.2.3.4 port 22:2: Too many authentication failures\n"
        )
        issues = vmssh.analyze_ssh_debug_output(tmaf_trace, target="prod")
        self.assertIn("TOO_MANY_AUTH_FAILURES", [i.code for i in issues])
        self.assertTrue(issues[0].fixable)

        # 4. Legacy host key & KEX & OpenSSH 8.8+ RSA pubkey mismatch
        legacy_trace = (
            "Unable to negotiate with 192.168.1.1 port 22: no matching host key type found. Their offer: ssh-rsa,ssh-dss\n"
            "Unable to negotiate with 192.168.1.1 port 22: no matching key exchange method found. Their offer: diffie-hellman-group14-sha1,diffie-hellman-group1-sha1\n"
            "debug1: send_pubkey_test: no mutual signature algorithm\n"
        )
        issues = vmssh.analyze_ssh_debug_output(legacy_trace, target="switch")
        codes = [i.code for i in issues]
        self.assertIn("LEGACY_HOSTKEY_ALGO", codes)
        self.assertIn("LEGACY_KEX_ALGO", codes)
        self.assertIn("LEGACY_PUBKEY_ALGO", codes)
        for iss in issues:
            self.assertTrue(iss.fixable)

        # 5. Permission denied with password fallback + copy-id hint
        pd_trace = (
            "debug1: Offering public key: /home/me/.ssh/id_ed25519 ED25519\n"
            "debug1: Authentications that can continue: publickey,password\n"
            "ubuntu@10.0.0.5: Permission denied (publickey,password).\n"
        )
        issues = vmssh.analyze_ssh_debug_output(pd_trace, resolved_cfg={"user": "ubuntu"}, target="web1")
        self.assertEqual([i.code for i in issues], ["PERMISSION_DENIED"])
        self.assertIn("vmssh copy-id web1", issues[0].suggestion)

        # 6. ProxyJump failure
        pj_trace = "channel 0: open failed: connect failed: Connection refused\nstdio forwarding failed\n"
        issues = vmssh.analyze_ssh_debug_output(pj_trace, resolved_cfg={"proxyjump": "bastion"}, target="internal-db")
        self.assertIn("PROXY_JUMP_FAILED", [i.code for i in issues])
        self.assertIn("bastion", issues[0].suggestion)

        # 7. Immediate reset (fail2ban)
        rst_trace = "kex_exchange_identification: read: Connection reset by peer\n"
        issues = vmssh.analyze_ssh_debug_output(rst_trace, target="vps")
        self.assertIn("CONNECTION_RESET", [i.code for i in issues])

    def test_tailscale_helpers_and_oneliners(self):
        cmd = vmssh.build_tailscale_up_cmd(
            "/usr/bin/tailscale",
            authkey="tskey-auth-secret",
            hostname="dev-box",
            enable_ssh=True,
            qr=True,
            reauth=True,
            reset=True,
        )
        self.assertEqual(cmd[0:2], ["/usr/bin/tailscale", "up"])
        self.assertIn("--authkey=tskey-auth-secret", cmd)
        self.assertIn("--hostname=dev-box", cmd)
        self.assertIn("--qr", cmd)
        self.assertIn("--force-reauth", cmd)
        self.assertIn("--reset", cmd)
        if not vmssh.IS_WINDOWS:
            self.assertIn("--ssh", cmd)

        # Linux one-liner decodes to hardened install + daemon wait + --reset fallback
        lin = vmssh.build_tailscale_oneliner(is_windows=False, hostname="lab1", qr=True)
        self.assertTrue(lin.startswith("echo '") and lin.endswith("' | base64 -d | bash"))
        b64_lin = lin.split("'")[1]
        decoded_lin = base64.b64decode(b64_lin).decode("utf-8")
        self.assertIn("curl -fsSL https://tailscale.com/install.sh | sh", decoded_lin)
        self.assertIn("wget -qO- https://tailscale.com/install.sh | sh", decoded_lin)
        self.assertIn("tailscale up --reset", decoded_lin)
        self.assertIn("--hostname=lab1", decoded_lin)
        self.assertIn("--qr", decoded_lin)
        self.assertIn("VMSSH_TAILSCALE_CONNECT", decoded_lin)

        # Windows one-liner decodes to hardened PowerShell installer + service start + --reset fallback
        win = vmssh.build_tailscale_oneliner(is_windows=True, hostname="win-lab")
        self.assertIn("-EncodedCommand ", win)
        b64_win = win.split("-EncodedCommand ", 1)[1]
        decoded_win = base64.b64decode(b64_win).decode("utf-16le")
        self.assertIn("Find-TailscaleExe", decoded_win)
        self.assertIn("Start-Service -Name Tailscale", decoded_win)
        self.assertIn("--reset", decoded_win)
        self.assertIn("--hostname=win-lab", decoded_win)
        self.assertIn("VMSSH_TAILSCALE_CONNECT", decoded_win)

    def test_agent_helpers_scoping_toml_and_formatting(self):
        hosts = [
            vmssh.HostEntry(alias="ub22", hostname="192.168.50.10", source="vmware", tags=["lab"]),
            vmssh.HostEntry(alias="dev1", hostname="192.168.50.20", source="managed", tags=["lab", "dev"]),
            vmssh.HostEntry(alias="prod-db", hostname="10.0.0.50", source="config", tags=["prod"]),
        ]
        # Allowlist by source, tag, exact alias, and combined
        self.assertEqual([h.alias for h in vmssh.filter_hosts_for_agent(hosts, "source:vmware")], ["ub22"])
        self.assertEqual([h.alias for h in vmssh.filter_hosts_for_agent(hosts, "@lab")], ["ub22", "dev1"])
        self.assertEqual([h.alias for h in vmssh.filter_hosts_for_agent(hosts, "source:vmware,prod-db")], ["ub22", "prod-db"])
        self.assertEqual(len(vmssh.filter_hosts_for_agent(hosts, "all")), 3)

        # Output truncation
        clipped, was_trunc = vmssh._truncate_text("abcdefghij", 4)
        self.assertTrue(was_trunc)
        self.assertIn("abcd", clipped)
        self.assertIn("truncated 6 bytes", clipped)
        same, was_trunc2 = vmssh._truncate_text("abc", 10)
        self.assertFalse(was_trunc2)
        self.assertEqual(same, "abc")

        # TOML upsert & remove preserves other sections
        orig_toml = 'model = "gpt-5"\n\n[mcp_servers.other]\ncommand = "other-bin"\nargs = []\n'
        updated = vmssh._upsert_toml_mcp_server(orig_toml, "vmssh", "/usr/bin/python3", ["/p/vmssh.py", "mcp"])
        self.assertIn("[mcp_servers.other]", updated)
        self.assertIn("[mcp_servers.vmssh]", updated)
        self.assertIn('command = "/usr/bin/python3"', updated)
        # Idempotent replace
        updated2 = vmssh._upsert_toml_mcp_server(updated, "vmssh", "/usr/bin/python3", ["/p/vmssh.py", "mcp", "--readonly"])
        self.assertEqual(updated2.count("[mcp_servers.vmssh]"), 1)
        self.assertIn("--readonly", updated2)
        # Clean remove
        cleaned, removed = vmssh._remove_toml_mcp_server(updated2, "vmssh")
        self.assertTrue(removed)
        self.assertNotIn("[mcp_servers.vmssh]", cleaned)
        self.assertIn("[mcp_servers.other]", cleaned)

        # Remote exec command formatting (Linux & Windows)
        lin_cmd = vmssh._format_remote_exec_command("echo hi", is_windows=False, cwd="/tmp/a b", env={"FOO": "bar baz"})
        self.assertIn("DEBIAN_FRONTEND=noninteractive", lin_cmd)
        self.assertIn("FOO=", lin_cmd)
        self.assertIn("/tmp/a b", lin_cmd)

        win_cmd = vmssh._format_remote_exec_command("Get-Location", is_windows=True, cwd="C:\\Work", env={"APP_ENV": "test"})
        self.assertIn("-EncodedCommand ", win_cmd)
        b64_ps = win_cmd.split("-EncodedCommand ", 1)[1]
        dec_ps = base64.b64decode(b64_ps).decode("utf-16le")
        self.assertIn("$env:APP_ENV='test'", dec_ps)
        self.assertIn("Set-Location -LiteralPath 'C:\\Work'", dec_ps)
        self.assertIn("Get-Location", dec_ps)

        # Sandbox init scripts (Docker & Multipass)
        dk_script = vmssh._build_docker_sandbox_init_script("ssh-ed25519 AAAATEST user@host", workspace="/workspace")
        self.assertIn("authorized_keys", dk_script)
        self.assertIn("/usr/sbin/sshd -D -e", dk_script)
        mp_yaml = vmssh._build_multipass_cloud_init("ssh-ed25519 AAAATEST user@host", workspace="/workspace")
        self.assertIn("#cloud-config", mp_yaml)
        self.assertIn("ssh-ed25519 AAAATEST user@host", mp_yaml)
        self.assertIn("ripgrep", mp_yaml)

    def test_known_hosts_conflict_detector(self):
        with tempfile.TemporaryDirectory() as td:
            kh = Path(td) / "known_hosts"
            kh.write_text(
                "10.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyOne\n"
                "10.0.0.2 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyTwo\n"
                "10.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyDifferent\n",
                encoding="utf-8",
            )
            conflicts = vmssh.find_known_hosts_conflicts(kh)
            self.assertEqual(len(conflicts), 1)
            self.assertEqual(conflicts[0]["host"], "10.0.0.1")
            self.assertEqual(conflicts[0]["first_line"], 1)
            self.assertEqual(conflicts[0]["conflict_line"], 3)

    def test_probe_ssh_endpoint_live_banner(self):
        # Spin up a tiny local TCP server that sends an SSH banner
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _serve():
            try:
                conn, _ = srv.accept()
                conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 TestServer\r\n")
                conn.close()
            except OSError:
                pass
            finally:
                srv.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()

        ok, lat, banner, err = vmssh.probe_ssh_endpoint("127.0.0.1", port, timeout=2.0, grab_banner=True)
        t.join(timeout=2.0)
        self.assertTrue(ok)
        self.assertIsNotNone(lat)
        self.assertEqual(banner, "SSH-2.0-OpenSSH_9.6p1 TestServer")
        self.assertEqual(err, "")

    def test_resolve_target_hosts_groups(self):
        hosts = [
            vmssh.HostEntry(alias="web1", hostname="10.0.0.1", source="managed", tags=["prod", "web"]),
            vmssh.HostEntry(alias="web2", hostname="10.0.0.2", source="config", tags=["prod", "web"]),
            vmssh.HostEntry(alias="db1", hostname="10.0.0.3", source="managed", tags=["prod", "db"]),
            vmssh.HostEntry(alias="lab1", hostname="192.168.1.5", source="vmware", tags=["lab"]),
        ]
        self.assertEqual([h.alias for h in vmssh.resolve_target_hosts(hosts, "@web")], ["web1", "web2"])
        self.assertEqual([h.alias for h in vmssh.resolve_target_hosts(hosts, "tag:prod")], ["web1", "web2", "db1"])
        self.assertEqual([h.alias for h in vmssh.resolve_target_hosts(hosts, "source:vmware")], ["lab1"])
        self.assertEqual([h.alias for h in vmssh.resolve_target_hosts(hosts, "web1,root@10.9.9.9")], ["web1", "root@10.9.9.9"])


class TestVmsshEndToEnd(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.home = self.root / "home"
        self.cfg_dir = self.root / "cfg"
        self.vms_dir = self.root / "vms" / "Ubuntu Server"
        (self.home / ".ssh").mkdir(parents=True)
        self.cfg_dir.mkdir(parents=True)
        self.vms_dir.mkdir(parents=True)

        # Pre-existing ~/.ssh/config to confirm recursive parsing, backup & safe prepend
        (self.home / ".ssh" / "config").write_text(
            "# Legacy existing box\n"
            "# vmssh:tags=infra\n"
            "Host existing-box\n"
            "    HostName 10.0.0.1\n"
            "    User ops\n",
            encoding="utf-8",
        )
        if platform.system() != "Windows":
            os.chmod(self.home / ".ssh", 0o700)
            os.chmod(self.home / ".ssh" / "config", 0o600)

        self.ub_vmx = self.vms_dir / "ubuntu.vmx"
        self.ub_vmx.write_text(
            'displayName = "Ubuntu 22.04 Server"\nguestOS = "ubuntu-64"\n'
            'ethernet0.generatedAddress = "00:0c:29:aa:bb:01"\n',
            encoding="utf-8",
        )
        self.mint_vmx = self.vms_dir / "mint.vmx"
        self.mint_vmx.write_text(
            'displayName = "Linux Mint 22"\nguestOS = "debian12-64"\n'
            'ethernet0.generatedAddress = "00:0c:29:aa:bb:02"\n',
            encoding="utf-8",
        )
        self.win_vmx = self.vms_dir / "win11.vmx"
        self.win_vmx.write_text(
            'displayName = "Windows 11 Lab"\nguestOS = "windows11-64"\n'
            'ethernet0.address = "00:0c:29:aa:bb:03"\n',
            encoding="utf-8",
        )

        self.dhcp = self.root / "dhcp.leases"
        self.dhcp.write_text(
            "lease 192.168.50.10 {\n    hardware ethernet 00:0c:29:aa:bb:02;\n}\n"
            "lease 192.168.50.22 {\n    hardware ethernet 00:0c:29:aa:bb:02;\n}\n",
            encoding="utf-8",
        )
        self.arp = self.root / "arp.txt"
        self.arp.write_text(
            "? (192.168.50.33) at 0:c:29:aa:bb:3 on bridge100 ifscope [ethernet]\n",
            encoding="utf-8",
        )

        if platform.system() == "Windows":
            self.mock_vmrun = self.root / "mock-vmrun.cmd"
            self.mock_vmrun.write_text(
                "@echo off\r\n"
                "if \"%1\"==\"-T\" (shift & shift)\r\n"
                "if \"%1\"==\"list\" (\r\n"
                "  echo Total running VMs: 3\r\n"
                f"  echo {self.ub_vmx}\r\n"
                f"  echo {self.mint_vmx}\r\n"
                f"  echo {self.win_vmx}\r\n"
                "  exit /b 0\r\n"
                ")\r\n"
                "if \"%1\"==\"getGuestIPAddress\" (\r\n"
                "  echo %2 | findstr /i \"ubuntu.vmx\" >nul\r\n"
                "  if not errorlevel 1 (echo 192.168.50.11 & exit /b 0)\r\n"
                "  exit /b 1\r\n"
                ")\r\n",
                encoding="utf-8",
            )
        else:
            self.mock_vmrun = self.root / "mock-vmrun.sh"
            self.mock_vmrun.write_text(
                "#!/usr/bin/env bash\n"
                "while [[ $# -gt 0 ]]; do case \"$1\" in -T) shift 2 ;; *) break ;; esac; done\n"
                "case \"${1:-}\" in\n"
                "  list)\n"
                "    echo 'Total running VMs: 3'\n"
                f"    echo '{self.ub_vmx}'\n"
                f"    echo '{self.mint_vmx}'\n"
                f"    echo '{self.win_vmx}'\n"
                "    ;;\n"
                "  getGuestIPAddress)\n"
                "    if [[ \"${2:-}\" == *\"ubuntu.vmx\" ]]; then echo '192.168.50.11'; else exit 1; fi\n"
                "    ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            self.mock_vmrun.chmod(self.mock_vmrun.stat().st_mode | stat.S_IEXEC)

        self.env = os.environ.copy()
        self.env.update({
            "VMSSH_HOME": str(self.home),
            "VMSSH_CONFIG_DIR": str(self.cfg_dir),
            "VMSSH_VMRUN": str(self.mock_vmrun),
            "VMSSH_DHCP_LEASES": str(self.dhcp),
            "VMSSH_ARP_FILE": str(self.arp),
            "VMSSH_PROVIDERS": "vmware",
        })

    def tearDown(self):
        self.td.cleanup()

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "vmssh.py"), *args],
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_full_vmware_and_config_workflow(self):
        # 1. init
        res = self._run("init", "--user", "sysadmin")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.home / ".ssh" / "vmssh_ed25519").is_file())
        self.assertTrue((self.home / ".ssh" / "vmssh_ed25519.pub").is_file())

        # 2. ls --json verifies unified ~/.ssh/config + vmrun + DHCP + ARP resolution
        ls_res = self._run("ls", "--no-probe", "--json")
        self.assertEqual(ls_res.returncode, 0, ls_res.stderr)
        vms = {v["alias"]: v for v in json.loads(ls_res.stdout)}
        self.assertIn("existing-box", vms)
        self.assertEqual(vms["existing-box"]["source"], "config")
        self.assertEqual(vms["existing-box"]["tags"], ["infra"])
        self.assertEqual(vms["ubuntu-22-04-server"]["ip"], "192.168.50.11")
        self.assertEqual(vms["ubuntu-22-04-server"]["ip_source"], "vmrun")
        self.assertEqual(vms["linux-mint-22"]["ip"], "192.168.50.22")
        self.assertEqual(vms["linux-mint-22"]["ip_source"], "dhcp")
        self.assertEqual(vms["windows-11-lab"]["ip"], "192.168.50.33")
        self.assertEqual(vms["windows-11-lab"]["ip_source"], "arp")
        self.assertTrue(vms["windows-11-lab"]["is_windows"])

        # 3. alias pinning + ~/.ssh/config backup & include
        al_res = self._run("alias", "Ubuntu 22.04 Server", "ub22", "--user", "ubuntu", "--port", "2222")
        self.assertEqual(al_res.returncode, 0, al_res.stderr)

        ssh_cfg = (self.home / ".ssh" / "config").read_text(encoding="utf-8")
        self.assertIn("Include config.d/*.conf", ssh_cfg)
        self.assertIn("Host existing-box", ssh_cfg)
        self.assertTrue(list((self.home / ".ssh").glob("config.vmssh.bak.*")))

        managed = (self.home / ".ssh" / "config.d" / "vmssh.conf").read_text(encoding="utf-8")
        self.assertIn("Host ub22 ubuntu-22-04-server", managed)
        self.assertIn("HostName 192.168.50.11", managed)
        self.assertIn("User ubuntu", managed)
        self.assertIn("Port 2222", managed)
        if platform.system() != "Windows":
            self.assertIn("ControlPath /tmp/vmssh-%C", managed)

        # 3b. vmssh forget removes custom-port [ip]:port from BOTH known_hosts_vmssh & known_hosts
        kh = self.home / ".ssh" / "known_hosts_vmssh"
        kh.write_text(
            "[192.168.50.11]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey1\n"
            "192.168.50.22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey2\n",
            encoding="utf-8",
        )
        kh_sys = self.home / ".ssh" / "known_hosts"
        kh_sys.write_text(
            "[192.168.50.11]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey1\n"
            "10.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeepMe\n",
            encoding="utf-8",
        )
        fg_res = self._run("forget", "ub22")
        self.assertEqual(fg_res.returncode, 0, fg_res.stderr)
        self.assertNotIn("[192.168.50.11]:2222", kh.read_text(encoding="utf-8"))
        self.assertIn("192.168.50.22", kh.read_text(encoding="utf-8"))
        self.assertNotIn("[192.168.50.11]:2222", kh_sys.read_text(encoding="utf-8"))
        self.assertIn("10.0.0.1", kh_sys.read_text(encoding="utf-8"))

        # 4. bootstrap oneliner (Linux & Windows)
        lin_one = self._run("bootstrap", "ub22", "--mode", "oneliner")
        self.assertEqual(lin_one.returncode, 0, lin_one.stderr)
        self.assertIn("base64 -d | bash", lin_one.stdout)

        win_one = self._run("bootstrap", "windows-11-lab", "--mode", "oneliner")
        self.assertEqual(win_one.returncode, 0, win_one.stderr)
        self.assertIn("powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand", win_one.stdout)

    def test_host_crud_tagging_and_defaults(self):
        # Add a managed host with ProxyJump, tags, IdentitiesOnly, legacy compat, and LocalForward
        r_add = self._run(
            "add", "prod-db", "admin@10.20.30.40:2222",
            "-J", "existing-box",
            "-t", "prod,db",
            "-d", "Primary Postgres",
            "--identities-only",
            "--legacy",
            "-L", "15432:5432",
        )
        self.assertEqual(r_add.returncode, 0, r_add.stderr)

        hosts_conf = (self.home / ".ssh" / "config.d" / "vmssh-hosts.conf").read_text(encoding="utf-8")
        self.assertIn("Host prod-db", hosts_conf)
        self.assertIn("HostName 10.20.30.40", hosts_conf)
        self.assertIn("User admin", hosts_conf)
        self.assertIn("Port 2222", hosts_conf)
        self.assertIn("ProxyJump existing-box", hosts_conf)
        self.assertIn("IdentitiesOnly yes", hosts_conf)
        self.assertIn("HostKeyAlgorithms +ssh-rsa", hosts_conf)
        self.assertIn("LocalForward 127.0.0.1:15432 127.0.0.1:5432", hosts_conf)

        # Tag an existing hand-written ~/.ssh/config host
        r_tag = self._run("tag", "existing-box", "prod", "bastion")
        self.assertEqual(r_tag.returncode, 0, r_tag.stderr)

        # Filter by --tag prod returns both existing-box and prod-db
        r_ls = self._run("ls", "--no-probe", "--tag", "prod", "--json")
        self.assertEqual(r_ls.returncode, 0, r_ls.stderr)
        aliases = {h["alias"] for h in json.loads(r_ls.stdout)}
        self.assertEqual(aliases, {"existing-box", "prod-db"})

        # Remove tag
        r_untag = self._run("tag", "existing-box", "prod", "--rm")
        self.assertEqual(r_untag.returncode, 0, r_untag.stderr)
        r_ls2 = self._run("ls", "--no-probe", "--tag", "prod", "--json")
        self.assertEqual({h["alias"] for h in json.loads(r_ls2.stdout)}, {"prod-db"})

        # Remove managed host
        r_rm = self._run("rm", "prod-db")
        self.assertEqual(r_rm.returncode, 0, r_rm.stderr)
        self.assertNotIn("Host prod-db", (self.home / ".ssh" / "config.d" / "vmssh-hosts.conf").read_text(encoding="utf-8"))

        # Install resilient global defaults
        r_def = self._run("fix", "--defaults")
        self.assertEqual(r_def.returncode, 0, r_def.stderr)
        def_conf = (self.home / ".ssh" / "config.d" / "zz-vmssh-defaults.conf").read_text(encoding="utf-8")
        self.assertIn("ServerAliveInterval 30", def_conf)
        self.assertIn("AddKeysToAgent yes", def_conf)

    def test_key_gen_audit_and_local_fix(self):
        # Generate a key via `vmssh key gen`
        r_gen = self._run("key", "gen", "test_ed25519", "-C", "ci@test")
        self.assertEqual(r_gen.returncode, 0, r_gen.stderr)
        priv = self.home / ".ssh" / "test_ed25519"
        pub = self.home / ".ssh" / "test_ed25519.pub"
        self.assertTrue(priv.is_file())
        self.assertTrue(pub.is_file())

        # Remove .pub and break permissions (POSIX), then verify `vmssh fix` catches and `--fix` repairs both!
        pub.unlink()
        if platform.system() != "Windows":
            os.chmod(priv, 0o644)
            os.chmod(self.home / ".ssh" / "config", 0o666)

        r_check = self._run("fix", "--json")
        data = json.loads(r_check.stdout)
        codes = {i["code"] for i in data["issues"]}
        self.assertIn("MISSING_PUB_test_ed25519", codes)
        if platform.system() != "Windows":
            self.assertIn("KEY_PERMS_test_ed25519", codes)
            self.assertIn("CFG_PERMS_config", codes)

        r_repair = self._run("fix", "--fix")
        self.assertEqual(r_repair.returncode, 0, r_repair.stderr)
        self.assertTrue(pub.is_file(), "Missing .pub should be regenerated by --fix")
        if platform.system() != "Windows":
            self.assertEqual(stat.S_IMODE(priv.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((self.home / ".ssh" / "config").stat().st_mode), 0o600)

        # `vmssh key ls` succeeds and displays the key
        r_kls = self._run("key", "ls")
        self.assertEqual(r_kls.returncode, 0, r_kls.stderr)
        self.assertIn("test_ed25519", r_kls.stdout)

    def test_tunnel_port_conflict_detection(self):
        # Bind an ephemeral local TCP port so `vmssh tunnel` must refuse to collide
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        busy_port = srv.getsockname()[1]
        try:
            r_tun = self._run("tunnel", "existing-box", f"{busy_port}:5432")
            self.assertNotEqual(r_tun.returncode, 0)
            self.assertIn("already in use", r_tun.stderr)
        finally:
            srv.close()

        # `vmssh tunnel ls` works cleanly when empty
        r_tls = self._run("tunnel", "ls")
        self.assertEqual(r_tls.returncode, 0, r_tls.stderr)

    def test_downloads_vmx_discovery_and_subcommand_alias_warning(self):
        # Place a VM inside Downloads (nested) — should be found by discover_inventory_vmx
        vm_dir = self.home / "Downloads" / "LabVMs" / "Ubuntu22"
        vm_dir.mkdir(parents=True)
        lab_vmx = vm_dir / "Ubuntu22_Lab.vmx"
        lab_vmx.write_text(
            'displayName = "Ubuntu22_Lab"\nguestOS = "ubuntu-64"\n',
            encoding="utf-8",
        )

        # Verify `vmssh add cp ...` warns about subcommand collision instead of suggesting `vmssh cp`
        r_col = self._run("add", "cp", "root@10.0.0.5")
        self.assertEqual(r_col.returncode, 0, r_col.stderr)
        self.assertIn("vmssh ssh cp", r_col.stdout + r_col.stderr)

        # Verify `discover_inventory_vmx` finds the nested Downloads VM
        orig_home = os.environ.get("VMSSH_HOME")
        os.environ["VMSSH_HOME"] = str(self.home)
        try:
            found = [str(p) for p in vmssh.discover_inventory_vmx({})]
            self.assertTrue(any("Ubuntu22_Lab.vmx" in p for p in found), f"Not found in {found}")
        finally:
            if orig_home is None:
                os.environ.pop("VMSSH_HOME", None)
            else:
                os.environ["VMSSH_HOME"] = orig_home

    def test_tailscale_command_workflow(self):
        # Create a stateful mock tailscale CLI to test NeedsLogin -> --reset auto-recovery -> Running + peer sync
        state_file = self.root / "ts_state.txt"
        state_file.write_text("NeedsLogin", encoding="utf-8")
        up_log = self.root / "ts_up_calls.txt"

        if platform.system() == "Windows":
            mock_ts = self.root / "mock-tailscale.cmd"
            mock_py = self.root / "mock_tailscale.py"
            mock_ts.write_text(f'@echo off\r\n"{sys.executable}" "{mock_py}" %*\r\n', encoding="utf-8")
        else:
            mock_ts = self.root / "mock-tailscale"
            mock_py = mock_ts

        mock_py.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"state_file = Path({str(state_file)!r})\n"
            f"up_log = Path({str(up_log)!r})\n"
            "args = sys.argv[1:]\n"
            "state = state_file.read_text(encoding='utf-8').strip()\n"
            "if args[:2] == ['status', '--json']:\n"
            "    if state == 'NeedsLogin':\n"
            "        print(json.dumps({'BackendState': 'NeedsLogin', 'AuthURL': 'https://login.tailscale.com/a/test123', 'Self': {'HostName': 'my-laptop', 'TailscaleIPs': []}, 'Peer': {}}))\n"
            "        sys.exit(1)\n"
            "    print(json.dumps({\n"
            "        'BackendState': 'Running',\n"
            "        'CurrentTailnet': {'Name': 'example.ts.net'},\n"
            "        'Self': {'HostName': 'my-laptop', 'DNSName': 'my-laptop.example.ts.net.', 'TailscaleIPs': ['100.64.1.10']},\n"
            "        'Peer': {'p1': {'Online': True, 'HostName': 'lab-vm', 'DNSName': 'lab-vm.example.ts.net.', 'TailscaleIPs': ['100.64.1.42'], 'OS': 'linux'}},\n"
            "    }))\n"
            "    sys.exit(0)\n"
            "if args and args[0] == 'up':\n"
            "    with up_log.open('a', encoding='utf-8') as f:\n"
            "        f.write(' '.join(args) + '\\n')\n"
            "    if '--reset' not in args:\n"
            "        print('Error: changing settings via tailscale up requires mentioning all non-default flags. Re-run with --reset')\n"
            "        sys.exit(1)\n"
            "    state_file.write_text('Running', encoding='utf-8')\n"
            "    print('Success.')\n"
            "    sys.exit(0)\n"
            "if args and args[0] in ('down', 'logout'):\n"
            "    state_file.write_text('NeedsLogin', encoding='utf-8')\n"
            "    sys.exit(0)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        if platform.system() != "Windows":
            mock_ts.chmod(mock_ts.stat().st_mode | stat.S_IEXEC)

        orig_ts = self.env.get("VMSSH_TAILSCALE_BIN")
        self.env["VMSSH_TAILSCALE_BIN"] = str(mock_ts)
        try:
            # 1. `vmssh tailscale status` reports NeedsLogin cleanly (even though CLI exited 1)
            r_st1 = self._run("tailscale", "status")
            self.assertNotEqual(r_st1.returncode, 0)
            self.assertIn("NeedsLogin", r_st1.stdout)
            self.assertIn("https://login.tailscale.com/a/test123", r_st1.stdout)

            # 2. `vmssh ts` auto-recovers from non-default flags via `--reset`, connects, and syncs peer `lab-vm`
            r_setup = self._run("ts")
            self.assertEqual(r_setup.returncode, 0, r_setup.stderr + "\n" + r_setup.stdout)
            self.assertIn("100.64.1.10", r_setup.stdout)
            self.assertIn("Synced 1 online Tailscale peer", r_setup.stdout)
            calls = up_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(calls), 2, f"Expected initial up + --reset retry, got: {calls}")
            self.assertIn("--reset", calls[1])

            # Verify peer was written to ~/.ssh/config.d/vmssh.conf
            vmssh_conf = (self.home / ".ssh" / "config.d" / "vmssh.conf").read_text(encoding="utf-8")
            self.assertIn("Host lab-vm", vmssh_conf)
            self.assertIn("HostName 100.64.1.42", vmssh_conf)

            # 3. `vmssh tailscale status` now exits 0 and shows Running + IPv4
            r_st2 = self._run("tailscale", "status")
            self.assertEqual(r_st2.returncode, 0, r_st2.stderr)
            self.assertIn("Running", r_st2.stdout)
            self.assertIn("100.64.1.10", r_st2.stdout)

            # 4. Running `vmssh tailscale` again is idempotent (does not re-run `tailscale up`)
            r_again = self._run("tailscale")
            self.assertEqual(r_again.returncode, 0, r_again.stderr)
            self.assertIn("Already logged in", r_again.stdout)
            self.assertEqual(len(up_log.read_text(encoding="utf-8").splitlines()), 2)

            # 5. `vmssh tailscale oneliner --linux` and `--windows` work standalone
            r_ol_lin = self._run("tailscale", "oneliner", "--linux")
            self.assertEqual(r_ol_lin.returncode, 0, r_ol_lin.stderr)
            self.assertIn("base64 -d | bash", r_ol_lin.stdout)

            r_ol_win = self._run("tailscale", "oneliner", "--windows")
            self.assertEqual(r_ol_win.returncode, 0, r_ol_win.stderr)
            self.assertIn("EncodedCommand", r_ol_win.stdout)
        finally:
            if orig_ts is None:
                self.env.pop("VMSSH_TAILSCALE_BIN", None)
            else:
                self.env["VMSSH_TAILSCALE_BIN"] = orig_ts

    def test_agent_setup_status_prompt_skill_and_uninstall(self):
        # Add two hosts with distinct tags
        self.assertEqual(self._run("add", "lab-ub", "ubuntu@192.168.50.10", "-t", "lab").returncode, 0)
        self.assertEqual(self._run("add", "prod-api", "deploy@10.0.0.50", "-t", "prod").returncode, 0)

        # Pre-seed an existing Cursor MCP server to ensure setup merges cleanly without clobbering
        cursor_cfg = self.home / ".cursor" / "mcp.json"
        cursor_cfg.parent.mkdir(parents=True, exist_ok=True)
        cursor_cfg.write_text(json.dumps({"mcpServers": {"existing": {"command": "foo", "args": []}}}), encoding="utf-8")

        # 1. Setup Cursor with host allowlist scoping + portable skill
        r_cur = self._run("agent", "setup", "cursor", "--hosts", "@lab")
        self.assertEqual(r_cur.returncode, 0, r_cur.stderr + "\n" + r_cur.stdout)
        cur_data = json.loads(cursor_cfg.read_text(encoding="utf-8"))
        self.assertIn("existing", cur_data["mcpServers"])
        self.assertIn("vmssh", cur_data["mcpServers"])
        self.assertIn("--hosts", cur_data["mcpServers"]["vmssh"]["args"])
        self.assertIn("@lab", cur_data["mcpServers"]["vmssh"]["args"])

        # Skill installed cleanly and matches repo skills/vmssh/SKILL.md
        skill_file = self.home / ".agents" / "skills" / "vmssh" / "SKILL.md"
        self.assertTrue(skill_file.is_file())
        repo_skill = (REPO_ROOT / "skills" / "vmssh" / "SKILL.md").read_text(encoding="utf-8")
        self.assertEqual(skill_file.read_text(encoding="utf-8").strip(), repo_skill.strip())

        # 2. Setup Codex (TOML) in readonly mode while preserving existing TOML settings
        codex_cfg = self.home / ".codex" / "config.toml"
        codex_cfg.parent.mkdir(parents=True, exist_ok=True)
        codex_cfg.write_text('approval_policy = "on-request"\n', encoding="utf-8")
        r_cdx = self._run("agent", "setup", "codex", "--readonly", "--no-skill")
        self.assertEqual(r_cdx.returncode, 0, r_cdx.stderr)
        cdx_txt = codex_cfg.read_text(encoding="utf-8")
        self.assertIn('approval_policy = "on-request"', cdx_txt)
        self.assertIn("[mcp_servers.vmssh]", cdx_txt)
        self.assertIn("--readonly", cdx_txt)

        # 3. Setup Claude Code (JSON with type: stdio)
        r_cc = self._run("agent", "setup", "claude-code", "--no-skill")
        self.assertEqual(r_cc.returncode, 0, r_cc.stderr)
        cc_data = json.loads((self.home / ".claude.json").read_text(encoding="utf-8"))
        self.assertEqual(cc_data["mcpServers"]["vmssh"]["type"], "stdio")

        # 4. Print mode works without writing
        r_pr = self._run("agent", "setup", "print", "--hosts", "source:vmware")
        self.assertEqual(r_pr.returncode, 0, r_pr.stderr)
        self.assertIn("claude mcp add vmssh", r_pr.stdout)
        self.assertIn("[mcp_servers.vmssh]", r_pr.stdout)

        # 5. Status JSON reports configured clients, skill, and scope
        r_st = self._run("agent", "status", "--json")
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        st = json.loads(r_st.stdout)
        self.assertTrue(st["skill_installed"])
        self.assertEqual(st["allowed_hosts_scope"], "@lab")
        configured_ids = {c["client"] for c in st["clients"] if c["configured"]}
        self.assertTrue({"cursor", "codex", "claude-code"}.issubset(configured_ids))

        # 6. Prompt generator works for MCP and CLI modes
        r_p1 = self._run("agent", "prompt", "lab-ub", "--no-copy", "--task", "Check sshd")
        self.assertEqual(r_p1.returncode, 0, r_p1.stderr)
        self.assertIn("lab-ub", r_p1.stdout)
        self.assertIn("vm_inspect", r_p1.stdout)
        self.assertIn("Check sshd", r_p1.stdout)

        r_p2 = self._run("agent", "prompt", "lab-ub", "--cli", "--no-copy")
        self.assertEqual(r_p2.returncode, 0, r_p2.stderr)
        self.assertIn("vmssh inspect lab-ub --json", r_p2.stdout)

        # 7. Uninstall removes vmssh cleanly without removing other entries
        self.assertEqual(self._run("agent", "uninstall", "cursor").returncode, 0)
        cur_after = json.loads(cursor_cfg.read_text(encoding="utf-8"))
        self.assertIn("existing", cur_after["mcpServers"])
        self.assertNotIn("vmssh", cur_after["mcpServers"])

        self.assertEqual(self._run("agent", "uninstall", "codex", "--remove-skill").returncode, 0)
        self.assertNotIn("[mcp_servers.vmssh]", codex_cfg.read_text(encoding="utf-8"))
        self.assertFalse(skill_file.exists())

    def test_mcp_server_protocol_scoping_readonly_and_audit(self):
        self.assertEqual(self._run("add", "lab-ub", "ubuntu@192.168.50.10", "-t", "lab").returncode, 0)
        self.assertEqual(self._run("add", "prod-api", "deploy@10.0.0.50", "-t", "prod").returncode, 0)

        # 1. Spawn real `vmssh mcp --hosts @lab` subprocess and speak newline-delimited JSON-RPC 2.0
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "test"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "vm_list", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "vm_inspect", "arguments": {"host": "prod-api"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "vm_exec", "arguments": {"host": "root@10.0.0.50", "command": "id"}}},
            {"jsonrpc": "2.0", "id": 7, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 8, "method": "resources/read", "params": {"uri": "vmssh://hosts"}},
            {"jsonrpc": "2.0", "id": 9, "method": "prompts/get", "params": {"name": "work-in-vm", "arguments": {"host": "lab-ub", "task": "Inspect logs"}}},
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "vmssh.py"), "mcp", "--hosts", "@lab"],
            input=stdin_payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self.env,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resp_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        # 9 requests with id (notification must produce NO response)
        self.assertEqual(len(resp_lines), 9, f"Expected 9 JSON-RPC replies, got {len(resp_lines)}: {resp_lines}")
        by_id = {json.loads(ln)["id"]: json.loads(ln) for ln in resp_lines}

        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "vmssh")
        self.assertEqual(by_id[1]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(by_id[2]["result"], {})
        tool_names = {t["name"] for t in by_id[3]["result"]["tools"]}
        self.assertTrue({"vm_list", "vm_inspect", "vm_wait_ready", "vm_exec", "vm_read_file", "vm_edit_file", "vm_sync_dir", "vm_bg_start", "vm_power"}.issubset(tool_names))
        self.assertEqual(len(tool_names), 22)

        # vm_list respects @lab allowlist (prod-api is hidden)
        list_payload = json.loads(by_id[4]["result"]["content"][0]["text"])
        listed_aliases = [h["alias"] for h in list_payload["hosts"]]
        self.assertIn("lab-ub", listed_aliases)
        self.assertNotIn("prod-api", listed_aliases)

        # Calling a non-allowed host OR ad-hoc user@ip is rejected by allowlist
        self.assertTrue(by_id[5]["result"]["isError"])
        self.assertIn("allowlist", by_id[5]["result"]["content"][0]["text"].lower())
        self.assertTrue(by_id[6]["result"]["isError"])
        self.assertIn("allowlist", by_id[6]["result"]["content"][0]["text"].lower())

        # Resources and prompts work
        res_uris = {r["uri"] for r in by_id[7]["result"]["resources"]}
        self.assertEqual(res_uris, {"vmssh://hosts", "vmssh://guide"})
        res_hosts = json.loads(by_id[8]["result"]["contents"][0]["text"])
        self.assertEqual([h["alias"] for h in res_hosts], ["lab-ub"])
        self.assertIn("Inspect logs", by_id[9]["result"]["messages"][0]["content"]["text"])

        # 2. Verify audit log captured the tool calls
        r_aud = self._run("agent", "audit", "--json")
        self.assertEqual(r_aud.returncode, 0, r_aud.stderr)
        aud = json.loads(r_aud.stdout)
        self.assertGreaterEqual(len(aud["entries"]), 3)
        self.assertEqual(self._run("agent", "audit", "--clear").returncode, 0)

        # 3. Verify --readonly hides mutating tools and blocks direct vm_exec calls
        ro_reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "vm_exec", "arguments": {"host": "lab-ub", "command": "whoami"}}},
        ]
        proc_ro = subprocess.run(
            [sys.executable, str(REPO_ROOT / "vmssh.py"), "mcp", "--readonly", "--no-audit"],
            input="\n".join(json.dumps(r) for r in ro_reqs) + "\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self.env,
            timeout=20,
        )
        self.assertEqual(proc_ro.returncode, 0, proc_ro.stderr)
        ro_by_id = {json.loads(ln)["id"]: json.loads(ln) for ln in proc_ro.stdout.splitlines() if ln.strip()}
        ro_tools = {t["name"] for t in ro_by_id[1]["result"]["tools"]}
        self.assertIn("vm_read_file", ro_tools)
        self.assertNotIn("vm_exec", ro_tools)
        self.assertNotIn("vm_write_file", ro_tools)
        self.assertTrue(ro_by_id[2]["result"]["isError"])
        self.assertIn("read-only", ro_by_id[2]["result"]["content"][0]["text"].lower())

        # 4. Verify Content-Length framing support in VmsshMCPServer
        body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
        framed_in = io.BytesIO(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
        framed_out = io.BytesIO()
        srv = vmssh.VmsshMCPServer(cfg={}, enable_audit=False)
        srv.serve_stdio(in_stream=framed_in, out_stream=framed_out)
        raw_out = framed_out.getvalue()
        self.assertTrue(raw_out.startswith(b"Content-Length:"))
        _, _, payload_bytes = raw_out.partition(b"\r\n\r\n")
        self.assertEqual(json.loads(payload_bytes.decode("utf-8"))["id"], 99)

    def test_agent_vm_primitives_with_mock_ssh(self):
        if platform.system() == "Windows":
            self.skipTest("POSIX mock ssh shell test runs on macOS/Linux")

        # Create a mock `ssh` binary that runs the final remote command locally in a sandbox dir
        fake_bin = self.root / "fake_bin"
        fake_bin.mkdir(parents=True, exist_ok=True)
        sandbox = self.root / "vm_sandbox"
        sandbox.mkdir(parents=True, exist_ok=True)
        mock_ssh = fake_bin / "ssh"
        mock_ssh.write_text(
            f"#!{sys.executable}\n"
            "import os, subprocess, sys\n"
            f"os.chdir({str(sandbox)!r})\n"
            "args = sys.argv[1:]\n"
            "# Skip ssh flags (-o val, -F val, -l val, -p val, -i val, etc.) and host token\n"
            "i = 0\n"
            "takes_val = {'-o', '-F', '-l', '-p', '-i', '-J', '-L', '-R', '-D', '-S', '-W'}\n"
            "pos = []\n"
            "while i < len(args):\n"
            "    a = args[i]\n"
            "    if a in takes_val:\n"
            "        i += 2\n"
            "    elif a.startswith('-'):\n"
            "        i += 1\n"
            "    else:\n"
            "        pos.append(a)\n"
            "        i += 1\n"
            "if len(pos) < 2:\n"
            "    sys.exit(0)\n"
            "remote_cmd = ' '.join(pos[1:])\n"
            "res = subprocess.run(['sh', '-c', remote_cmd])\n"
            "sys.exit(res.returncode)\n",
            encoding="utf-8",
        )
        mock_ssh.chmod(mock_ssh.stat().st_mode | stat.S_IEXEC)

        test_env = dict(self.env)
        test_env["PATH"] = f"{fake_bin}{os.pathsep}{test_env.get('PATH', '')}"
        test_env["VMSSH_NO_MUX"] = "1"

        def _run_mock(*args, input_text=None):
            return subprocess.run(
                [sys.executable, str(REPO_ROOT / "vmssh.py"), *args],
                input=input_text,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=test_env,
                timeout=30,
            )

        self.assertEqual(_run_mock("add", "mockvm", "dev@127.0.0.1").returncode, 0)

        # 1. `vmssh inspect mockvm --json`
        r_ins = _run_mock("inspect", "mockvm", "--json")
        self.assertEqual(r_ins.returncode, 0, r_ins.stderr)
        ins = json.loads(r_ins.stdout)
        self.assertTrue(ins["ok"])
        self.assertEqual(ins["host"], "mockvm")
        self.assertTrue(bool(ins["os"]))
        self.assertTrue(bool(ins["user"]))

        # 2. `vmssh exec --json --cwd --env` & `--raw`
        sub_dir = sandbox / "sub"
        sub_dir.mkdir()
        r_ex = _run_mock("exec", "mockvm", "--json", "--cwd", str(sub_dir), "--env", "GREET=hello world", "--", 'printf "%s|%s" "$GREET" "$(basename "$(pwd)")"')
        self.assertEqual(r_ex.returncode, 0, r_ex.stderr)
        ex = json.loads(r_ex.stdout)
        self.assertTrue(ex["ok"])
        self.assertEqual(ex["stdout"], "hello world|sub")

        r_raw = _run_mock("exec", "mockvm", "--raw", "--", "echo raw-ok")
        self.assertEqual(r_raw.returncode, 0)
        self.assertEqual(r_raw.stdout.strip(), "raw-ok")

        # 3. `vmssh write` -> `vmssh read` -> `vmssh edit` (including ambiguity guard & unified diff)
        target_file = sandbox / "app" / "config.ini"
        content = "line1=alpha\nport=8080\ndebug=true\nport=8080\n"
        r_wr = _run_mock("write", f"mockvm:{target_file}", "--content", content, "--json")
        self.assertEqual(r_wr.returncode, 0, r_wr.stderr)
        self.assertTrue(json.loads(r_wr.stdout)["ok"])
        self.assertEqual(target_file.read_text(encoding="utf-8"), content)

        r_rd = _run_mock("read", f"mockvm:{target_file}", "--start", "2", "--end", "3", "--json")
        self.assertEqual(r_rd.returncode, 0, r_rd.stderr)
        rd = json.loads(r_rd.stdout)
        self.assertEqual(rd["total_lines"], 4)
        self.assertEqual(rd["content"].strip(), "port=8080\ndebug=true")

        # Ambiguous edit without --all fails safely
        r_ed_amb = _run_mock("edit", f"mockvm:{target_file}", "--find", "port=8080", "--replace", "port=9090", "--json")
        self.assertNotEqual(r_ed_amb.returncode, 0)
        self.assertIn("matched 2 times", json.loads(r_ed_amb.stdout)["error"])

        # Unique edit succeeds, creates .bak, and returns unified diff
        r_ed_ok = _run_mock("edit", f"mockvm:{target_file}", "--find", "debug=true", "--replace", "debug=false", "--json")
        self.assertEqual(r_ed_ok.returncode, 0, r_ed_ok.stderr)
        ed = json.loads(r_ed_ok.stdout)
        self.assertTrue(ed["ok"])
        self.assertEqual(ed["replacements"], 1)
        self.assertIn("-debug=true", ed["diff"])
        self.assertIn("+debug=false", ed["diff"])
        self.assertTrue(Path(f"{target_file}.bak").is_file())

        # 4. Background job start -> status -> logs -> stop
        r_bg1 = _run_mock("bg", "start", "mockvm", "--job", "tjob1", "--json", "--", "echo bg-hello && sleep 2")
        self.assertEqual(r_bg1.returncode, 0, r_bg1.stderr)
        bg1 = json.loads(r_bg1.stdout)
        self.assertTrue(bg1["ok"])
        self.assertEqual(bg1["job_id"], "tjob1")

        r_bg2 = _run_mock("bg", "status", "mockvm", "--job", "tjob1", "--json")
        self.assertEqual(r_bg2.returncode, 0, r_bg2.stderr)
        bg2 = json.loads(r_bg2.stdout)
        self.assertTrue(bg2["ok"])
        self.assertIn("bg-hello", bg2["log_tail"])

        r_bg3 = _run_mock("bg", "stop", "mockvm", "--job", "tjob1", "--json")
        self.assertEqual(r_bg3.returncode, 0, r_bg3.stderr)
        self.assertTrue(json.loads(r_bg3.stdout)["stopped"])

        # 5. `vmssh agent prep` sets workspace, enables mux, tags @ai, and inspects VM
        ws_dir = sandbox / "ai_ws"
        r_prep = _run_mock("agent", "prep", "mockvm", "--workspace", str(ws_dir), "--tag", "ai", "--no-snapshot", "--json")
        self.assertEqual(r_prep.returncode, 0, r_prep.stderr)
        prep = json.loads(r_prep.stdout)
        self.assertTrue(prep["ok"])
        self.assertEqual(prep["workspace"], str(ws_dir))
        self.assertEqual(prep["tag"], "ai")
        self.assertTrue(ws_dir.is_dir())

        # `vmssh inspect` now reports the saved workspace
        r_ins2 = _run_mock("inspect", "mockvm", "--json")
        self.assertEqual(json.loads(r_ins2.stdout)["workspace"], str(ws_dir))

        # 6. `vmssh sync-dir` push & pull skips .git and node_modules automatically
        local_src = self.root / "local_proj"
        (local_src / "src").mkdir(parents=True)
        (local_src / "src" / "main.py").write_text("print('hi')\n", encoding="utf-8")
        (local_src / ".git").mkdir()
        (local_src / ".git" / "config").write_text("secret", encoding="utf-8")
        (local_src / "node_modules" / "pkg").mkdir(parents=True)
        (local_src / "node_modules" / "pkg" / "index.js").write_text("x", encoding="utf-8")

        remote_sync = sandbox / "synced_proj"
        r_sd_push = _run_mock("sync-dir", str(local_src), f"mockvm:{remote_sync}", "--json")
        self.assertEqual(r_sd_push.returncode, 0, r_sd_push.stderr)
        sd_push = json.loads(r_sd_push.stdout)
        self.assertTrue(sd_push["ok"])
        self.assertEqual(sd_push["files_synced"], 1)
        self.assertTrue((remote_sync / "src" / "main.py").is_file())
        self.assertFalse((remote_sync / ".git").exists())
        self.assertFalse((remote_sync / "node_modules").exists())

        local_pull = self.root / "pulled_proj"
        r_sd_pull = _run_mock("sync-dir", str(local_pull), f"mockvm:{remote_sync}", "--pull", "--json")
        self.assertEqual(r_sd_pull.returncode, 0, r_sd_pull.stderr)
        self.assertTrue((local_pull / "src" / "main.py").is_file())

        # 7. `vmssh sandbox ls --json` works cleanly when empty
        r_sbls = _run_mock("sandbox", "ls", "--json")
        self.assertEqual(r_sbls.returncode, 0, r_sbls.stderr)
        self.assertEqual(json.loads(r_sbls.stdout)["sandboxes"], [])

        # 8. `vmssh wait` verifies real SSH readiness using a live TCP listener on localhost
        tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_srv.bind(("127.0.0.1", 0))
        tcp_srv.listen(5)
        try:
            wait_port = tcp_srv.getsockname()[1]
            self.assertEqual(_run_mock("add", "waitvm", f"dev@127.0.0.1:{wait_port}").returncode, 0)
            r_wait = _run_mock("wait", "waitvm", "--timeout", "10", "--no-sync", "--json")
            self.assertEqual(r_wait.returncode, 0, r_wait.stderr)
            self.assertTrue(json.loads(r_wait.stdout)["ok"])
        finally:
            tcp_srv.close()


if __name__ == "__main__":
    unittest.main()
