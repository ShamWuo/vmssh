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

    def test_cyberpatriot_discovery_and_oneliner(self):
        # Place a CyberPatriot VM inside Downloads (nested) — should be found by discover_inventory_vmx
        cp_dir = self.home / "Downloads" / "CP17_Round2" / "Ubuntu22"
        cp_dir.mkdir(parents=True)
        cp_vmx = cp_dir / "Ubuntu22_CP17.vmx"
        cp_vmx.write_text(
            'displayName = "Ubuntu22_CP17"\nguestOS = "ubuntu-64"\n',
            encoding="utf-8",
        )

        # Verify `vmssh cpat --oneliner --linux` and `--windows` work standalone without a .vmx
        r_lin = self._run("cpat", "--oneliner", "--linux")
        self.assertEqual(r_lin.returncode, 0, r_lin.stderr)
        self.assertIn("base64 -d | bash", r_lin.stdout)
        self.assertIn("VMSSH_CONNECT", r_lin.stdout)

        r_win = self._run("cpat", "--oneliner", "--windows")
        self.assertEqual(r_win.returncode, 0, r_win.stderr)
        self.assertIn("EncodedCommand", r_win.stdout)

        # Verify `vmssh cpat --relay <ip>` generates Windows netsh portproxy + firewall command
        r_rel = self._run("cpat", "--relay", "192.168.26.139")
        self.assertEqual(r_rel.returncode, 0, r_rel.stderr)
        self.assertIn("netsh interface portproxy", r_rel.stdout)
        self.assertIn("192.168.26.139", r_rel.stdout)
        self.assertIn("VMSSH_RELAY", r_rel.stdout)

        # Verify `vmssh cpat --tailscale` generates SSH + Tailscale one-liners
        r_ts_lin = self._run("cpat", "--tailscale", "--linux")
        self.assertEqual(r_ts_lin.returncode, 0, r_ts_lin.stderr)
        self.assertIn("base64 -d | bash", r_ts_lin.stdout)
        self.assertIn("VMSSH_TAILSCALE_CONNECT", r_ts_lin.stdout)

        r_ts_win = self._run("cpat", "--tailscale", "--windows")
        self.assertEqual(r_ts_win.returncode, 0, r_ts_win.stderr)
        self.assertIn("EncodedCommand", r_ts_win.stdout)

        # Verify `vmssh add cp ...` warns about subcommand collision instead of suggesting `vmssh cp`
        r_col = self._run("add", "cp", "root@10.0.0.5")
        self.assertEqual(r_col.returncode, 0, r_col.stderr)
        self.assertIn("vmssh ssh cp", r_col.stdout + r_col.stderr)

        # Verify `discover_inventory_vmx` finds the nested Downloads CyberPatriot VM
        orig_home = os.environ.get("VMSSH_HOME")
        os.environ["VMSSH_HOME"] = str(self.home)
        try:
            found = [str(p) for p in vmssh.discover_inventory_vmx({})]
            self.assertTrue(any("Ubuntu22_CP17.vmx" in p for p in found), f"Not found in {found}")
        finally:
            if orig_home is None:
                os.environ.pop("VMSSH_HOME", None)
            else:
                os.environ["VMSSH_HOME"] = orig_home


if __name__ == "__main__":
    unittest.main()
