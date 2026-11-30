import json
import os
import platform
import stat
import subprocess
import sys
import tempfile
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

        # Pre-existing ~/.ssh/config to confirm backup & safe prepend
        (self.home / ".ssh" / "config").write_text(
            "Host existing-box\n    HostName 10.0.0.1\n", encoding="utf-8"
        )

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

        # Cross-platform mock vmrun (batch file on Windows, bash script on POSIX)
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

    def test_full_workflow(self):
        # 1. init
        res = self._run("init", "--user", "sysadmin")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.home / ".ssh" / "vmssh_ed25519").is_file())
        self.assertTrue((self.home / ".ssh" / "vmssh_ed25519.pub").is_file())

        # 2. ls --json verifies vmrun + DHCP + ARP resolution
        ls_res = self._run("ls", "--no-probe", "--json")
        self.assertEqual(ls_res.returncode, 0, ls_res.stderr)
        vms = {v["alias"]: v for v in json.loads(ls_res.stdout)}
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

        # 3b. vmssh forget removes custom-port [ip]:port host key entries
        kh = self.home / ".ssh" / "known_hosts_vmssh"
        kh.write_text(
            "[192.168.50.11]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey1\n"
            "192.168.50.22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey2\n",
            encoding="utf-8",
        )
        fg_res = self._run("forget", "ub22")
        self.assertEqual(fg_res.returncode, 0, fg_res.stderr)
        kh_after = kh.read_text(encoding="utf-8")
        self.assertNotIn("[192.168.50.11]:2222", kh_after)
        self.assertIn("192.168.50.22", kh_after)

        # 4. bootstrap oneliner (Linux & Windows)
        lin_one = self._run("bootstrap", "ub22", "--mode", "oneliner")
        self.assertEqual(lin_one.returncode, 0, lin_one.stderr)
        self.assertIn("base64 -d | bash", lin_one.stdout)

        win_one = self._run("bootstrap", "windows-11-lab", "--mode", "oneliner")
        self.assertEqual(win_one.returncode, 0, win_one.stderr)
        self.assertIn("powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand", win_one.stdout)


if __name__ == "__main__":
    unittest.main()
