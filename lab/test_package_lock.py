import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import lab
import refresh_packages


class PackageLockTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        (self.root / "lab").mkdir()

    def seed(self, **kwargs):
        for path in ("controller.pub", "host", "host.pub"):
            (self.root / path).write_text("unused")
        with mock.patch.object(lab, "identity", return_value=self.root), mock.patch.object(lab, "run"):
            lab.seed(self.root, "a" * 32, **kwargs)
        data = json.loads((self.root / "user-data").read_text().split("\n", 1)[1])
        return {item["path"]: item["content"] for item in data["write_files"]}

    def test_import_round_trips_the_full_inventory_without_discovery(self):
        inventory = lab.package_lock()
        report = self.root / "packages.txt"
        report.write_text("pve-manager: 9\n" + inventory)
        argv = ["refresh_packages.py", "--snapshot", lab.INPUTS["debian_snapshot"], "--from-inventory", str(report)]
        with mock.patch.object(lab, "ROOT", self.root), mock.patch.object(sys, "argv", argv), \
                mock.patch.object(refresh_packages, "discover") as discover:
            refresh_packages.main()
        discover.assert_not_called()
        self.assertEqual((self.root / "lab/packages.lock").read_text(), inventory)
        self.assertEqual(json.loads((self.root / "lab/inputs.json").read_text()), lab.INPUTS)

    def test_rejects_truncated_malformed_or_duplicate_package_records(self):
        inventory = lab.package_lock()
        for report in ("", "apt\t3.0\n", inventory + "bad\t*\n", inventory + inventory):
            with self.subTest(length=len(report)), mock.patch.object(lab, "ROOT", self.root), \
                    self.assertRaises(RuntimeError):
                refresh_packages.update(lab.INPUTS["debian_snapshot"], report)
        self.assertFalse((self.root / "lab/packages.lock").exists())

    def test_changed_lock_fails_before_using_cache_or_downloading(self):
        (self.root / "lab/packages.lock").write_text(lab.package_lock() + "unexpected\t1\n")
        for name in ("inputs.json", "bootstrap.sh"):
            shutil.copyfile(lab.ROOT / "lab" / name, self.root / "lab" / name)
        with mock.patch.object(lab, "ROOT", self.root), mock.patch.object(lab, "HOME", self.root), \
                mock.patch.object(lab, "download") as download, self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
            lab.build(60)
        download.assert_not_called()

    def test_only_discovery_seeds_can_request_new_versions(self):
        with mock.patch.object(lab, "package_lock") as read_lock:
            files = self.seed(refresh_snapshot="20260101T000000Z")
        read_lock.assert_not_called()
        self.assertIn("packages_sha256=refresh\n", files["/etc/pve-dev-lab-apt"])
        self.assertIn("snapshot=20260101T000000Z\n", files["/etc/pve-dev-lab-apt"])

    def test_both_bootstrap_stages_use_signed_sources_and_exact_versions(self):
        # Redirect guest paths into the temporary directory. Only the listed
        # file utilities are on PATH. No apt, network or service calls run.
        for name in ("bin", "etc/apt/apt.conf.d", "usr/share/keyrings", "var/log"):
            (self.root / name).mkdir(parents=True)
        checksum = "shasum" if sys.platform == "darwin" else "sha256sum"
        for command in ("mkdir", "rm", "grep", "awk", checksum, "cat", "touch", "diff"):
            (self.root / "bin" / command).symlink_to(shutil.which(command))
        with mock.patch.dict(lab.INPUTS, proxmox_key_sha256=hashlib.sha256(b"key").hexdigest()):
            files = self.seed()
        for path in ("pve-dev-lab-id", "pve-dev-lab-apt", "pve-dev-lab-packages.lock"):
            (self.root / "etc" / path).write_text(files["/etc/" + path])
        (self.root / "etc/hosts").touch()
        script = re.sub(r"/(etc|var|usr)/", r"\1/", files["/usr/local/sbin/pve-lab-bootstrap"])
        stubs = """
hostname() { echo pve-lab; }
uname() { echo test-pve; }
debconf-set-selections() { cat >/dev/null; }
curl() { printf key >"$key"; }
apt-get() { echo "$*" >>apt.calls; }
systemctl() { :; }
pveversion() { :; }
dpkg-query() { cat "$lock"; }
"""
        if checksum == "shasum":
            stubs += 'sha256sum() { shasum -a 256 "$@"; }\n'
        for _ in range(2):
            result = subprocess.run([shutil.which("bash"), "-c", stubs + script], cwd=self.root,
                                    env={"PATH": str(self.root / "bin")}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr + (self.root / "var/log/pve-lab-bootstrap.log").read_text())
        self.assertTrue((self.root / "var/lib/pve-dev-lab/ready").exists())
        versions = dict(row.split("\t") for row in lab.package_lock().splitlines())
        calls = (self.root / "apt.calls").read_text().splitlines()
        roots = ("proxmox-ve", "postfix", "open-iscsi", "chrony", "zfsutils-linux")
        self.assertEqual(calls, ["update", "install -y proxmox-default-kernel=" + versions["proxmox-default-kernel"],
                                 "install -y " + " ".join(f"{name}={versions[name]}" for name in roots)])
        apt = self.root / "etc/apt"
        pins = (apt / "pve-lab.pref").read_text().split("\n\n")
        self.assertEqual(pins.pop(), "Package: *\nPin: release *\nPin-Priority: -1\n")
        self.assertEqual(pins, [f"Package: {name}\nPin: version {version}\nPin-Priority: 1001"
                                for name, version in versions.items()])
        for line in (apt / "pve-lab.list").read_text().splitlines():
            self.assertIn("signed-by=", line)
            self.assertEqual("check-valid-until=no" in line, "mirror+file:" in line)
        for archive in ("debian", "debian-security"):
            mirrors = (apt / f"{archive}.mirrors").read_text().splitlines()
            self.assertEqual(len(mirrors), 2)
            for line in mirrors:
                self.assertIn(f"/archive/{archive}/{lab.INPUTS['debian_snapshot']}/", line)
