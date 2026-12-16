"""Offline tests for CI selection, nested KVM and release evidence."""
import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import check_evidence
import install_suite
import lab
import probe_kvm


class NestedKvmTests(unittest.TestCase):
    def guest(self, flags, device, responses):
        output = io.StringIO()
        with mock.patch.object(pathlib.Path, "read_text", return_value=flags), \
                mock.patch.object(pathlib.Path, "is_char_device", return_value=device), \
                mock.patch("os.open", return_value=8) as opened, mock.patch("os.close") as close, \
                mock.patch("fcntl.ioctl", side_effect=responses) as ioctl, contextlib.redirect_stdout(output):
            exec(probe_kvm.PROBE, {})
        return json.loads(output.getvalue()), opened, ioctl, close

    def test_real_vm_and_vcpu_creation_are_required_for_both_cpu_families(self):
        for flags in ("vmx", "svm"):
            result, _, ioctl, close = self.guest(flags, True, [12, 9, 10])
            self.assertIs(result["supported"], True)
            self.assertEqual(ioctl.call_args_list, [mock.call(8, 0xAE00), mock.call(8, 0xAE01, 0),
                                                   mock.call(9, 0xAE41, 0)])
            self.assertEqual(close.call_args_list, [mock.call(10), mock.call(9), mock.call(8)])

    def test_missing_features_are_distinct_from_errors(self):
        for flags, device in (("sse avx", True), ("vmx", False)):
            result, opened, _, _ = self.guest(flags, device, [])
            self.assertIs(result["supported"], False)
            opened.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "unsupported KVM API"):
            self.guest("svm", True, [11])
        with self.assertRaises(OSError):
            self.guest("vmx", True, [12, 9, OSError("failed to create vCPU")])

    def test_require_fails_with_evidence_and_transport_failure_discards_stale_result(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(lab, "HOME", pathlib.Path(tmp)), \
                mock.patch.dict(os.environ), mock.patch.object(sys, "argv", ["probe_kvm.py", "--require"]), \
                mock.patch.object(probe_kvm, "probe") as probe, contextlib.redirect_stdout(io.StringIO()):
            path = lab.HOME / "nested-kvm.json"
            probe.return_value = {"supported": False}
            with self.assertRaisesRegex(SystemExit, "unavailable"):
                probe_kvm.main()
            self.assertIs(json.loads(path.read_text())["supported"], False)
            probe.side_effect = subprocess.CalledProcessError(255, "ssh")
            with self.assertRaises(subprocess.CalledProcessError):
                probe_kvm.main()
            self.assertFalse(path.exists())


class InstallCommandTests(unittest.TestCase):
    def test_installer_only_accepts_two_distinct_archives_with_outer_kvm(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(lab, "HOME", pathlib.Path(tmp)), \
                mock.patch.dict(os.environ), mock.patch.object(lab.signal, "signal"), \
                mock.patch.object(install_suite, "run") as execute, contextlib.redirect_stderr(io.StringIO()):
            current, previous = (lab.HOME / name for name in ("current.tar.gz", "previous.tar.gz"))
            current.touch()
            previous.touch()
            archives = ["--archive", str(current), "--previous-archive", str(previous)]
            for args in (["install-test"], ["build", *archives], ["managed-test", "--maintenance-only"],
                         ["install-test", *archives, "--linux-bin-dir", "bin"],
                         ["install-test", *archives, "--accel", "tcg"],
                         ["install-test", *archives[:-1], str(current)]):
                with mock.patch.object(sys, "argv", ["lab.py", *args]), self.assertRaises(SystemExit):
                    lab.main()
            execute.assert_not_called()
            for flags in ([], ["--maintenance-only"]):
                with mock.patch.object(sys, "argv", ["lab.py", "install-test", *archives, *flags]):
                    lab.main()
                execute.assert_called_once_with(lab, 5400, current, previous, maintenance_only=bool(flags))
                self.assertEqual(os.environ["PVE_LAB_ACCEL"], "kvm")
                execute.reset_mock()


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = pathlib.Path(tmp.name)
        self.binaries = {"hearth": "a", "hearth-host": "b", "hearthd": "c"}
        self.current = mock.Mock(release_id="new", sha256="candidate", binaries=self.binaries)
        self.previous = mock.Mock(release_id="old", sha256="baseline")

    def put(self, name, **values):
        path = self.home / f"run-{name}-test/evidence/summary.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        row = json.loads(path.read_text()) if path.exists() else {
            "checks": ["test"], "complete": True, "production_contacted": False,
            "proxmox": "9", "emulation": {"accelerator": "kvm"}, "backend": "managed",
            "nested_guest_boot_verified": True, "artifacts_sha256": self.binaries,
        }
        lab.atomic_json(path, dict(row, **values))

    def prepare(self, nested):
        lab.atomic_json(self.home / "nested-kvm.json",
                        {"supported": nested, "outer": {"accelerator": "kvm"}, "proxmox": "9"})
        self.put("controller", backend="real-proxmox-iroh-controller")
        if nested:
            self.put("managed")
        self.put("install", suite="install", outer_accelerator="kvm", maintenance_only=not nested,
                 checks=["interrupted_upgrade_resumed_with_verified_backups",
                         "reviewed_offline_rollback_preserved_current_journals"],
                 archive_sha256="candidate", previous_archive_sha256="baseline",
                 managed_vm_lifecycle_verified=nested, nested_guest_boot_verified=nested)

    def verify(self):
        return check_evidence.verify(self.home, self.current, self.previous)

    def test_maintenance_only_never_qualifies_managed_guest_boot(self):
        self.prepare(False)
        self.assertIs(self.verify()["managed_guest_qualified"], False)
        self.put("install", managed_vm_lifecycle_verified=True)
        with self.assertRaises(RuntimeError):
            self.verify()

    def test_incomplete_wrong_scope_and_wrong_archive_are_rejected(self):
        self.prepare(True)
        self.assertIs(self.verify()["managed_guest_qualified"], True)
        for suite, changes in (("controller", {"artifacts_sha256": {}}), ("managed", {"complete": False}),
                               ("install", {"checks": ["uninterrupted_upgrade"]}),
                               ("install", {"checks": ["interrupted_upgrade_resumed_with_verified_backups"]}),
                               ("managed", {"nested_guest_boot_verified": False}),
                               ("install", {"archive_sha256": "wrong"}), ("install", {"maintenance_only": True})):
            with self.subTest(suite=suite, changes=changes):
                path = self.home / f"run-{suite}-test/evidence/summary.json"
                initial = path.read_bytes()
                self.put(suite, **changes)
                with self.assertRaises(RuntimeError):
                    self.verify()
                path.write_bytes(initial)
