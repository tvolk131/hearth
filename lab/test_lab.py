import hashlib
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

import lab


class LabSafetyTests(unittest.TestCase):
    def test_managed_and_overnight_commands_select_distinct_qualifications(self):
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(lab, "HOME", pathlib.Path(temporary)), \
                mock.patch.object(lab.signal, "signal"), mock.patch.dict(os.environ), \
                mock.patch("control_suite.run") as execute:
            for command in ("control-test", "guest-test", "managed-test"):
                with mock.patch.object(sys, "argv", ["lab.py", command, "--linux-bin-dir", "bins",
                                                     "--accel", "kvm", "--timeout", "1800"]):
                    lab.main()
                execute.assert_called_once_with(lab, 1800, pathlib.Path("bins"),
                                                bootable=command != "control-test",
                                                managed=command == "managed-test")
                execute.reset_mock()

    def test_checksum_failure_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = pathlib.Path(temporary) / "image.qcow2"
            image.write_bytes(b"not the pinned image")
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                lab.verify_image(image)

    def test_atomic_state_is_replaced_without_a_partial_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / "state.json"
            lab.atomic_json(path, {"state": "intent"})
            lab.atomic_json(path, {"state": "verified"})
            self.assertEqual(path.read_text(), '{\n  "state": "verified"\n}\n')
            self.assertFalse(path.with_suffix(".tmp").exists())

    def test_space_floor_refuses_to_start(self):
        with mock.patch.object(lab.shutil, "disk_usage") as usage:
            usage.return_value.free = lab.MIN_FREE - 1
            with self.assertRaisesRegex(RuntimeError, "safety floor"):
                lab.space()

    def test_invalid_port_never_reaches_ssh(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            lab.atomic_json(directory / "endpoint.json", {"port": 22})
            with self.assertRaisesRegex(RuntimeError, "loopback port"):
                lab.ssh_arguments(directory)

    def test_host_cloud_init_is_disabled_before_guest_seed_volumes_exist(self):
        directory = pathlib.Path("disposable-run")
        with mock.patch.object(lab, "ssh") as execute:
            lab.disable_host_cloud_init(directory)
            execute.assert_called_once_with(directory, "install -m 0644 /dev/null /etc/cloud/cloud-init.disabled",
                                            capture_output=True, text=True, timeout=45)
            execute.return_value.check_returncode.assert_called_once_with()

    def test_failure_to_disable_host_cloud_init_aborts_setup(self):
        with mock.patch.object(lab, "ssh") as execute:
            execute.return_value.check_returncode.side_effect = RuntimeError("cannot disable cloud-init")
            with self.assertRaisesRegex(RuntimeError, "cannot disable cloud-init"):
                lab.disable_host_cloud_init(pathlib.Path("disposable-run"))

    def test_pinned_input_is_a_versioned_https_image(self):
        self.assertTrue(lab.INPUTS["debian_url"].startswith("https://cloud.debian.org/"))
        self.assertNotIn("/latest/", lab.INPUTS["debian_url"])
        self.assertEqual(len(bytes.fromhex(lab.INPUTS["debian_sha512"])), hashlib.sha512().digest_size)

    def test_kernel_panic_fails_without_waiting_for_ssh(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            (directory / "serial.log").write_text("booting\nKernel panic - not syncing: Fatal exception\n")
            process = mock.Mock()
            process.poll.return_value = None
            with mock.patch.object(lab, "space"), mock.patch.object(lab, "ssh") as execute:
                with self.assertRaisesRegex(RuntimeError, "no automatic reset or retry"):
                    lab.ready(directory, process, 60)
                execute.assert_not_called()

    def test_exited_qemu_fails_with_its_diagnostic_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            (directory / "qemu.log").write_text("emulator exited")
            process = mock.Mock()
            process.poll.return_value = 1
            with self.assertRaisesRegex(RuntimeError, "QEMU exited: emulator exited"):
                lab.check_boot_health(directory, process)

    def test_readonly_boot_query_timeout_is_retried_without_reboot_or_mutation(self):
        response = mock.Mock(returncode=0, stdout='{"version":"test"}')
        expired = lab.subprocess.TimeoutExpired("read-only readiness", 45)
        with mock.patch.object(lab, "space"), mock.patch.object(lab, "check_boot_health"), \
                mock.patch.object(lab.time, "sleep"), mock.patch.object(lab, "qmp") as monitor, \
                mock.patch.object(lab, "ssh", side_effect=[expired, response]) as execute:
            self.assertEqual(lab.ready(pathlib.Path("disposable-run"), mock.Mock(), 60), {"version": "test"})
            self.assertEqual(execute.call_count, 2)
            self.assertEqual(execute.call_args_list[0], execute.call_args_list[1])
            self.assertIn("pvesh get /version", execute.call_args.args[1])
            monitor.assert_not_called()

    def test_boot_uses_device_serials_and_cleans_up_after_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            (directory / "host.pub").write_text("ssh-ed25519 disposable-test-key")
            with mock.patch.object(lab, "space"), mock.patch.object(lab, "identity", return_value=directory), \
                    mock.patch.dict(os.environ, {"PVE_LAB_ACCEL": "tcg"}), \
                    mock.patch.object(lab.socket, "socket") as sockets, \
                    mock.patch.object(lab.subprocess, "Popen") as popen, \
                    mock.patch.object(lab, "qmp") as monitor:
                sockets.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 23456)
                popen.return_value.poll.return_value = None
                with self.assertRaisesRegex(RuntimeError, "test interruption"):
                    with lab.boot(directory, "a" * 32, data_disks=True):
                        raise RuntimeError("test interruption")
                command = popen.call_args.args[0]
                self.assertIn("virtio-blk-pci,drive=data-a,serial=lab-data-a", command)
                self.assertIn("virtio-blk-pci,drive=rootdisk,bootindex=1", command)
                self.assertIn("tcg,thread=single", command)
                self.assertTrue(any("hostfwd=tcp:127.0.0.1:23456-:22" in argument for argument in command))
                self.assertFalse(any("format=qcow2,if=virtio,serial=" in argument for argument in command))
                monitor.assert_called_once_with(directory, "system_powerdown")
                popen.return_value.wait.assert_called_once_with(timeout=90)

    def test_controller_forwarding_is_explicit_and_loopback_udp_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            (directory / "host.pub").write_text("ssh-ed25519 disposable-test-key")
            with mock.patch.object(lab, "space"), mock.patch.object(lab, "identity", return_value=directory), \
                    mock.patch.dict(os.environ, {"PVE_LAB_ACCEL": "tcg"}), \
                    mock.patch.object(lab.socket, "socket") as sockets, \
                    mock.patch.object(lab.subprocess, "Popen") as popen, \
                    mock.patch.object(lab, "qmp"):
                sockets.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 23456)
                popen.return_value.poll.return_value = None
                with lab.boot(directory, "a" * 32, data_disks=True, control_port=True):
                    command = popen.call_args.args[0]
                    network = command[command.index("-netdev") + 1]
                    self.assertIn("hostfwd=udp:127.0.0.1:23456-:7777", network)
                    self.assertEqual(json.loads((directory / "endpoint.json").read_text())["control_udp_port"], 23456)
                    self.assertNotIn("hostfwd=udp:0.0.0.0", network)
                    self.assertIn("tcg,thread=multi", command)
                    self.assertFalse(any("/dev/disk" in argument for argument in command))

    def test_boot_uses_kvm_with_host_cpu_and_records_it(self):
        emulation = {"accelerator": "kvm", "cpu": "host", "threading": None, "reason": "/dev/kvm is usable"}
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            (directory / "host.pub").write_text("ssh-ed25519 disposable-test-key")
            with mock.patch.object(lab, "space"), mock.patch.object(lab, "identity", return_value=directory), \
                    mock.patch.object(lab, "choose_emulation", return_value=emulation), \
                    mock.patch.object(lab.socket, "socket") as sockets, \
                    mock.patch.object(lab.subprocess, "Popen") as popen, \
                    mock.patch.object(lab, "qmp"), contextlib.redirect_stdout(io.StringIO()):
                sockets.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 23456)
                popen.return_value.poll.return_value = None
                with lab.boot(directory, "a" * 32):
                    command = popen.call_args.args[0]
                    self.assertEqual(command[command.index("-accel") + 1], "kvm")
                    self.assertEqual(command[command.index("-cpu") + 1], "host")
                    self.assertFalse(any("tcg" in argument for argument in command))
                    self.assertEqual(json.loads((directory / "emulation.json").read_text()), emulation)


class AcceleratorTests(unittest.TestCase):
    def choose(self, wanted, usable, threading="single"):
        environment = {} if wanted is None else {"PVE_LAB_ACCEL": wanted}
        with mock.patch.dict(os.environ, environment), mock.patch.object(lab, "kvm_usable", return_value=usable) as probe:
            if wanted is None:
                os.environ.pop("PVE_LAB_ACCEL", None)
            return lab.choose_emulation(threading), probe

    def test_auto_prefers_usable_kvm_with_host_cpu(self):
        emulation, _ = self.choose(None, (True, "/dev/kvm is usable"))
        self.assertEqual(emulation, {"accelerator": "kvm", "cpu": "host", "threading": None, "reason": "/dev/kvm is usable"})

    def test_auto_falls_back_to_tcg_with_its_reason(self):
        emulation, _ = self.choose("auto", (False, "/dev/kvm does not exist"), "multi")
        self.assertEqual(emulation, {"accelerator": "tcg", "cpu": "max", "threading": "multi", "reason": "/dev/kvm does not exist"})

    def test_tcg_can_be_forced_without_probing_kvm(self):
        emulation, probe = self.choose("tcg", (True, "/dev/kvm is usable"))
        self.assertEqual((emulation["accelerator"], emulation["cpu"]), ("tcg", "max"))
        self.assertIn("forced", emulation["reason"])
        probe.assert_not_called()

    def test_required_kvm_never_falls_back(self):
        with self.assertRaisesRegex(RuntimeError, "PVE_LAB_ACCEL=kvm but /dev/kvm is not usable"):
            self.choose("kvm", (False, "/dev/kvm is not usable: Permission denied"))

    def test_unknown_accelerator_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "must be one of"):
            self.choose("hvf", (True, "/dev/kvm is usable"))

    def test_missing_device_is_not_usable(self):
        with mock.patch.object(lab.os, "open", side_effect=FileNotFoundError):
            self.assertEqual(lab.kvm_usable(), (False, "/dev/kvm does not exist"))

    def test_inaccessible_device_is_not_usable(self):
        with mock.patch.object(lab.os, "open", side_effect=PermissionError(13, "Permission denied")):
            self.assertEqual(lab.kvm_usable(), (False, "/dev/kvm is not usable: Permission denied"))


class SealTests(unittest.TestCase):
    def test_seed_carries_the_run_identity_for_the_sealed_boot_hook(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            for name, text in (("host", "PRIVATE"), ("host.pub", "ssh-ed25519 host"), ("controller.pub", "ssh-ed25519 controller")):
                (directory / name).write_text(text)
            with mock.patch.object(lab, "identity", return_value=directory), mock.patch.object(lab, "run") as execute:
                lab.seed(directory, "b" * 32)
            command = execute.call_args.args[0]
            self.assertIn("-graft-points", command)
            self.assertIn(f"lab-host-key={directory / 'host'}", command)
            self.assertIn(f"lab-host-key.pub={directory / 'host.pub'}", command)
            self.assertIn(f"lab-authorized-keys={directory / 'controller.pub'}", command)
            self.assertEqual(json.loads((directory / "meta-data").read_text())["instance-id"], "b" * 32)

    def test_seal_script_is_valid_bash_and_removes_keys(self):
        script = lab.ROOT / "lab/seal.sh"
        subprocess.run(["bash", "-n", str(script)], check=True)
        text = script.read_text()
        for required in ("shred --zero --remove", "/etc/ssh/ssh_host_*_key", "/var/lib/cloud/instances/*/user-data.txt*",
                         "touch /etc/cloud/cloud-init.disabled", "systemctl enable pve-lab-ssh-identity.service"):
            self.assertIn(required, text)

    def stamp(self, home, **changes):
        base = home / "base"
        base.mkdir()
        (base / "packages.txt").write_text("pve-manager/9\n" + lab.package_lock())
        (base / "root.qcow2").write_bytes(b"sealed")
        inputs = hashlib.sha256((lab.ROOT / "lab/inputs.json").read_bytes() + (lab.ROOT / "lab/bootstrap.sh").read_bytes()).hexdigest()
        info = {"schema": 1, "inputs_digest": inputs, "seal_sha256": lab.seal_digest(), "nonce": "c" * 32,
                "root_sha256": hashlib.sha256(b"sealed").hexdigest()}
        info.update(changes)
        for key, value in changes.items():
            if value is None:
                del info[key]
        (base / "build.json").write_text(json.dumps(info))

    def test_changed_seal_script_refuses_the_existing_base(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = pathlib.Path(temporary)
            self.stamp(home, seal_sha256="0" * 64)
            with mock.patch.object(lab, "HOME", home), mock.patch.object(lab, "download") as fetch:
                with self.assertRaisesRegex(RuntimeError, "seal script changed"):
                    lab.build(60)
                fetch.assert_not_called()

    def test_existing_base_reuse_restores_a_missing_backing_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = pathlib.Path(temporary)
            self.stamp(home)
            with mock.patch.object(lab, "HOME", home), mock.patch.object(lab, "download") as fetch, \
                    contextlib.redirect_stdout(io.StringIO()):
                lab.build(60)
            fetch.assert_called_once_with()

    def test_warm_build_rejects_missing_or_changed_evidence_and_swapped_disk(self):
        for name, replacement in (("packages.txt", None), ("packages.txt", "pve-manager/9\n"),
                                  ("packages.txt", "extra\t1\n" + lab.package_lock()), ("root.qcow2", "swapped")):
            with self.subTest(name=name, missing=replacement is None), tempfile.TemporaryDirectory() as temporary:
                home = pathlib.Path(temporary)
                self.stamp(home)
                path = home / "base" / name
                if replacement is None:
                    path.unlink()
                else:
                    path.write_text(replacement)
                with mock.patch.object(lab, "HOME", home), mock.patch.object(lab, "download") as fetch, \
                        self.assertRaisesRegex(RuntimeError, "inventory|disk"):
                    lab.build(60)
                fetch.assert_not_called()

    def test_fresh_build_rejects_drift_before_sealing_or_stamping(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = pathlib.Path(temporary)
            changed = lab.package_lock().replace("\t", "\t9", 1)
            with mock.patch.object(lab, "HOME", home), mock.patch.object(lab, "download"), \
                    mock.patch.object(lab, "run"), mock.patch.object(lab, "seed"), \
                    mock.patch.object(lab, "choose_emulation"), mock.patch.object(lab, "boot"), \
                    mock.patch.object(lab, "ready"), mock.patch.object(lab, "ssh") as remote:
                remote.return_value.stdout = "pve-manager/9\n" + changed
                with self.assertRaisesRegex(RuntimeError, "inventory"):
                    lab.build(60)
            remote.assert_called_once()
            self.assertIn("dpkg-query", remote.call_args.args[1])
            self.assertFalse((home / "base/build.json").exists())

    def test_unsealed_legacy_base_is_reused_with_a_warning(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = pathlib.Path(temporary)
            self.stamp(home, seal_sha256=None)
            output = io.StringIO()
            with mock.patch.object(lab, "HOME", home), mock.patch.object(lab, "download"), contextlib.redirect_stdout(output):
                lab.build(60)
            self.assertIn("never share or cache it", output.getvalue())

    def test_fresh_build_seals_before_shutdown_and_records_accelerator(self):
        emulation = {"accelerator": "kvm", "cpu": "host", "threading": None, "reason": "/dev/kvm is usable"}
        calls = []

        @contextlib.contextmanager
        def booted(directory, nonce, emulation=None):
            calls.append(("boot", emulation))
            process = mock.Mock(returncode=None)
            yield process
            calls.append("shutdown")
            (directory / "root.qcow2").write_bytes(b"sealed")
            process.returncode = 0

        def remote(directory, command, **options):
            calls.append(command)
            return mock.Mock(returncode=0, stdout="pve-manager/9\n" + lab.package_lock(), stderr="")

        with tempfile.TemporaryDirectory() as temporary:
            home = pathlib.Path(temporary)
            with mock.patch.object(lab, "HOME", home), mock.patch.object(lab, "download", return_value=home / "debian.qcow2"), \
                    mock.patch.object(lab, "run"), mock.patch.object(lab, "seed"), \
                    mock.patch.object(lab, "choose_emulation", return_value=emulation), \
                    mock.patch.object(lab, "boot", booted), mock.patch.object(lab, "ready", return_value={"version": "9"}), \
                    mock.patch.object(lab, "ssh", side_effect=remote), contextlib.redirect_stdout(io.StringIO()):
                lab.build(60)
            info = json.loads((home / "base/build.json").read_text())
        self.assertEqual(calls, [("boot", emulation), "pveversion --verbose; dpkg-query -W", "bash -s", "shutdown"])
        self.assertEqual(info["emulation"], emulation)
        self.assertEqual(info["seal_sha256"], lab.seal_digest())
        self.assertEqual(info["root_sha256"], hashlib.sha256(b"sealed").hexdigest())

if __name__ == "__main__":
    unittest.main()
