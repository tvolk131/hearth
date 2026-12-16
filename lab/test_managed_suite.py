"""No network, QEMU, KVM, privileged commands or external tools are used."""
import contextlib
import copy
import hashlib
import io
import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import control_suite
import guest_suite
import lab
import managed_suite as managed


NONCE = "a" * 32
IMAGE = "b" * 64
MACHINE = "c" * 64


class ManagedSafetyTests(unittest.TestCase):
    def test_unavailable_timeout_probes_never_mask_failure_or_publish_logs(self):
        remote = mock.Mock(side_effect=[subprocess.TimeoutExpired("private", 15),
                                        RuntimeError("private diagnostics")])
        with tempfile.TemporaryDirectory() as tmp:
            evidence = pathlib.Path(tmp)
            (evidence / "guest-serial.log").write_bytes(b"secret")
            result = managed.timeout_evidence(remote, NONCE, {"operation_id": "boot", "vm_id": 9201}, evidence)
        self.assertEqual(result, {"guest_serial_bytes": 6, "helper_job": "unknown", "proxmox_vm": "unknown"})
        for call in remote.call_args_list:
            self.assertIn(NONCE, call.args[0])
            self.assertEqual(call.kwargs["timeout"], 15)

    def test_scope_is_a_single_pinned_disposable_guest(self):
        config = managed.managed_config(NONCE, "111", "222", MACHINE, IMAGE)
        binding = config["binding"]
        self.assertIs(binding["admin_only_mutations"], False)
        self.assertEqual(binding["imported_vms"], [])
        scope = binding["scope"]
        self.assertEqual(scope["vm_ids"], [9201])
        self.assertEqual(scope["owners"], ["erin", "frank", "heidi"])
        self.assertEqual(scope["root_dataset"], f"labpool/pve-dev-managed-{NONCE}")
        self.assertEqual(scope["storage_prefix"], "managed-aaaaaaaa-")
        self.assertEqual(scope["node"], "pve-lab")
        self.assertEqual(scope["capacity_mib"], 8192)
        self.assertEqual(binding["guest_network"]["addresses"], {"9201": "10.77.0.11"})
        self.assertEqual(binding["guest_network"]["bridge"], "vmbr77")
        self.assertEqual(binding["images"][0]["default_user"], "dev")
        self.assertEqual(binding["images"][0]["min_disk_mib"], 4096)

    def test_invalid_pins_never_reach_remote_shell(self):
        remote = mock.Mock()
        for args in (("not-a-nonce", "1", IMAGE), (NONCE, "1;id", IMAGE),
                     (NONCE, "0", IMAGE), (NONCE, str(2**64), IMAGE), (NONCE, "1", "../bad")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                managed.prepare_namespace(remote, *args)
        remote.assert_not_called()
        for guid, machine in (("123;id", MACHINE), ("1", IMAGE + "x")):
            with self.assertRaises(ValueError):
                managed.managed_config(NONCE, "111", guid, machine, IMAGE)

    def test_existing_inventory_aborts_before_creating_namespace(self):
        remote = mock.Mock(return_value=mock.Mock(stdout='[{"vmid":9201}]'))
        with self.assertRaisesRegex(RuntimeError, "empty disposable"):
            managed.prepare_namespace(remote, NONCE, "111", IMAGE)
        self.assertEqual(remote.call_count, 1)

    def test_serial_collection_and_storage_are_mode_specific(self):
        script = guest_suite.serial_capture_script(9201, 600, managed=True)
        self.assertIn("/9201.serial0", script)
        for vm_id, mode in ((9001, True), (9201, False), (9202, True), ("9201", True), (True, True)):
            with self.subTest(vm_id=vm_id), self.assertRaises(ValueError):
                guest_suite.serial_capture_script(vm_id, 600, managed=mode)
            with self.assertRaises(ValueError):
                guest_suite.verify_storage(None, None, vm_id, IMAGE, managed_nonce=NONCE if mode else None)
        with self.assertRaises(ValueError):
            guest_suite.verify_storage(None, None, 9201, IMAGE, managed_nonce=NONCE + ";id")

    def test_no_tcg_fallback_or_shrink_in_managed_mode(self):
        fake = mock.Mock()
        fake.choose_emulation.return_value = {"accelerator": "tcg"}
        with self.assertRaisesRegex(RuntimeError, "nested virtualization"):
            control_suite.run(fake, 1, None, managed=True, bootable=True)
        with self.assertRaises(ValueError):
            control_suite.run(fake, 1, None, managed=True, bootable=True, shrink=True)
        fake.build.assert_not_called()


class FakeManagedLab(unittest.TestCase):
    """Drive the real runner and verify both the invoked commands and evidence."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = pathlib.Path(temp.name)
        home = root / ".lab"
        (home / "base").mkdir(parents=True)
        (home / "base/build.json").write_text(json.dumps({"nonce": "d" * 32, "seal_sha256": "sealed"}))
        (root / "lab").mkdir()
        for name in ("setup.py", "prepare_guest_image.py"):
            (root / "lab" / name).write_text(name)
        self.binaries = root / "bin"
        self.binaries.mkdir()
        for name in ("hearth-native", "hearthd", "hearth-host"):
            (self.binaries / name).write_text(name)
        self.fake = mock.Mock(ROOT=root, HOME=home, INPUTS=lab.INPUTS, atomic_json=lab.atomic_json)
        self.fake.seal_digest.return_value = "sealed"
        self.fake.choose_emulation.return_value = {"accelerator": "kvm", "cpu": "host"}
        self.fake.ready.return_value = {"version": "fixture"}
        self.fake.download.return_value = root / "debian.qcow2"
        self.fake.download.return_value.write_bytes(b"parent")
        self.fake.boot.side_effect = self.boot
        self.fake.run.side_effect = self.local
        self.fake.ssh.side_effect = self.remote
        self.fake.ssh_arguments.return_value = ["ssh", "root@127.0.0.1"]
        self.endpoints = dict(zip((*managed.OWNERS, "unknown"), (c * 64 for c in "1234")))
        self.devices = [{"endpoint_id": self.endpoints["erin"], "user_id": "erin", "revoked": False}]
        self.config = None
        self.state = None
        self.budget = 5120
        self.actions = []
        self.commands = []
        self.fault = None
        self.elapsed = 0

    @contextlib.contextmanager
    def boot(self, directory, nonce, **options):
        self.assertTrue(options["data_disks"] and options["control_port"])
        self.assertEqual(options["emulation"]["accelerator"], "kvm")
        self.nonce = nonce
        self.evidence = directory / "evidence"
        (directory / "endpoint.json").write_text('{"control_udp_port":5555}')
        process = mock.Mock(returncode=None)
        try:
            yield process
        finally:
            self.assertFalse(self.summary()["complete"])
            process.returncode = -15 if self.fault == "shutdown" else 0

    def summary(self):
        return json.loads((self.evidence / "summary.json").read_text())

    def local(self, argv, **options):
        if argv[1:3] == ["identity", "new"]:
            return mock.Mock(stdout=json.dumps({"endpoint_id": self.endpoints[pathlib.Path(argv[-1]).stem]}))
        if argv[0] == "ssh-keygen":
            pathlib.Path(argv[-1] + ".pub").write_text("ssh-ed25519 fixture")
        elif argv[0] == "qemu-img":
            self.assertTrue(argv[-1] == "12G" or argv[-1].endswith("/root.qcow2"))
        else:
            self.assertEqual(argv[1], "profile")
            self.assertIn("127.0.0.1:5555", argv)

    def remote(self, directory, command, **options):
        self.commands.append(command)
        output = ""
        root = f"labpool/pve-dev-managed-{self.nonce}"
        if command == "python3 -I -":
            compile(options["input"], "nested-kvm", "exec")
            output = {"supported": self.fault != "kvm"}
        elif command.startswith("zpool get"):
            output = "111"
        elif options.get("input") == "prepare_guest_image.py":
            output = {"schema": "pve-dev-lab-image/1", "recipe": "pve-dev-lab-boot-policy/2",
                      "default_user": "dev", "timeout_seconds": 600, "environment": self.nonce,
                      "parent_sha256": hashlib.sha256(b"parent").hexdigest(), "parent_image_unchanged": True,
                      "image_sha256": IMAGE, "path": f"/var/lib/pve-dev-images/{IMAGE}.qcow2"}
        elif command.startswith("pvesh get /cluster/resources"):
            output = []
        elif "zfs create" in command:
            for pin in ('"$(hostname)" = pve-lab', 'org.pve-dev:lab labpool', "/etc/pve-dev-lab-id",
                        'guid labpool)" = 111', "reservation=8192M", "quota=8192M",
                        f"org.pve-dev:managed={self.nonce} {root}"):
                self.assertIn(pin, command)
        elif command.startswith("zfs get -Hp -o value guid"):
            output = "222"
        elif command.startswith("sha256sum"):
            output = MACHINE + "  /etc/machine-id"
        elif command.endswith("cat >" + managed.CONFIG_PATH):
            self.assertIn("umask 077", command)
            self.config = json.loads(options["input"])
        elif command.endswith("pve-dev-host.service") and command.startswith("cat >"):
            self.assertIn("--managed-config " + managed.CONFIG_PATH, options["input"])
            self.assertIn("--controller-user pve-dev", options["input"])
            self.assertNotIn("--lab-config", options["input"])
        elif command.endswith("controller/server.json"):
            output = {"endpoint": {"id": "e" * 64}, "environment": self.nonce, "network": "direct"}
        elif "hearth-host provenance" in command:
            binding = {"environment": self.nonce, "backend": "managed", "pool_guid": "111",
                       "managed": copy.deepcopy(self.config["binding"])}
            if self.fault == "scope":
                binding["managed"]["scope"]["root_guid"] = "333"
            machines = {} if not self.state else {"9201": {"owner": "frank",
                        "state": "deleted" if self.state == "deleted" else "present"}}
            pending = {"boot": "running"} if self.fault == "stall" and self.elapsed else {}
            output = {"status": "verified", "binding": binding, "resources": {
                      "binding": binding, "unsettled_jobs": pending, "machines": machines}}
        elif command.endswith("qm status 9201"):
            output = "status: running\n"
        elif command.startswith("pvesh get /nodes/pve-lab/qemu/9201/config"):
            storage = f"managed-{self.nonce[:8]}-frank:vm-9201-"
            output = {"description": f"pve-dev-control:{self.nonce}:frank:9201", "cpu": "host",
                      "kvm": 1, "cores": 4 if self.fault == "cores" else 2,
                      "protection": 1, "net0": "virtio,bridge=vmbr77",
                      "ipconfig0": "ip=10.77.0.11/24,gw=10.77.0.1",
                      "scsi0": storage + "disk-0,size=4G", "ide2": storage + "cloudinit,media=cdrom"}
            if self.fault == "storage":
                output["scsi0"] = "foreign:vm-9201-disk-0"
        elif "org.pve-dev:image" in command:
            self.assertIn(f"{root}/control/frank/vm-9201-disk-0", command)
            output = ("quota\t5368709120\nreservation\t5368709120\nvolsize\t4294967296\n"
                      f"refreservation\t4294967296\norg.pve-dev:image\t{IMAGE}")
        elif command.startswith("zfs list"):
            output = "\n".join(["labpool", "labpool/people", root, root + "/control",
                                *(root + "/control/" + u for u in managed.OWNERS)])
            if self.fault == "orphan":
                output += "\n" + root + "/control/frank/vm-9201-cloudinit"
        elif command.startswith("pvesh get /storage"):
            output = [{"storage": f"managed-{self.nonce[:8]}-{u}", "pool": root + "/control/" + u}
                      for u in managed.OWNERS]
        elif "quota,reservation,org.pve-dev:owner" in command:
            reservation = 5368709120 if self.fault == "reservation" else 134217728
            output = (f"quota\t134217728\nreservation\t{reservation}\n"
                      f"org.pve-dev:owner\tpve-dev-control:{self.nonce}:frank")
        return subprocess.CompletedProcess(command, 0, output if isinstance(output, str) else json.dumps(output), "")

    def process(self, argv, **options):
        if argv[0] == "ssh":
            self.assertEqual(argv[-2], "dev@10.77.0.11")
            if argv[-1] == "true":
                self.assertTrue(argv[4].endswith("wrong-guest-ssh"))
                return subprocess.CompletedProcess(argv, 255, "", "Permission denied")
            return subprocess.CompletedProcess(argv, 0, '{"status":"done"}', "")
        self.assertEqual(argv[-1], "rpc")
        user = pathlib.Path(argv[2]).stem
        self.assertEqual(argv[argv.index("--expected-device-id") + 1], self.endpoints[user])
        self.assertEqual(argv[argv.index("--expected-environment") + 1], self.nonce)
        self.assertEqual(argv[argv.index("--expected-server-id") + 1], "e" * 64)
        request = json.loads(options["input"])
        result = self.rpc(user, request)
        if isinstance(result, str):
            return subprocess.CompletedProcess(argv, 1, json.dumps({"ok": False, "error": {"code": result}}), "")
        return subprocess.CompletedProcess(argv, 0, json.dumps({"ok": True, "result": result}), "")

    def rpc(self, user, request):
        action = request["action"]
        if not any(d["user_id"] == user and not d["revoked"] for d in self.devices):
            return "forbidden"
        if user != "erin" and action in ("list_devices", "enroll_device", "revoke_device", "host_inventory"):
            return "forbidden"
        if action == "enroll_device":
            self.devices.append({k: request[k] for k in ("user_id", "label", "endpoint_id")} | {"revoked": False})
        elif action == "list_devices":
            return self.devices
        elif action == "revoke_device":
            self.assertEqual(request["endpoint_id"], self.endpoints["frank"])
            self.devices[1]["revoked"] = True
        elif action == "list_image_catalog":
            return [{k: v for k, v in self.config["binding"]["images"][0].items() if k != "path"}]
        elif action == "list_vms":
            return []
        elif action == "get_operation":
            if user == "heidi":
                return "forbidden"
            if self.fault == "stall" and request["operation_id"] == "boot":
                self.elapsed = 61
                return {"status": "running", "step": "start", "error": "private",
                        "progress": {"completed_steps": 1, "total_steps": 2, "detail": "private"}}
            return {"status": "failed" if self.fault == "failed" else "verified", "step": "done"}
        elif action == "create_user":
            self.assertEqual(user, "erin")
        elif action == "create_vm":
            self.assertEqual(request["cores"], 2)
            if request["owner"] is not None:
                return "forbidden"
            self.assertEqual(user, "frank")
            if (not request["guest"] or request["guest"]["image_sha256"] != IMAGE
                    or request["disk_mib"] < 4096):
                return "invalid"
            if request["disk_mib"] > 4096:
                return "conflict"
            self.state = "stopped"
        elif action == "vm_action":
            self.assertEqual(request["vm_id"], 9201)
            self.actions.append((user, request["kind"]))
            if user == "heidi":
                return "forbidden"
            self.state = {"start": "running", "stop": "stopped", "shutdown": "stopped",
                          "delete": "deleted"}[request["kind"]]
        elif action == "update_user_policy":
            if self.state != "deleted":
                return "conflict"
            self.budget = request["policy"]["budget_mib"]
        elif action in ("budget", "dashboard"):
            active = self.state and self.state != "deleted"
            charge = 4305 if active else 0
            budget = {"budget_mib": self.budget, "allocated_mib": charge, "remaining_mib": self.budget - charge,
                      "memory_allocated_mib": 1024 if active else 0, "min_memory_allocated_mib": 512 if active else 0,
                      "cores_allocated": 2 if active else 0}
            if action == "budget":
                return budget
            identity = {"user_id": user, "ready": True, "role": "admin" if user == "erin" else "member",
                        **managed.GUEST_POLICY}
            view = {"identity": identity, "capabilities": ["member_vm_actions", "manage_devices"],
                    "environment": self.nonce, "backend": "managed", "vms": [], "users": [identity],
                    "operations": [], "budget": budget}
            if user == "erin" or self.fault == "devices":
                view["devices"] = self.devices
            if user == "frank" and self.state:
                view["vms"] = [{"vm_id": 9201, "owner": "frank", "state": self.state}]
            if active and (user == "frank" or self.fault == "leak"):
                view["guest_access"] = [{"vm_id": 9201, "username": "dev",
                                         "address": "10.77.0.12" if self.fault == "address" else "10.77.0.11"}]
            return view
        else:
            self.fail(f"unexpected RPC {action}")
        return {"operation_id": request.get("request_id"), "vm_id": 9201,
                "status": "queued", "step": "intent_committed"}

    def exercise(self):
        with mock.patch.object(subprocess, "run", side_effect=self.process), \
                mock.patch.object(subprocess, "Popen") as serial, \
                mock.patch.object(control_suite.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            serial.return_value.poll.return_value = None
            control_suite.run(self.fake, 60, self.binaries, bootable=True, managed=True)

    def test_full_managed_runner_uses_real_backend_flags_and_distinct_member_sessions(self):
        self.exercise()
        summary = self.summary()
        self.assertTrue(summary["complete"] and summary["nested_guest_boot_verified"])
        self.assertEqual(summary["backend"], "managed")
        self.assertEqual(summary["guest_vcpus"], 2)
        self.assertTrue(self.evidence.parent.name.startswith("run-managed-"))
        init = next(cmd for cmd in self.commands if "hearthd init" in cmd)
        self.assertIn("--backend managed --managed-config " + managed.CONFIG_PATH, init)
        self.assertIn("--network direct", init)
        self.assertNotIn("qm stop", "\n".join(self.commands))
        self.assertEqual(self.actions, [(user, kind) for user, kinds in (
            ("heidi", ("start", "shutdown", "stop", "delete")),
            ("frank", ("start", "shutdown", "start", "stop", "delete"))) for kind in kinds])
        self.assertEqual(self.budget, 128)
        self.assertTrue(self.devices[1]["revoked"])
        self.assertTrue((self.evidence / "managed-inventory.json").exists())

    def test_nested_kvm_required_before_pool_creation(self):
        self.fault = "kvm"
        with self.assertRaisesRegex(RuntimeError, "nested KVM"):
            self.exercise()
        self.assertFalse(any(c.startswith("python3 - ") for c in self.commands))
        self.assertFalse(self.summary()["complete"])

    def test_start_timeout_reports_last_read_and_never_reissues_start(self):
        self.fault = "stall"
        with mock.patch.object(control_suite.time, "monotonic", side_effect=lambda: self.elapsed), \
                self.assertRaisesRegex(TimeoutError, "did not reach verified"):
            self.exercise()
        summary = self.summary()
        self.assertFalse(summary["complete"])
        self.assertFalse(summary["nested_guest_boot_verified"])
        self.assertEqual(self.actions.count(("frank", "start")), 1)
        self.assertEqual(summary["operation_timeout"], {
            "operation_id": "boot", "status": "running", "step": "start",
            "completed_steps": 1, "total_steps": 2, "helper_job": "running",
            "proxmox_vm": "running", "guest_serial_bytes": 0})
        self.assertNotIn("intent_committed", summary["error"])
        self.assertNotIn("private", json.dumps(summary))

    def test_drift_leaks_or_failed_cleanup_never_publish_success(self):
        for fault, issue in (("scope", "settled managed binding"), ("devices", "visibility"),
                             ("address", "guest access differs"), ("leak", "leaked"),
                             ("failed", "operation failed"), ("orphan", "unexpected managed"),
                             ("storage", "pinned managed profile"), ("cores", "pinned managed profile"),
                             ("reservation", "reservation was not reclaimed"), ("shutdown", "outer shutdown")):
            with self.subTest(fault=fault):
                self.fault = fault
                self.state = None
                self.devices = self.devices[:1]
                self.budget = 5120
                with self.assertRaisesRegex(RuntimeError, issue):
                    self.exercise()
                self.assertFalse(self.summary()["complete"])
