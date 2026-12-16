"""Offline fixtures only. No KVM, network, SSH, Proxmox or packaged code executes."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

import install_release as release
import install_suite as suite
import lab


BASE = "a" * 32
MACHINE = "b" * 64
IMAGE = "c" * 64
SERVER = "d" * 64
DEVICES = dict(zip(("erin", "frank", "heidi", "retired"), (ch * 64 for ch in "1234")))
FACTS = {"node": "pve-lab", "machine_id_sha256": MACHINE, "pve_version": "fixture",
         "pools": {"labpool": {"guid": "123", "health": "ONLINE"}},
         "vm_ids_in_use": [], "bridges_up": ["vmbr77"]}


def archive(path, binary, *, extra=None, tamper=False):
    files = {f"bin/{tool}": b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + binary
             for tool in (*release.HOST_TOOLS, "hearth-inventory")}
    files.update({"deploy/hearth_managed.py": b"installer", "deploy/managed.example.json": b"{}"})
    files.update({"deploy/systemd/" + name: name.encode() for name in release.UNITS})
    files["SHA256SUMS"] = "".join(f"{hashlib.sha256(files[k]).hexdigest()}  {k}\n"
                                  for k in sorted(files)).encode()
    if tamper:
        files["bin/hearthd"] += b"changed"
    prefix = "hearth-0.1.0-linux-x86_64"
    with tarfile.open(path, "w:gz") as bundle:
        root = tarfile.TarInfo(prefix)
        root.type = tarfile.DIRTYPE
        root.mode = 0o755
        bundle.addfile(root)
        for name, data in files.items():
            info = tarfile.TarInfo(prefix + "/" + name)
            info.mode = 0o755 if name.startswith("bin/") else 0o644
            info.size = len(data)
            bundle.addfile(info, io.BytesIO(data))
        if extra:
            info = tarfile.TarInfo(prefix + "/" + extra)
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            bundle.addfile(info)
    return path


class PackageTests(unittest.TestCase):
    def test_archive_refuses_unverified_content_and_links(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.tar.gz"
            for options in ({"extra": "../outside"}, {"extra": "link"}, {"tamper": True}):
                with self.subTest(options=options), self.assertRaises(suite.VerificationError):
                    release.read_release(archive(path, b"test", **options))

    def test_fixture_matches_actual_installer_in_both_modes(self):
        spec = importlib.util.spec_from_file_location("operator_fixture", lab.ROOT / "deploy/hearth_managed.py")
        operator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(operator)
        for maintenance in (True, False):
            source, expected = release.fixture("e" * 32, "123", MACHINE, IMAGE, DEVICES["erin"],
                                               maintenance_only=maintenance)
            actual = operator.managed_config(source, "assigned-on-create", lab_maintenance_only=maintenance)
            self.assertEqual(actual, expected)
            self.assertEqual(operator.fingerprint(source), release.fingerprint(source))
            self.assertEqual(actual["binding"]["scope"]["vm_ids"], [9201, 9202])
            self.assertEqual(source["network"], "loopback")
            self.assertIs(source["admin_only_mutations"], maintenance)
            self.assertEqual(actual["binding"]["scope"]["limits"]["budget_mib"], 4096 if maintenance else 5120)
            hashes = {f"deploy/systemd/{name}": "1" * 64 for name in release.UNITS}
            hashes["deploy/hearth_managed.py"] = "2" * 64
            package = release.Release(b"", "", hashes)
            previous = mock.Mock(binaries={name: "3" * 64 for name in release.HOST_TOOLS})
            expected_plan = release.install_plan(source, expected, FACTS, package, previous, BASE)
            with mock.patch.multiple(operator, new_host=mock.Mock(), trusted=mock.Mock(),
                                     discover=mock.Mock(return_value=FACTS), absent=mock.Mock(),
                                     check_image=mock.Mock(), run=mock.Mock(return_value=""), quiescent=mock.Mock(),
                                     host_checks=mock.Mock(return_value=expected_plan["lab_base_id_sha256"]),
                                     binaries=mock.Mock(return_value=previous.binaries),
                                     unit_hashes=mock.Mock(return_value=expected_plan["unit_sha256"]),
                                     digest=mock.Mock(return_value=hashes["deploy/hearth_managed.py"])):
                self.assertEqual(operator.install_plan(source, Path("/fixture"), lab_maintenance_only=maintenance),
                                 expected_plan)

    def test_dry_run_cannot_approve_another_policy_or_malformed_digest(self):
        plan = {"from": "A", "to": "B"}
        token = release.fingerprint(plan)
        review = {"review_only": True, "plan_sha256": token, "plan": plan}
        self.assertEqual(release.approve(review, plan), token)
        for edit in ({"plan": {"to": "C"}}, {"review_only": False}, {"plan_sha256": token + ";id"}):
            with self.assertRaises(suite.VerificationError):
                release.approve({**review, **edit}, plan)

    def test_diagnostics_never_publish_commands_or_subprocess_output(self):
        command = ["ssh", "/secret/key", suite.OP + " rollback --release private --apply secret"]
        for error in (subprocess.CalledProcessError(1, command, stderr="refused: secret"),
                      subprocess.TimeoutExpired(command, 5, output="private"), KeyError("private")):
            try:
                raise error
            except Exception as caught:
                result = suite.failure_record(caught)
            self.assertEqual(set(result["frames"][-1]), {"file", "function", "line"})
            self.assertNotRegex(json.dumps(result), "secret|private|/Users|--apply|ssh")
            if isinstance(error, subprocess.SubprocessError):
                self.assertEqual(result["operation"], "rollback_apply")
                self.assertIn(result["category"], ("timeout", "operator_refusal"))


class DisposableLabTests(unittest.TestCase):
    """Exercise the orchestration through lab.py's process and SSH boundaries."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.archive = archive(home / "candidate.tar.gz", b"new")
        self.previous = archive(home / "previous.tar.gz", b"old")
        self.new = release.read_release(self.archive)
        self.old = release.read_release(self.previous)
        self.base = home / "base"
        self.base.mkdir()
        (home / "debian.qcow2").write_bytes(b"debian")
        (self.base / "root.qcow2").write_bytes(b"sealed root")
        inputs = (lab.ROOT / "lab/inputs.json").read_bytes() + (lab.ROOT / "lab/bootstrap.sh").read_bytes()
        lab.atomic_json(self.base / "build.json", {"schema": 1, "nonce": BASE, "seal_sha256": "seal",
                        "inputs_digest": hashlib.sha256(inputs).hexdigest(), "debian": lab.INPUTS,
                        "root_sha256": lab.sealed_disk_digest(self.base / "root.qcow2")})
        self.lab = mock.Mock(HOME=home, ROOT=lab.ROOT, INPUTS=lab.INPUTS, atomic_json=lab.atomic_json,
                             sealed_disk_digest=lab.sealed_disk_digest)
        self.lab.seal_digest.return_value = "seal"
        self.lab.choose_emulation.return_value = {"accelerator": "kvm", "cpu": "host"}
        self.lab.boot.side_effect = self.boot
        self.lab.ssh.side_effect = self.ssh
        self.lab.run.side_effect = self.local
        self.fault = None
        self.commands = []
        self.requests = []
        self.deletes = {}
        self.operations = {}
        self.devices = {}
        self.states = {}
        self.rebooted = False
        self.current = self.old
        self.backups = []
        self.active_power = False
        self.add_device("erin", "erin")
        self.add_op("erin", "bootstrap", "ensure_user")
        for target in ("time.sleep", "guest_suite.verify_storage", "managed_suite.verify_guest_config"):
            patch = mock.patch(target)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch("guest_suite.verify_boot", side_effect=self.boot_guest)
        self.guest_boot = patch.start()
        self.addCleanup(patch.stop)

    def local(self, argv, **kwargs):
        if argv[0] == "ssh-keygen":
            Path(argv[-1] + ".pub").write_text("ssh-ed25519 offline-key")
        else:
            self.assertEqual(argv[:4], ["qemu-img", "create", "-f", "qcow2"])
            self.assertTrue(argv[-1] == "16G" or argv[-1].endswith("/root.qcow2"))

    @contextlib.contextmanager
    def boot(self, directory, nonce, **options):
        self.directory, self.nonce = directory, nonce
        self.assertTrue(options["data_disks"])
        self.assertFalse(options["control_port"])
        self.lab.seed.assert_called_once_with(directory, BASE)
        self.marker = BASE
        process = mock.Mock(returncode=None)
        process.wait.return_value = 0
        try:
            yield process
        finally:
            self.assertFalse(self.summary()["complete"])
            process.returncode = -15 if self.fault == "shutdown" else 0

    def boot_guest(self, lab, directory, private, vm_id, address, key, peer, start, timeout, summary, **kwargs):
        self.assertEqual((private.name, vm_id, address, kwargs["managed"]), ("private", 9201, "10.77.0.11", True))
        self.assertNotEqual(key, peer)
        start()
        summary["private_guest_data"] = SERVER
        summary["nested_guest_boot_verified"] = self.fault != "boot"

    def execute(self, maintenance=False):
        with contextlib.redirect_stdout(io.StringIO()):
            suite.run(self.lab, 90, self.archive, self.previous, maintenance_only=maintenance)

    def summary(self):
        return json.loads(next(self.lab.HOME.glob("run-install-*/evidence/summary.json")).read_text())

    def add_device(self, name, owner):
        self.devices[name] = {"endpoint_id": DEVICES[name], "user_id": owner, "label": name, "revoked": False}

    def add_op(self, actor, request_id, kind, vm_id=None):
        start = 10 if kind == "update_user_policy" else 1
        op = {"operation_id": request_id, "request_id": request_id, "kind": kind, "owner": actor, "vm_id": vm_id,
              "status": "verified", "progress": {"started_at": start, "finished_at": start + 5}}
        self.operations[request_id] = op
        return op

    def rpc(self, actor, request):
        action = request["action"]
        self.requests.append(action)
        if (actor not in self.devices or self.devices[actor]["revoked"] or action == "list_devices"
                or (actor == "heidi" and (request.get("vm_id") == 9201
                                          or request.get("operation_id") == "guest-frank"))):
            return None
        user = self.devices[actor]["user_id"]
        identity = {"user_id": user, "role": "admin" if user == "erin" else "member", "ready": True,
                    **suite.managed_suite.SMALL_POLICY}
        if action == "whoami":
            return identity
        if action == "dashboard":
            vms = [{"vm_id": suite.VM_IDS[owner], "state": state, "owner": owner}
                   for owner, state in self.states.items() if user in (owner, "erin")]
            ops = [op for op in self.operations.values() if user in ("erin", op["owner"])]
            access = [{"vm_id": vm["vm_id"], "username": "dev", "address": f"10.77.0.{vm['vm_id'] - 9190}"}
                      for vm in vms if vm["state"] != "deleted"]
            return {"identity": identity, "environment": self.nonce, "backend": "managed", "operations": ops,
                    "users": [identity], "devices": list(self.devices.values()) if user == "erin" else [],
                    "capabilities": [] if self.maintenance else ["member_vm_actions"], "vms": vms,
                    "budget": {"allocated_mib": 4305 if access else 0}, "guest_access": access}
        if action == "get_operation":
            return self.operations[request["operation_id"]]
        if action == "enroll_device":
            name = next(k for k, v in DEVICES.items() if v == request["endpoint_id"])
            self.add_device(name, request["user_id"])
            return {}
        if action == "revoke_device":
            self.devices["retired"]["revoked"] = True
            return {}
        if action in ("create_user", "update_user_policy"):
            return self.add_op(request["user_id"], request["request_id"], action)
        self.assertIn(action, ("create_vm", "vm_action"))
        kind = request.get("kind", action)
        if kind == "start":
            self.active_power = True
        if kind == "delete":
            self.deletes[user] = self.current.release_id
        self.states[user] = {"start": "running", "delete": "deleted"}.get(kind, "stopped")
        return self.add_op(user, request["request_id"], kind, suite.VM_IDS[user])

    def operator(self, command):
        if command == "discover":
            return FACTS
        if command.startswith("install "):
            self.maintenance = "--lab-maintenance-only" in command
            self.assertEqual(self.spec["admin_only_mutations"], self.maintenance)
            self.assertIn("--bin-dir " + suite.PREVIOUS + "/bin", command)
            _, self.config = release.fixture(self.nonce, "123", MACHINE, IMAGE, DEVICES["erin"],
                                             maintenance_only=self.maintenance)
            plan = release.install_plan(self.spec, self.config, FACTS, self.new, self.old, BASE)
            if self.fault == "review":
                plan["admin_endpoint_id"] = DEVICES["heidi"]
            token = release.fingerprint(plan)
            if "--apply" not in command:
                return {"review_only": True, "plan": plan, "plan_sha256": token}
            self.assertIn("--apply " + token, command)
            self.config["binding"]["scope"]["root_guid"] = "456"
            self.pins = {k: plan[k] for k in ("network", "port", "operator_sha256", "unit_sha256",
                         "admin_endpoint_id", "exclusive_daily_backup_window", "lab_maintenance_only")}
            self.pins.update(plan_sha256=token, managed_sha256=release.fingerprint(self.config),
                             environment=self.nonce, pool_guid="123", server_id=SERVER)
            self.descriptor = {"environment": self.nonce, "network": "loopback", "endpoint": {"id": SERVER}}
            return {"installed": self.pins, "descriptor": self.descriptor, "release": self.old.release_id}
        if command == "status":
            return {"pins": self.pins, "release": self.current.release_id, "admin_ready": True, "unsettled_jobs": {}}
        if command == "descriptor":
            return self.descriptor
        action = command.split()[0]
        source = self.current.release_id
        target = None
        if action in ("upgrade", "rollback"):
            dest = self.new if action == "upgrade" else self.old
            target = dest.release_id
            plan = {"action": action, "binary_sha256": dest.binaries, "installation": self.pins,
                    "from": source, "to": target}
            if "--offline" in command:
                self.assertEqual(action, "rollback")
                plan["offline"] = True
            token = release.fingerprint(plan)
            if "--apply" not in command:
                return {"review_only": True, "plan_sha256": token, "plan": plan}
            self.assertIn("--apply " + token + " --compatible-state", command)
            self.current = dest
            self.active = {"previous": source, "release": target}
        else:
            self.assertIn(action, ("backup", "resume"))
            if action == "resume" and self.fault != "missing-repair":
                self.active = {"previous": self.old.release_id, "release": self.new.release_id}
        self.assertIn("--external-effects-quiesced", command)
        receipt = {k: self.pins[k] for k in suite.PIN_FIELDS}
        receipt.update(schema=1, payload_sha256="e" * 64, operation_count=len(self.operations),
                       quarantined=False, activates_workers=False, controller_revision=5, helper_sequence=4)
        record = {"bundle": "/var/backups/hearth/20261214T120000Z-" + str(len(self.backups)) * 32,
                  "release": source, "candidate": target, "receipt": receipt}
        self.backups.append(record)
        return record

    def ssh(self, directory, guarded, **kwargs):
        self.assertEqual(directory, self.directory)
        guard, command = guarded.split(" || exit 70; umask 077; ", 1)
        self.assertIn('$(hostname)" = pve-lab', guard)
        self.assertIn(f'$(cat /etc/pve-dev-lab-base-id)" = {BASE}', guard)
        self.assertIn(f'$(cat /etc/pve-dev-lab-id)" = {self.marker}', guard)
        self.commands.append(command)
        data = kwargs.get("input")
        output, code, stderr = "", 0, ""
        root = f"labpool/pve-dev-managed-{self.nonce}"
        if command == "python3 -I -":
            self.assertIn("0xAE41", data)
            output = {"supported": self.fault != "kvm"}
        elif command.startswith("echo "):
            self.marker = self.nonce
        elif command.startswith("zpool get"):
            output = "123"
        elif command.startswith("sha256sum"):
            output = MACHINE + "  /etc/machine-id"
        elif command.startswith(f"python3 -I - {suite.LIB}/hearth_managed.py upgrade "):
            self.assertEqual(data, suite.INTERRUPT_SWITCH)
            saved = self.active
            record = self.operator(command.split("hearth_managed.py ")[1])
            self.active = saved
            self.claim = {"release": self.old.release_id, "environment": self.nonce,
                          "switch": {"before": saved, "target": self.new.release_id,
                                     "backup": Path(record["bundle"]).name,
                                     "record_sha256": release.fingerprint(record)}}
            code = 0 if self.fault == "no-interrupt" else 75
        elif command == "cat /etc/hearth/maintenance":
            output = self.claim
        elif command.startswith("python3 -I - "):
            if "debugfs" in data:
                output = {"schema": "pve-dev-lab-image/1", "recipe": "pve-dev-lab-boot-policy/2",
                          "environment": self.nonce, "default_user": "dev", "timeout_seconds": 600,
                          "parent_sha256": hashlib.sha256(b"debian").hexdigest(), "parent_image_unchanged": True,
                          "image_sha256": IMAGE, "path": f"/var/lib/pve-dev-images/{IMAGE}.qcow2"}
            else:
                self.assertIn("wipefs", data)
                self.assertIn("lab-data-", data)
        elif "cat >/etc/systemd" in command:
            self.assertIn("enable --now lab-install-bridge.service", command)
            self.assertIn("Before=network-online.target", data)
        elif "sha256sum --strict" in command:
            self.assertIn(hashlib.sha256(data).hexdigest(), command)
        elif "--json identity new" in command:
            output = {"endpoint_id": DEVICES[Path(command.split()[-1]).stem]}
        elif command.endswith("/spec.json"):
            self.spec = json.loads(data)
        elif command == suite.OP + " backup --scheduled":
            code, stderr = 1, "refused: scheduled backup outside approved window"
        elif command.startswith("systemctl show -p ExecStartPre,"):
            if self.fault == "no-journal":
                raise subprocess.TimeoutExpired(command, 15)
            if self.fault == "startup" and command.endswith("hearth-host.service"):
                output = ("ExecStartPre={ argv[]=/secret/key ; code=exited ; status=1 }\n"
                          "refused: hearth_managed.py lines 891,601,86: pvesh get failed (1): " + SERVER
                          + "\nhearth-host.service: Control process exited, code=exited, status=1/FAILURE")
        elif command.startswith((suite.INSTALLER, suite.OP)):
            if self.fault == "operator" and " upgrade " in command:
                code, stderr = 1, "refused: helper socket " + SERVER
            elif self.fault in ("startup", "no-journal") and " install " in command and " --apply " in command:
                code, stderr = 1, ("refused: hearth_managed.py lines 711,86: systemctl start failed (1): "
                                   "Job for hearth-host.service failed " + SERVER)
            else:
                output = self.operator(command.split("hearth_managed.py ")[1])
        elif command.startswith("zfs get -Hp -o value guid"):
            output = "456"
        elif command.startswith("cat /etc/hearth/managed"):
            output = self.config
        elif command.startswith("cat /etc/hearth/active"):
            output = self.active
        elif command.endswith(" rpc"):
            actor = Path(command.split()[2]).stem
            self.assertIn(f"--expected-environment {self.nonce} --expected-server-id {SERVER} "
                          f"--expected-device-id {DEVICES[actor]}", command)
            result = self.rpc(actor, json.loads(data))
            if result is None:
                output, code = {"ok": False, "error": {"code": "forbidden"}}, 2
            else:
                output = {"ok": True, "result": result}
        elif command.startswith(suite.CLI + "-host provenance"):
            jobs = {}
            if self.active_power:
                jobs = {"frank-start": "running", "heidi-start": "running"}
                if self.fault == "serial":
                    jobs["heidi-start"] = "queued"
                if "grow-admin" in self.operations:
                    jobs["grow-admin"] = "running" if self.fault == "overlap" else "queued"
                    self.active_power = False
            binding = {"backend": "managed", "environment": self.nonce, "pool_guid": "123",
                       "managed": self.config["binding"]}
            machines = {str(suite.VM_IDS[user]): {"owner": user, "state": "deleted" if state == "deleted" else "present"}
                        for user, state in self.states.items()}
            output = {"binding": binding, "status": "verified",
                      "resources": {"unsettled_jobs": jobs, "machines": machines, "binding": binding}}
        elif command.startswith("pvesh get /nodes"):
            output = [{"vmid": suite.VM_IDS[user], "status": state}
                      for user, state in self.states.items() if state != "deleted"]
        elif "stat -c '%i %n'" in command:
            output = "changed" if self.rebooted and self.fault == "journals" else "original"
        elif command.startswith("cat /proc/"):
            output = ("2" if self.rebooted else "1") * 36
        elif command == "systemctl --no-block reboot":
            self.rebooted = True
            if self.fault == "revoked":
                self.devices["retired"]["revoked"] = False
        elif command.startswith("cat /var/lib/hearth/receipts/"):
            output = self.backups[-1]
        elif command.startswith(suite.CLI + "-ops "):
            record = self.backups[-1]
            self.assertIn("--bundle " + record["bundle"], command)
            self.assertIn(f"--expected-server {SERVER} --expected-environment {self.nonce} "
                          "--expected-pool-guid 123", command)
            receipt = record["receipt"]
            if " verify " in command:
                output = receipt
                if not command.endswith(receipt["payload_sha256"]):
                    code, stderr = 1, "error: bundle digest/schema mismatch"
            elif " restore " in command:
                output = {**receipt, "quarantined": True}
            else:
                self.assertIn("review-restore", command)
                self.assertIn("--controller-dir /var/lib/hearth/controller", command)
                self.assertIn("--helper-dir /var/lib/hearth/helper", command)
                output = self.review(receipt)
        elif command.startswith("pvesh get /cluster/resources"):
            output = []
        elif command.startswith("pvesh get /storage"):
            output = [{"storage": f"managed-{self.nonce[:8]}-{u}", "pool": f"{root}/control/{u}"}
                      for u in ("erin", "frank", "heidi")]
        elif command.startswith("zfs list"):
            output = "\n".join(["labpool", "labpool/people", root, root + "/control",
                                *(f"{root}/control/{u}" for u in ("erin", "frank", "heidi"))])
        elif command.startswith("zfs get -Hp -o value quota"):
            mib = 256 if command.endswith("/erin") else 128
            output = f"{mib * 1024**2}\n" * 2
        elif command.startswith("zfs get -Hp -o property"):
            output = (f"quota\t{128 * 1024**2}\nreservation\t{128 * 1024**2}\n"
                      f"org.pve-dev:owner\tpve-dev-control:{self.nonce}:frank")
        if not isinstance(output, str):
            output = json.dumps(output)
        return subprocess.CompletedProcess([], code, stdout=output, stderr=stderr)

    def review(self, receipt):
        devices = [{k: v for k, v in d.items() if k != "label"} for d in self.devices.values()]
        ops = [{k: v for k, v in op.items() if k not in ("owner", "progress")} for op in self.operations.values()]
        if self.fault == "restore":
            devices[-1]["revoked"] = False
        evidence = {"schema": 1, "backend": "managed", "quarantined": self.fault != "quarantine",
                    "physical_activation_supported": False, "activates_workers": False,
                    "controller_revision": 5, "helper_sequence": 4, "bundle_sha256": receipt["payload_sha256"],
                    "restored": suite.INPUT + "/restore", "pins": {k: receipt[k] for k in suite.PIN_FIELDS},
                    "compared_with": {"helper": "/var/lib/hearth/helper", "controller": "/var/lib/hearth/controller",
                                      "simulated_world": None}, "devices": devices, "operations": ops,
                    "jobs": [{"operation_id": key, "status": "verified"} for key in self.operations]}
        return {"review_sha256": "f" * 64, "evidence": evidence}

    def assert_clean(self, maintenance):
        summary = self.summary()
        self.assertTrue(summary["complete"])
        self.assertEqual(summary["archive_sha256"], self.new.sha256)
        self.assertEqual(summary["previous_archive_sha256"], self.old.sha256)
        self.assertIs(summary["maintenance_only"], maintenance)
        for field in ("nested_guest_boot_verified", "managed_vm_lifecycle_verified"):
            self.assertIs(summary[field], not maintenance)
        self.assertEqual({p.name for p in (self.directory / "evidence").iterdir()}, {"summary.json"})
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        self.assertNotIn(SERVER, json.dumps(summary))
        self.assertNotIn(self.nonce, json.dumps(summary))
        self.assertEqual(self.current, self.old)
        self.assertEqual(len(self.backups), 6)
        self.assertIn("interrupted_upgrade_resumed_with_verified_backups", summary["checks"])
        self.assertIn("reviewed_offline_rollback_preserved_current_journals", summary["checks"])
        self.lab.qmp.assert_called_once_with(self.directory, "system_powerdown")
        self.assertEqual(sum("--lab-maintenance-only" in c for c in self.commands), 2 if maintenance else 0)
        self.assertIn("systemctl --no-block reboot", self.commands)
        self.assertIn(suite.OP + " backup --scheduled", self.commands)
        self.assertFalse(any("hearthd init" in c or "--simulate" in c for c in self.commands))

    def test_full_packaged_run(self):
        self.execute()
        self.assert_clean(False)
        self.assertEqual(self.states, {"frank": "deleted", "heidi": "deleted"})
        self.assertEqual(self.deletes, {"frank": self.old.release_id, "heidi": self.new.release_id})
        self.guest_boot.assert_called_once()

    def test_maintenance_only_never_qualifies_a_guest(self):
        self.execute(maintenance=True)
        self.assert_clean(True)
        self.assertNotIn("python3 -I -", self.commands)
        self.assertNotIn("create_vm", self.requests)
        self.assertNotIn("vm_action", self.requests)
        self.guest_boot.assert_not_called()

    def test_no_tcg_fallback_even_for_maintenance(self):
        self.lab.choose_emulation.return_value = {"accelerator": "tcg"}
        with self.assertRaisesRegex(RuntimeError, "outer KVM"):
            self.execute(maintenance=True)
        self.lab.boot.assert_not_called()

    def test_same_binaries_in_separate_archives_cannot_qualify_upgrade(self):
        self.previous.write_bytes(self.archive.read_bytes())
        with self.assertRaisesRegex(RuntimeError, "distinct sets"):
            self.execute()
        self.lab.boot.assert_not_called()

    def test_changed_sealed_base_refuses_before_boot(self):
        (self.base / "root.qcow2").write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "sealed root disk"):
            self.execute()
        self.lab.boot.assert_not_called()

    def test_missing_nested_virtualization_stops_before_effects(self):
        self.fault = "kvm"
        with self.assertRaisesRegex(RuntimeError, "nested VM"):
            self.execute()
        self.assertEqual(self.marker, BASE)
        self.assertEqual(self.commands[-1], "python3 -I -")

    def test_review_drift_never_reaches_apply(self):
        self.fault = "review"
        with self.assertRaisesRegex(RuntimeError, "pinned plan"):
            self.execute()
        self.assertFalse(any("--apply " in c for c in self.commands))

    def test_operator_failure_retains_only_safe_diagnostics(self):
        self.fault = "operator"
        with self.assertRaisesRegex(RuntimeError, "upgrade_review") as caught:
            self.execute(maintenance=True)
        failure = self.summary()["failure"]
        self.assertEqual(failure["category"], "helper_socket")
        self.assertEqual(failure["status"], 1)
        self.assertNotIn(SERVER, str(caught.exception))
        self.assertNotIn(SERVER, json.dumps(self.summary()))
        self.assertIn(SERVER, (self.directory / "private/failure.log").read_text())

    def test_systemd_failure_reports_start_phase_without_journal_contents(self):
        self.fault = "startup"
        with self.assertRaisesRegex(RuntimeError, "install_apply"):
            self.execute()
        summary = self.summary()
        self.assertEqual(summary["failure"]["operator_lines"], [[711, 86]])
        self.assertIn("systemctl start", summary["failure"]["signals"])
        details = summary["services"]["hearth-host.service"]
        self.assertEqual(details["ExecStartPre"], 1)
        self.assertEqual(details["operator_lines"], [[891, 601, 86]])
        self.assertIn("pvesh get failed", details["signals"])
        self.assertNotIn(SERVER, json.dumps(summary))
        self.assertNotIn("/secret", json.dumps(summary))
        self.assertIn(SERVER, (self.directory / "private/hearth-host.service.log").read_text())

    def test_missing_journal_preserves_original_error(self):
        self.fault = "no-journal"
        with self.assertRaisesRegex(RuntimeError, "install_apply"):
            self.execute()
        self.assertEqual(self.summary()["failure"]["operator_lines"], [[711, 86]])
        self.assertNotIn("services", self.summary())

    def test_failed_power_storage_exclusion(self):
        self.fault = "overlap"
        with self.assertRaisesRegex(RuntimeError, "storage work ran"):
            self.execute()

    def test_two_submissions_alone_are_not_proof_of_parallelism(self):
        self.fault = "serial"
        with self.assertRaisesRegex(RuntimeError, "both power jobs"):
            self.execute()

    def test_missing_guest_boot_proof(self):
        self.fault = "boot"
        with self.assertRaisesRegex(RuntimeError, "guest boot was not verified"):
            self.execute()

    def test_reboot_journal_replacement_is_detected(self):
        self.fault = "journals"
        with self.assertRaisesRegex(RuntimeError, "changed on reboot"):
            self.execute(maintenance=True)

    def test_revoked_device_readmission_is_detected(self):
        self.fault = "revoked"
        with self.assertRaisesRegex(RuntimeError, "RPC refusal"):
            self.execute(maintenance=True)

    def test_restore_must_retain_device_revocations(self):
        self.fault = "restore"
        with self.assertRaisesRegex(RuntimeError, "journal history"):
            self.execute(maintenance=True)

    def test_restore_must_remain_quarantined(self):
        self.fault = "quarantine"
        with self.assertRaisesRegex(RuntimeError, "quarantined pair"):
            self.execute(maintenance=True)

    def test_unclean_shutdown_never_marks_success(self):
        self.fault = "shutdown"
        with self.assertRaisesRegex(RuntimeError, "shut down cleanly"):
            self.execute(maintenance=True)
        self.assertFalse(self.summary()["complete"])

    def test_uninterrupted_upgrade_cannot_qualify_recovery(self):
        self.fault = "no-interrupt"
        with self.assertRaisesRegex(RuntimeError, "did not stop"):
            self.execute(maintenance=True)
        self.assertFalse(self.summary()["complete"])

    def test_resume_must_repair_release_metadata(self):
        self.fault = "missing-repair"
        with self.assertRaisesRegex(RuntimeError, "binary switch changed"):
            self.execute(maintenance=True)
        self.assertFalse(self.summary()["complete"])


if __name__ == "__main__":
    unittest.main()
