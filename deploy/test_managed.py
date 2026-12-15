"""Unprivileged tests. All system commands, identity lookups and chown are fakes."""
import copy
import datetime
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import hearth_managed as m


HERE = Path(__file__).resolve().parent


def example():
    spec = json.loads((HERE / "managed.example.json").read_text())
    spec.update(environment="0123456789abcdef" * 2, pool_guid="111",
                machine_id_sha256="a" * 64, admin_endpoint_id="b" * 64)
    spec["image"]["image_sha256"] = "c" * 64
    return spec


class ConfigTests(unittest.TestCase):
    def test_discovery_uses_read_only_commands_and_hashes_untrimmed_id(self):
        machine = b"12345678" * 4 + b"\n"
        results = {
            ("pvesh", "get", "/nodes/pve1/status", "--output-format", "json"):
                '{"pveversion":"fixture","cpuinfo":{"cpus":8},"memory":{"total":17179869184}}',
            ("zpool", "list", "-Hp", "-o", "name,guid,health"): "rpool\t111\tONLINE",
            ("zfs", "get", "-Hp", "-o", "value", "available", "rpool"): str(65536 * m.MIB),
            ("ip", "-j", "link", "show", "type", "bridge"):
                '[{"ifname":"vmbr1","flags":["UP"]},{"ifname":"vmbr2","flags":[]}]',
            ("pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json"):
                '[{"vmid":101,"name":"fixture"}]',
            ("pvesh", "get", "/storage", "--output-format", "json"):
                '[{"storage":"local","pool":"rpool/other"}]',
        }
        with patch.object(m, "run", side_effect=lambda *args: results[args]), \
                patch.object(Path, "read_text", return_value="pve1\n"), \
                patch.object(Path, "read_bytes", return_value=machine):
            facts = m.discover()
        self.assertEqual(facts["machine_id_sha256"], m.hashlib.sha256(machine).hexdigest())
        self.assertEqual(facts["pools"]["rpool"]["available_mib"], 65536)
        self.assertEqual(facts["bridges_up"], ["vmbr1"])
        self.assertEqual(facts["vm_ids_in_use"], [101])
        self.assertNotIn(machine.decode().strip(), json.dumps(facts))

    def test_matches_rust_fixture_except_imports(self):
        fixture = json.loads((HERE.parent / "tests/fixtures/managed-config.json").read_text())
        binding = fixture["binding"]
        binding["imported_vms"] = []
        spec = example()
        for obj in (binding, binding["scope"]):
            spec.update({k: v for k, v in obj.items() if k in spec})
        spec["image"].update({k: v for k, v in binding["images"][0].items() if k != "path"})
        spec.pop("admin_only_mutations")
        self.assertEqual(m.managed_config(spec, "222"), fixture)
        spec["admin_only_mutations"] = False
        binding["admin_only_mutations"] = False
        self.assertEqual(m.managed_config(spec, "222"), fixture)

    def test_no_implicit_extensions_or_ambiguous_input(self):
        for key, value in (("adopted_vms", []), ("root_dataset", "old"),
                           ("admin_only_mutations", 0), ("exclusive_daily_backup_window", "yes"),
                           ("pool", "../unsafe"), ("node", "-bad"), ("network", "any"),
                           ("admin_endpoint_id", "not-an-id"), ("environment", "LAB"),
                           ("owners", ["member"]), ("owners", ["operator", "operator"]),
                           ("cores_capacity", True), ("capacity_mib", 4096),
                           ("memory_capacity_mib", 0), ("cpu", "unbounded")):
            with self.subTest(key=key), self.assertRaises(m.Refused):
                m.managed_config({**example(), key: value}, "222")
        with self.assertRaises(m.Refused):
            m.decode('{"9201":"192.0.2.1", "9201":"192.0.2.2"}')

    def test_rejects_network_and_resource_escapes(self):
        for obj, name, value in [
            ("guest_network", "subnet", "192.0.2.1/24"),
            ("guest_network", "addresses", {"09201": "192.0.2.3"}),
            ("guest_network", "addresses", {"9200": "192.0.2.3"}),
            ("guest_network", "addresses", {"9201": "192.0.2.3", "9202": "192.0.2.3"}),
            ("guest_network", "addresses", {"9201": "192.0.2.255"}),
            ("guest_network", "addresses", {"9201": "192.0.2.1"}),
            ("guest_network", "addresses", {"9201": "192.0.3.3"}),
            ("admin_policy", "budget_mib", 65536), ("admin_policy", "max_vms", 9),
            ("limits", "min_memory_mib", 8193), ("limits", "cores", 8),
            ("image", "min_disk_mib", 16385), ("image", "source", "relative.qcow2"),
            ("image", "image_sha256", "X" * 64),
        ]:
            spec = example()
            spec[obj][name] = value
            with self.subTest(obj=obj, field=name), self.assertRaises((m.Refused, ValueError)):
                m.managed_config(spec, "222")

    def test_no_overwrite_including_dangling_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "file"
            path.symlink_to("missing")
            with self.assertRaises(m.Refused):
                m.absent(path)
            with self.assertRaises(FileExistsError):
                m.new_file(path, {})
            self.assertFalse((Path(temp) / "missing").exists())

    def test_units(self):
        host, daemon, backup, timer = [(HERE / "systemd" / unit).read_text() for unit in m.UNITS]
        for service in (host, daemon):
            self.assertIn("ConditionPathExists=!/etc/hearth/maintenance", service)
            self.assertIn("/restore-review-required", service)
            self.assertIn("/initialized", service)
            self.assertIn("UMask=0077", service)
            self.assertNotIn("--lab-config", service)
        self.assertIn("Group=hearth", host)
        self.assertIn("--controller-user hearth", host)
        self.assertIn("/proc/sys/net/ipv6/conf", host)
        self.assertIn("--managed-config /etc/hearth/managed.json", host)
        self.assertIn("User=hearth", daemon)
        self.assertIn("ProtectSystem=strict", daemon)
        self.assertIn("CapabilityBoundingSet=\n", daemon)
        self.assertIn("backup --scheduled", backup)
        self.assertIn("03:30:00 UTC", timer)
        self.assertIn("Persistent=false", timer)


class FakeHost(unittest.TestCase):
    def mock(self, name, **kwargs):
        patcher = patch.object(m, name, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.calls = []
        self.attested = True
        self.procs = "init /sbin/init"
        self.tasks = []
        self.jobs = {}
        self.operations = [{"status": "verified"}]
        self.qcow2 = {"format": "qcow2", "virtual-size": 4096 * m.MIB}
        self.facts = {"node": "pve1", "machine_id_sha256": "a" * 64, "pve_version": "fixture",
                      "logical_cpus": 8, "ram_mib": 16384, "bridges_up": ["vmbr1"],
                      "pools": {"rpool": {"guid": "111", "health": "ONLINE", "available_mib": 65536}},
                      "vm_ids_in_use": [101], "storage": {"other": "rpool/elsewhere"}}
        self.datasets = ["rpool", "rpool/elsewhere"]
        self.neighbors = []
        self.verify_ok = True
        self.server = "d" * 64
        self.uid, self.gid = os.getuid(), os.getgid()
        for name in ("ETC", "LIB", "STATE", "CACHE", "BACKUPS", "SYSTEM", "SOCKET"):
            self.mock(name, new=self.root / name)
        m.SYSTEM.mkdir()
        self.mock("run", side_effect=self.run_command)
        self.mock("discover", side_effect=lambda: copy.deepcopy(self.facts))
        self.mock("new_host", side_effect=lambda: m.absent(m.ETC))
        self.mock("account", return_value=(self.uid, self.gid))
        self.mock("helper_ready", side_effect=lambda *a: m.host_response(a[0], a[1], "health"))
        self.mock("running", side_effect=lambda pins, release: m.descriptor(pins))
        self.mock("check_units")
        self.mock("trusted", side_effect=lambda p, directory=False: p.lstat())
        real_private = m.private
        self.mock("private", side_effect=lambda p, uid=0, directory=False:
                  real_private(p, self.uid, directory))
        real_read = m.read_json
        self.mock("read_json", side_effect=lambda p, uid=0: real_read(p, self.uid))
        ownership = patch.object(m.os, "chown")
        self.addCleanup(ownership.stop)
        ownership.start()
        # Keep 'backup verified' reports out of the test output.
        stderr = patch.object(m.sys, "stderr", new=io.StringIO())
        self.addCleanup(stderr.stop)
        stderr.start()
        self.spec = example()
        self.bin = self.fake_release("v1")
        image = self.root / "guest.qcow2"
        image.write_bytes(b"fixture")
        self.spec["image"].update(source=str(image), image_sha256=m.digest(image))

    def fake_release(self, version):
        directory = self.root / version
        directory.mkdir()
        for name in m.BINS:
            file = directory / name
            file.write_bytes(b"\x7fELF\x02\x01" + b"\0" * 12 + b"\x3e\0" + version.encode())
            file.chmod(0o755)
        return directory

    def run_command(self, *argv, **kwargs):
        argv = [str(x) for x in argv]
        name, command = Path(argv[0]).name, argv[1]
        self.calls.append((name, *argv[1:]))
        if name == "ps":
            return self.procs
        if name == "pvesh":
            self.assertIn("active", argv)
            return json.dumps(self.tasks)
        if name == "ip":
            return json.dumps(self.neighbors if "neigh" in argv else [])
        if name == "qemu-img":
            return json.dumps(self.qcow2)
        if name in ("systemd-analyze", "useradd", "groupadd", "ss"):
            return ""
        if name == "systemctl":
            if command == "show":
                return "ActiveState=inactive\nResult=success"
            if command == "start" and argv[2] == m.DAEMON:
                data = {"schema": 1, "endpoint": {"id": self.server}, "network": self.spec["network"],
                        "environment": self.spec["environment"]}
                server = m.STATE / "controller" / "server.json"
                m.new_file(server.with_suffix(".new"), data)
                server.with_suffix(".new").replace(server)
            return ""
        if name == "zfs":
            if command == "list":
                return "\n".join(self.datasets)
            if command == "create":
                self.assertNotIn("-p", argv)
                self.datasets.append(argv[-1])
                return ""
            if command == "get":
                return ("guid\t222\ntype\tfilesystem\norg.pve-dev:managed\t" +
                        self.spec["environment"] + "\nquota\t34359738368\nreservation\t34359738368"
                        "\nmountpoint\tnone")
        cfg = m.read_json(m.ETC / "managed.json")
        if name == "systemd-run":
            for entry in ("host-journal.redb", "initialized"):
                m.new_file(m.STATE / "helper" / entry, {})
            return ""
        if name == "hearth-host":
            data = {"environment": cfg["environment"], "status": "verified",
                    "binding": {"environment": cfg["environment"], "backend": "managed",
                                "pool_guid": "111", "managed": cfg["binding"]},
                    "resources": {"unsettled_jobs": self.jobs, "owners": {"operator": {"ready": True}}}}
            if not self.attested:
                data["binding"]["pool_guid"] = "999"
            return json.dumps(data)
        if name == "hearth":
            self.assertEqual(command, "identity")
            return json.dumps({"endpoint_id": self.server})
        if name == "hearthd":
            binding = {"environment": cfg["environment"], "managed": cfg["binding"], "backend": "managed"}
            if command == "init":
                self.assertEqual(argv[argv.index("--admin") + 1], self.spec["admin_endpoint_id"])
                self.assertEqual(argv[argv.index("--backend") + 1], "managed")
                controller = m.STATE / "controller"
                m.mkdir(controller)
                for entry in m.CONTROLLER:
                    m.new_file(controller / entry, {"binding": binding, "host_socket": str(m.SOCKET),
                                                    "schema": 1, "network": "loopback", "port": 45555})
                return '{"initialized":true}'
            self.assertEqual(kwargs["user"], (self.uid, self.gid))
            return json.dumps({"binding": binding, "operations": self.operations})
        if name == "hearth-ops":
            self.assertIn("--expected-pool-guid", argv)
            self.assertIn("--expected-environment", argv)
            self.assertIn("--expected-server", argv)
            if command == "backup":
                self.assertIn("--external-effects-quiesced", argv)
                m.mkdir(Path(argv[argv.index("--output") + 1]))
            elif command == "verify":
                self.assertEqual(argv[argv.index("--expected-bundle") + 1], "f" * 64)
                if not self.verify_ok:
                    raise m.Refused("fixture verification failure")
            else:
                self.fail("unexpected ops command")
            return json.dumps({"payload_sha256": "f" * 64, "quarantined": False,
                               "activates_workers": False, "server_id": self.server,
                               "pool_guid": "111", "environment": self.spec["environment"]})
        self.fail(f"unexpected command {argv}")

    def install(self):
        result = m.install(m.install_plan(self.spec, self.bin), self.bin, self.spec)
        self.assertEqual(result["descriptor"]["endpoint"]["id"], self.server)
        return result["release"]

    def test_read_only_default_and_pinned_apply(self):
        cli = ["install", "--spec", str(self.root / "spec"), "--bin-dir", str(self.bin)]
        m.new_file(self.root / "spec", self.spec)
        with patch.object(m.sys, "platform", "linux"), patch.object(m.os, "geteuid", return_value=0), \
                patch.object(m.os, "umask"):
            plan = m.main(cli)
            self.assertTrue(plan["review_only"])
            self.assertFalse(m.ETC.exists())
            self.assertTrue(all(cmd[0] in {"ps", "pvesh", "qemu-img", "zfs", "ip", "ss"}
                                for cmd in self.calls))
            self.facts["vm_ids_in_use"].append(102)
            with self.assertRaisesRegex(m.Refused, "review digest"):
                m.main(cli + ["--apply", plan["plan_sha256"]])
            self.assertFalse(m.ETC.exists())
            self.facts["vm_ids_in_use"].pop()
            result = m.main(cli + ["--apply", plan["plan_sha256"]])
            self.assertEqual(result["installed"]["plan_sha256"], plan["plan_sha256"])
            self.assertEqual(len([a for a in self.calls if a[:2] == ("zfs", "create")]), 1)
            self.assertNotIn(("systemctl", "enable", "--now", m.TIMER), self.calls)
            with self.assertRaisesRegex(m.Refused, "already exists"):
                m.main(cli + ["--apply", plan["plan_sha256"]])

    def test_preflight_refusals(self):
        cases = [("node", "pve2"), ("machine_id_sha256", "1" * 64), ("bridges_up", []),
                 ("logical_cpus", 1), ("ram_mib", 8192), ("vm_ids_in_use", [9202]),
                 ("storage", {"managed-01234567-existing": "rpool/other"})]
        for key, bad in cases:
            with self.subTest(key=key), patch.dict(self.facts, {key: bad}), self.assertRaises(m.Refused):
                m.install_plan(self.spec, self.bin)
        for key, bad in [("health", "DEGRADED"), ("guid", "333"), ("available_mib", 32768)]:
            with patch.dict(self.facts["pools"]["rpool"], {key: bad}), self.assertRaises(m.Refused):
                m.install_plan(self.spec, self.bin)
        for conflict in ("rpool/vm-9201-disk-0", "rpool/pve-dev-managed-" + self.spec["environment"]):
            self.datasets.append(conflict)
            with self.assertRaises(m.Refused):
                m.install_plan(self.spec, self.bin)
            self.datasets.pop()
        self.neighbors = [{"dst": "192.0.2.201"}]
        with self.assertRaises(m.Refused):
            m.install_plan(self.spec, self.bin)
        self.assertFalse(m.ETC.exists())

    def test_artifact_refusals(self):
        for key in ("data-file", "backing-filename", "corrupt", "encrypted"):
            self.qcow2["nested"] = [{key: "present"}]
            with self.assertRaises(m.Refused):
                m.install_plan(self.spec, self.bin)
        self.qcow2.pop("nested")
        self.spec["image"]["image_sha256"] = "1" * 64
        with self.assertRaisesRegex(m.Refused, "checksum"):
            m.install_plan(self.spec, self.bin)
        self.assertFalse(m.ETC.exists())

    def test_partial_install_is_retained(self):
        self.attested = False
        with self.assertRaisesRegex(m.Refused, "binding"):
            self.install()
        self.assertFalse((m.ETC / "installed.json").exists())
        self.assertTrue((m.ETC / "managed.json").exists())
        self.assertIn(("systemctl", "stop", m.INIT), self.calls)
        self.assertFalse(any(cmd[0] == "hearthd" for cmd in self.calls))
        with self.assertRaises(m.Refused):
            m.install_plan(self.spec, self.bin)

    def test_drift_and_quarantine(self):
        self.install()
        self.server = "e" * 64
        with self.assertRaisesRegex(m.Refused, "server identity"):
            m.installed()
        self.server = "d" * 64
        marker = m.STATE / "helper" / "restore-review-required"
        marker.symlink_to("missing")
        with self.assertRaisesRegex(m.Refused, "restore-review-required"):
            m.installed()
        marker.unlink()
        (m.SYSTEM / m.DAEMON).write_text("changed")
        with self.assertRaisesRegex(m.Refused, "unit or operator"):
            m.installed()

    def test_scheduled_verified_backup_and_order(self):
        self.spec.update(admin_only_mutations=False, exclusive_daily_backup_window=True)
        self.install()
        self.assertIn(("systemctl", "enable", "--now", m.TIMER), self.calls)
        self.calls.clear()
        scheduled = m.arguments(["backup", "--scheduled"])
        with patch.object(m.datetime, "datetime", wraps=datetime.datetime) as clock:
            clock.now.return_value = datetime.time(5, 1)
            with self.assertRaises(m.Refused):
                m.operate(scheduled)
            clock.now.return_value = datetime.time(3, 31)
            record = m.operate(scheduled)
        self.assertTrue(Path(record["bundle"]).is_dir())
        self.assertEqual(m.read_json(next((m.STATE / "receipts").iterdir())), record)
        self.assertFalse((m.ETC / "maintenance").exists())
        actions = [cmd[:3] if cmd[0] == "systemctl" else cmd[:2] for cmd in self.calls
                   if cmd[0] == "hearth-ops" or cmd[:2] in (("systemctl", "start"), ("systemctl", "stop"))]
        self.assertEqual(actions, [
            ("systemctl", "stop", m.DAEMON), ("systemctl", "stop", m.HOST),
            ("hearth-ops", "backup"), ("hearth-ops", "verify"),
            ("systemctl", "start", m.HOST), ("systemctl", "start", m.DAEMON)])

    def test_busy_host_refuses_before_stop(self):
        self.install()
        self.calls.clear()
        for jobs, tasks, procs in [({"id": "blocked"}, [], "init"), ({}, [{}], "init"),
                                   ({}, [], "perl /usr/bin/qm start 9201"), ({}, [], "zfs zfs send")]:
            self.jobs, self.tasks, self.procs = jobs, tasks, procs
            with self.assertRaises(m.Refused):
                m.operate(m.arguments(["backup", "--external-effects-quiesced"]))
        with self.assertRaises(m.Refused):
            m.operate(m.arguments(["backup", "--scheduled"]))
        self.assertFalse(any(cmd[:2] == ("systemctl", "stop") for cmd in self.calls))

    def test_admission_race_reopens_same_controller_without_stopping_helper(self):
        original = self.install()
        self.operations = [{"status": "queued"}]
        self.calls.clear()
        with self.assertRaisesRegex(m.Busy, "pending"):
            m.operate(m.arguments(["backup", "--external-effects-quiesced"]))
        self.assertIn(("systemctl", "stop", m.DAEMON), self.calls)
        self.assertIn(("systemctl", "start", m.DAEMON), self.calls)
        self.assertNotIn(("systemctl", "stop", m.HOST), self.calls)
        self.assertEqual(m.installed()[2].name, original)
        self.assertFalse((m.ETC / "maintenance").exists())
        self.assertFalse(list(m.BACKUPS.iterdir()))

    def test_verification_failure_keeps_gate_and_resume_rechecks(self):
        self.install()
        self.calls.clear()
        self.verify_ok = False
        with self.assertRaisesRegex(m.Refused, "verification failure"):
            m.operate(m.arguments(["backup", "--external-effects-quiesced"]))
        self.assertTrue((m.ETC / "maintenance").exists())
        self.assertFalse(any(cmd[:2] == ("systemctl", "start") for cmd in self.calls))
        self.verify_ok = True
        self.operations = [{"status": "blocked"}]
        with self.assertRaisesRegex(m.Refused, "pending"):
            m.operate(m.arguments(["resume", "--external-effects-quiesced"]))
        self.operations = []
        m.operate(m.arguments(["resume", "--external-effects-quiesced"]))
        self.assertFalse((m.ETC / "maintenance").exists())

    def test_upgrade_and_rollback_use_new_backups_and_current_state(self):
        initial = self.install()
        self.calls.clear()
        candidate = self.fake_release("v2")
        upgrade = ["upgrade", "--bin-dir", str(candidate)]
        review = m.operate(m.arguments(upgrade))
        self.assertTrue(review["review_only"])
        approved = ["--apply", review["plan_sha256"]]
        with self.assertRaises(m.Refused):
            m.operate(m.arguments(upgrade + approved))
        confirm = ["--compatible-state", "--external-effects-quiesced"]
        m.operate(m.arguments(upgrade + approved + confirm))
        self.assertEqual(m.installed()[2].name, review["plan"]["to"])
        with self.assertRaises(m.Refused):
            m.operate(m.arguments(["rollback", "--release", "f" * 64]))
        rollback = ["rollback", "--release", initial]
        token = m.operate(m.arguments(rollback))["plan_sha256"]
        m.operate(m.arguments(rollback + ["--apply", token] + confirm))
        self.assertEqual(m.installed()[2].name, initial)
        self.assertEqual(len(list(m.BACKUPS.iterdir())), 2)
        self.assertEqual([c[1] for c in self.calls if c[0] == "hearth-ops"],
                         ["backup", "verify", "verify"] * 2)
        self.assertFalse(any(cmd[:2] == ("hearthd", "init") for cmd in self.calls))

    def test_candidate_rejection_keeps_original_binary_and_backup(self):
        initial = self.install()
        self.calls.clear()
        upgrade = ["upgrade", "--bin-dir", str(self.fake_release("incompatible"))]
        token = m.operate(m.arguments(upgrade))["plan_sha256"]
        real_verify = m.verify

        def reject_candidate(release, *args):
            if release.name != initial:
                raise m.Refused("incompatible candidate")
            return real_verify(release, *args)

        with patch.object(m, "verify", side_effect=reject_candidate), \
                self.assertRaisesRegex(m.Refused, "incompatible candidate"):
            m.operate(m.arguments(upgrade + ["--apply", token, "--compatible-state",
                                            "--external-effects-quiesced"]))
        self.assertTrue((m.ETC / "maintenance").exists())
        self.assertEqual(m.installed()[2].name, initial)
        self.assertFalse(any(cmd[:2] == ("systemctl", "start") for cmd in self.calls))
        self.assertEqual(len(list((m.STATE / "receipts").iterdir())), 1)


if __name__ == "__main__":
    unittest.main()
