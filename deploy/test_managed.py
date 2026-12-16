"""Unprivileged tests. All system commands, identity lookups and chown are fakes."""
import copy
import datetime
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import hearth_managed as m


HERE = Path(__file__).resolve().parent


def example():
    spec = json.loads((HERE / "managed.example.json").read_text())
    spec.update(environment="0123456789abcdef" * 2, pool_guid="111",
                machine_id_sha256="a" * 64, admin_endpoint_id="b" * 64)
    spec["image"]["image_sha256"] = "c" * 64
    return spec


class ConfigTests(unittest.TestCase):
    def test_refusal_site_traces_only_operator_lines(self):
        try:
            m.require(False, "private input")
        except m.Refused as error:
            self.assertRegex(m.refusal_site(error), r"^hearth_managed\.py lines [0-9]+$")
        else:
            self.fail("expected an operator refusal")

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
        self.assertIn("ExecStartPre=/usr/bin/python3 -I /usr/local/lib/hearth/hearth_managed.py check\n", host)
        self.assertIn("ExecStartPost=/usr/bin/python3 -I /usr/local/lib/hearth/hearth_managed.py check --helper-ready", host)
        self.assertIn("--controller-user hearth", host)
        self.assertIn("/proc/sys/net/ipv6/conf", host)
        self.assertIn("--managed-config /etc/hearth/managed.json", host)
        self.assertIn("User=hearth", daemon)
        self.assertIn("Requires=hearth-host.service", daemon)
        self.assertIn("After=hearth-host.service", daemon)
        self.assertIn("ProtectSystem=strict", daemon)
        self.assertIn("BindReadOnlyPaths=/var/lib/hearth/controller/config.json "
                      "/var/lib/hearth/controller/identity.key /var/lib/hearth/controller/initialized", daemon)
        self.assertIn("CapabilityBoundingSet=\n", daemon)
        self.assertIn("backup --scheduled", backup)
        self.assertIn("TimeoutStartSec=90min", backup)
        self.assertIn("03:30:00 UTC", timer)
        self.assertIn("Persistent=false", timer)

    def test_subprocess_credentials_are_independent_of_unit_group(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "[]", "")) as run:
            m.pve("/nodes/pve-lab/status")
            self.assertEqual(run.call_args.kwargs["user"], 0)
            self.assertEqual(run.call_args.kwargs["group"], 0)
            self.assertEqual(run.call_args.kwargs["extra_groups"], [])
            m.run("hearthd", "inspect-offline", user=(995, 991))
            self.assertEqual(run.call_args.kwargs["user"], 995)
            self.assertEqual(run.call_args.kwargs["group"], 991)
            self.assertEqual(run.call_args.kwargs["extra_groups"], [])

    def test_systemctl_unknown_unit_only_accepted_during_fresh_probe(self):
        output = "LoadState=not-found\nActiveState=inactive\n"
        with patch.object(subprocess, "run") as run:
            for code in (0, 4):
                run.return_value = subprocess.CompletedProcess([], code, output, "")
                self.assertEqual(m.properties(m.HOST, "LoadState", "ActiveState", allow_missing=True),
                                 {"LoadState": "not-found", "ActiveState": "inactive"})
            with self.assertRaises(m.Refused):
                m.properties(m.HOST, "LoadState", "ActiveState")
            for code, bad in ((4, ""), (4, "LoadState=not-found"), (1, output),
                              (0, output + "ActiveState=active\n")):
                run.return_value = subprocess.CompletedProcess([], code, bad, "")
                with self.subTest(code=code, output=bad), self.assertRaises(m.Refused):
                    m.properties(m.HOST, "LoadState", "ActiveState", allow_missing=True)

    def test_account_matches_helper_resolver_and_is_exclusive(self):
        user = SimpleNamespace(pw_name="hearth", pw_uid=994, pw_gid=990,
                               pw_dir="/nonexistent", pw_shell="/usr/sbin/nologin")
        group = SimpleNamespace(gr_name="hearth", gr_gid=990, gr_mem=[])
        with patch.object(m, "trusted") as trusted, patch.object(m.os, "access", return_value=True), \
                patch.object(m.pwd, "getpwnam", return_value=user), \
                patch.object(m.grp, "getgrnam", return_value=group), \
                patch.object(m.pwd, "getpwall", return_value=[user]) as users, \
                patch.object(m.grp, "getgrall", return_value=[group]) as groups, \
                patch.object(m.os, "getgrouplist", return_value=[990]), \
                patch.object(m, "run", return_value="994") as run:
            self.assertEqual(m.account(), (994, 990))
            self.assertEqual([c.args[0] for c in trusted.call_args_list],
                             [Path("/usr/sbin/nologin"), Path("/usr/bin/id")])
            run.assert_called_once_with("/usr/bin/id", "-u", "hearth")
            run.return_value = "0"
            with self.assertRaises(m.Refused):
                m.account()
            run.return_value = "994"
            users.return_value.append(SimpleNamespace(pw_name="other", pw_uid=994, pw_gid=991))
            with self.assertRaises(m.Refused):
                m.account()
            users.return_value.pop()
            groups.return_value.append(SimpleNamespace(gr_name="shared", gr_gid=990))
            with self.assertRaises(m.Refused):
                m.account()

    def test_socket_readiness_waits_for_chmod_and_refuses_bad_ownership(self):
        directory = SimpleNamespace(st_gid=990, st_mode=stat.S_IFDIR | 0o750)

        def socket(mode=0o660, owner=0, group=990):
            return SimpleNamespace(st_mode=stat.S_IFSOCK | mode, st_uid=owner, st_gid=group)

        with patch.object(m, "SOCKET") as path, patch.object(m, "trusted", return_value=directory), \
                patch.object(m, "host_response") as response, patch.object(m.time, "sleep"):
            path.lstat.side_effect = [FileNotFoundError(), socket(0o700), socket()]
            m.helper_ready("release", {}, 990)
            response.assert_called_once_with("release", {}, "health")
            for bad in (socket(0o666), socket(owner=10), socket(group=11)):
                path.lstat.side_effect = [bad]
                with self.assertRaises(m.Refused):
                    m.helper_ready("release", {}, 990)
            directory.st_mode = stat.S_IFDIR | 0o770
            path.lstat.side_effect = [socket()]
            with self.assertRaises(m.Refused):
                m.helper_ready("release", {}, 990)
            self.assertEqual(response.call_count, 1)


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
        self.backup_result = "success"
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
        self.key_bytes = b"disposable test key".ljust(32, b"!")
        self.uid, self.gid = 994, 990
        self.processes = {}
        self.receipts = {}
        self.lab_marker = None
        self.mock("KVM", new=Mock(is_char_device=Mock(return_value=True)))
        for name in ("ETC", "LIB", "STATE", "CACHE", "BACKUPS", "SYSTEM", "SOCKET",
                     "PROC", "LAB_ID", "LAB_BASE_ID"):
            self.mock(name, new=self.root / name)
        m.SYSTEM.mkdir()
        m.PROC.mkdir()
        self.mock("run", side_effect=self.run_command)
        self.mock("discover", side_effect=lambda: copy.deepcopy(self.facts))
        self.mock("new_host", side_effect=lambda: m.absent(m.ETC))
        self.mock("account", return_value=(self.uid, self.gid))
        self.mock("helper_ready", side_effect=lambda *a: m.host_response(a[0], a[1], "health"))
        self.mock("trusted", side_effect=lambda p, directory=False: p.lstat())
        real_private = m.private
        self.mock("private", side_effect=lambda p, uid=0, directory=False:
                  real_private(p, os.getuid(), directory))
        real_read = m.read_private
        self.mock("read_private", side_effect=lambda p, uid, limit: real_read(p, os.getuid(), limit))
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
                unit = argv[-1]
                properties = {"FragmentPath": str(m.SYSTEM / unit), "DropInPaths": "",
                              "NeedDaemonReload": "no", "LoadState": "loaded",
                              "ActiveState": "active" if unit in self.processes else "inactive",
                              "MainPID": self.processes.get(unit, 0), "Result": "success",
                              "ExecMainExitTimestamp": ""}
                if unit == "hearth-backup.service":
                    properties.update(Result=self.backup_result, ExecMainExitTimestamp="2026-12-16 03:30 UTC")
                self.assertIn("--all", argv)
                keys = argv[-2].split("=", 1)[1].split(",")
                return "\n".join(f"{key}={properties[key]}" for key in reversed(keys))
            if command == "stop":
                self.processes.pop(argv[2], None)
            if command == "start":
                unit = argv[2]
                pid = len(list(m.PROC.iterdir())) + 123
                self.processes[unit] = pid
                proc = m.PROC / str(pid)
                proc.mkdir()
                uid = 0 if unit == m.HOST else self.uid
                (proc / "status").write_text("Name:\tfixture\nUid:" + f"\t{uid}" * 4 +
                                             "\nGid:" + f"\t{self.gid}" * 4 + "\n")
                (proc / "exe").symlink_to((m.LIB / "current").readlink() / unit.split(".")[0])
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
                if "org.pve-dev:lab" in argv:
                    self.assertEqual(argv[-1], "labpool")
                    return self.lab_marker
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
                    "resources": {"unsettled_jobs": self.jobs,
                                  "owners": {self.spec["admin_user"]: {"ready": True}}}}
            data["resources"]["binding"] = copy.deepcopy(data["binding"])
            if not self.attested:
                data["binding"]["pool_guid"] = "999"
            return json.dumps(data)
        if name == "hearth":
            self.assertEqual(command, "identity")
            return json.dumps({"endpoint_id": self.server})
        if name == "hearthd":
            binding = {"environment": cfg["environment"], "managed": cfg["binding"], "backend": "managed",
                       "disk_capacity_mib": self.spec["capacity_mib"],
                       "min_memory_capacity_mib": self.spec["min_memory_capacity_mib"],
                       "guest_images": [self.spec["image"]["image_sha256"]]}
            if command == "init":
                self.assertEqual(argv[argv.index("--admin") + 1], self.spec["admin_endpoint_id"])
                self.assertEqual(argv[argv.index("--backend") + 1], "managed")
                controller = m.STATE / "controller"
                m.mkdir(controller)
                for entry in m.CONTROLLER:
                    if entry == "identity.key":
                        key = controller / entry
                        key.write_bytes(self.key_bytes)
                        key.chmod(0o600)
                        continue
                    m.new_file(controller / entry, {"binding": binding, "host_socket": str(m.SOCKET),
                                                    "schema": 1, "network": self.spec["network"],
                                                    "port": self.spec["port"]})
                return '{"initialized":true}'
            self.assertEqual(kwargs["user"], (self.uid, self.gid))
            return json.dumps({"binding": binding, "operations": self.operations, "server_id": self.server})
        if name == "hearth-ops":
            self.assertIn("--expected-pool-guid", argv)
            self.assertIn("--expected-environment", argv)
            self.assertIn("--expected-server", argv)
            if command == "backup":
                self.assertIn("--external-effects-quiesced", argv)
                bundle = Path(argv[argv.index("--output") + 1])
                m.mkdir(bundle)
                m.new_file(bundle / "bundle.json", self.operations)
                self.receipts[bundle] = {"schema": 1, "payload_sha256": m.fingerprint(self.operations),
                                         "controller_revision": len(self.operations) + 3,
                                         "helper_sequence": len(self.operations) * 2,
                                         "operation_count": len(self.operations), "quarantined": False,
                                         "activates_workers": False, "server_id": self.server,
                                         "pool_guid": "111", "environment": self.spec["environment"]}
            elif command == "verify":
                bundle = Path(argv[argv.index("--bundle") + 1])
                self.assertEqual(argv[argv.index("--expected-bundle") + 1], m.digest(bundle / "bundle.json"))
                if not self.verify_ok:
                    raise m.Refused("fixture verification failure")
            else:
                self.fail("unexpected ops command")
            return json.dumps(self.receipts[bundle])
        self.fail(f"unexpected command {argv}")

    def install(self):
        result = m.install(m.install_plan(self.spec, self.bin), self.bin, self.spec)
        self.assertEqual(result["descriptor"]["endpoint"]["id"], self.server)
        return result["release"]

    def prepare_lab(self):
        self.spec.update(node="pve-lab", pool="labpool")
        self.facts.update(node="pve-lab", pools={"labpool": self.facts["pools"]["rpool"]},
                          vm_ids_in_use=[])
        self.datasets = ["labpool", "labpool/people"]
        self.lab_marker = self.spec["environment"]
        for path, value in ((m.LAB_ID, self.lab_marker), (m.LAB_BASE_ID, "d" * 32)):
            path.write_text(value + "\n")
            path.chmod(0o600)
        m.KVM.is_char_device.return_value = False

    def test_explicit_sealed_lab_only_without_kvm(self):
        self.prepare_lab()
        spec_path = self.root / "spec"
        m.new_file(spec_path, self.spec)
        cli = ["install", "--spec", str(spec_path), "--bin-dir", str(self.bin)]
        with patch.object(m.sys, "platform", "linux"), patch.object(m.os, "geteuid", return_value=0), \
                patch.object(m.os, "umask"):
            with self.assertRaisesRegex(m.Refused, "KVM"):
                m.main(cli)
            dry = m.main(cli + ["--lab-maintenance-only"])
            self.assertTrue(dry["plan"]["lab_maintenance_only"])
            binding = dry["plan"]["managed"]["binding"]
            self.assertEqual(binding["scope"]["vm_ids"], [9201, 9202])
            self.assertEqual(binding["scope"]["limits"]["disk_mib"], 4096)
            self.assertEqual(binding["scope"]["limits"]["budget_mib"], 4096)
            self.assertLessEqual(binding["admin_policy"]["budget_mib"], 4096)
            self.assertEqual(self.spec["limits"]["budget_mib"], 24576)
            apply = cli + ["--apply", dry["plan_sha256"]]
            m.KVM.is_char_device.return_value = True
            with self.assertRaisesRegex(m.Refused, "review digest"):
                m.main(apply)
            m.KVM.is_char_device.return_value = False
            m.LAB_BASE_ID.write_text("e" * 32 + "\n")
            with self.assertRaisesRegex(m.Refused, "review digest"):
                m.main(apply + ["--lab-maintenance-only"])
            self.assertFalse(m.ETC.exists())
            m.LAB_BASE_ID.write_text("d" * 32 + "\n")
            result = m.main(apply + ["--lab-maintenance-only"])
        self.assertIs(result["installed"]["lab_maintenance_only"], True)
        self.assertEqual(result["descriptor"]["network"], "loopback")
        self.assertTrue(m.operate(m.arguments(["check", "--helper-ready"]))["checked"])
        m.operate(m.arguments(["backup", "--external-effects-quiesced"]))
        self.assertFalse(any(c[0] == "qm" for c in self.calls))
        self.facts["vm_ids_in_use"] = [101]
        with self.assertRaisesRegex(m.Refused, "inventory"):
            m.operate(m.arguments(["check"]))
        self.facts["vm_ids_in_use"] = []
        self.lab_marker = "e" * 32
        with self.assertRaisesRegex(m.Refused, "identity"):
            m.operate(m.arguments(["status"]))

    def test_lab_maintenance_rejects_unsealed_or_unsafe_hosts_before_install(self):
        self.prepare_lab()

        def plan():
            return m.install_plan(self.spec, self.bin, lab_maintenance_only=True)

        for key, bad in (("node", "pve1"), ("pool", "rpool"), ("network", "direct"),
                         ("admin_only_mutations", False), ("environment", "a" * 32)):
            with self.subTest(field=key), patch.dict(self.spec, {key: bad}), self.assertRaises(m.Refused):
                plan()
        for key, bad in (("node", "unrelated"), ("vm_ids_in_use", [101])):
            with patch.dict(self.facts, {key: bad}), self.assertRaises(m.Refused):
                plan()
        with patch.object(self, "lab_marker", "9" * 32), self.assertRaises(m.Refused):
            plan()
        for path in (m.LAB_ID, m.LAB_BASE_ID):
            old = path.read_bytes()
            path.chmod(0o644)
            with self.assertRaises(m.Refused):
                plan()
            path.chmod(0o600)
            path.write_text("invalid-seal")
            with self.assertRaises(m.Refused):
                plan()
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                plan()
            path.write_bytes(old)
            path.chmod(0o600)
        self.assertFalse(m.ETC.exists())

    def test_real_mode_still_requires_kvm_and_preserves_direct_spec(self):
        self.prepare_lab()
        self.spec.update(network="direct", admin_only_mutations=False)
        with self.assertRaisesRegex(m.Refused, "KVM"):
            m.install_plan(self.spec, self.bin)
        m.KVM.is_char_device.return_value = True
        self.install()
        pins, config, release = m.installed()
        self.assertFalse(pins["lab_maintenance_only"])
        self.assertFalse(config["binding"]["admin_only_mutations"])
        self.assertEqual(config["binding"]["scope"]["limits"], self.spec["limits"])
        self.assertEqual(m.running(pins, release)["network"], "direct")
        proc = m.PROC / str(self.processes[m.DAEMON])
        (proc / "status").write_text("Uid:\t0\t0\t0\t0\nGid:\t990\t990\t990\t990\n")
        with self.assertRaisesRegex(m.Refused, "unexpected running process"):
            m.operate(m.arguments(["backup", "--external-effects-quiesced"]))
        self.assertFalse((m.ETC / "maintenance").exists())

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
        key = m.STATE / "controller/identity.key"
        key.write_bytes(b"x" * 32)
        with self.assertRaisesRegex(m.Refused, "server identity"):
            m.installed()
        key.write_bytes(self.key_bytes)
        marker = m.STATE / "helper" / "restore-review-required"
        marker.symlink_to("missing")
        with self.assertRaisesRegex(m.Refused, "restore-review-required"):
            m.installed()
        marker.unlink()
        (m.SYSTEM / m.DAEMON).write_text("changed")
        with self.assertRaisesRegex(m.Refused, "unit or operator"):
            m.installed()

    def test_service_startup_verifies_the_bootstrap_key_without_switching_user(self):
        self.install()
        self.assertEqual(sum(call[:2] == ("hearth", "identity") for call in self.calls), 1)
        m.run.reset_mock()
        with patch.object(m, "check_image", wraps=m.check_image) as verify_image:
            self.assertTrue(m.operate(m.arguments(["check"]))["checked"])
            verify_image.assert_called_once()
            self.assertTrue(m.operate(m.arguments(["check", "--helper-ready"]))["checked"])
            verify_image.assert_called_once()
            image = verify_image.call_args.args[0]
            image.chmod(0o600)
            with self.assertRaisesRegex(m.Refused, "writable cache"):
                m.operate(m.arguments(["check", "--helper-ready"]))
            image.chmod(0o400)
        self.assertTrue(all(call.kwargs.get("user") is None for call in m.run.call_args_list))
        self.assertFalse(any(Path(call.args[0]).name == "hearth" for call in m.run.call_args_list))
        self.assertNotIn("key_sha256", json.dumps(m.operate(m.arguments(["status"]))))
        pin = m.ETC / "identity.json"
        self.assertEqual(stat.S_IMODE(pin.stat().st_mode), 0o600)
        self.assertEqual(m.read_json(pin), {"server_id": self.server,
                                            "key_sha256": m.hashlib.sha256(self.key_bytes).hexdigest()})
        pin.write_bytes(m.encoded(dict(m.read_json(pin), server_id="e" * 64)))
        with self.assertRaisesRegex(m.Refused, "server identity"):
            m.operate(m.arguments(["check"]))
        pin.unlink()
        with self.assertRaises(FileNotFoundError):
            m.operate(m.arguments(["check"]))

    def test_controller_identity_must_remain_a_private_single_link_32_byte_file(self):
        self.install()
        key = m.STATE / "controller/identity.key"
        for count in (0, 31, 33):
            key.write_bytes(b"x" * count)
            with self.subTest(count=count), self.assertRaises(m.Refused):
                m.installed()
        key.write_bytes(self.key_bytes)
        key.chmod(0o644)
        with self.assertRaises(m.Refused):
            m.installed()
        key.chmod(0o600)
        other = self.root / "linked-key"
        os.link(key, other)
        with self.assertRaises(m.Refused):
            m.installed()
        key.unlink()
        key.symlink_to(other)
        with self.assertRaises(m.Refused):
            m.installed()

    def test_unreviewed_controller_image_list_is_refused_before_stopping(self):
        self.install()
        cfg = m.STATE / "controller" / "config.json"
        data = m.read_json(cfg)
        data["binding"]["guest_images"] = ["1" * 64]
        cfg.write_bytes(m.encoded(data))
        self.calls.clear()
        with self.assertRaisesRegex(m.Refused, "controller configuration drift"):
            m.operate(m.arguments(["backup", "--external-effects-quiesced"]))
        self.assertFalse(any(cmd[:2] == ("systemctl", "stop") for cmd in self.calls))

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
        self.backup_result = "exit-code"
        status = m.operate(m.arguments(["status"]))
        self.assertEqual(status["scheduled_backup"]["Result"], "exit-code")

    def test_admin_timeout_keeps_verified_services_and_opted_in_timer_enabled(self):
        self.spec["exclusive_daily_backup_window"] = True
        with patch.object(m, "wait_for", side_effect=[None, m.Refused("administrator timeout")]), \
                self.assertRaisesRegex(m.Refused, "administrator timeout"):
            self.install()
        self.assertEqual(set(self.processes), {m.HOST, m.DAEMON})
        self.assertIn(("systemctl", "enable", m.HOST, m.DAEMON), self.calls)
        self.assertIn(("systemctl", "enable", "--now", m.TIMER), self.calls)

    def test_quiescence_recognizes_tools_and_scripts_but_ignores_unrelated_arguments(self):
        self.procs = "init /sbin/init\nvim vim /tmp/dd\nman man zfs\npython3 python3 watch.py qm"
        m.quiescent("pve1")
        for command in ("qm qm status 9201", "perl /usr/bin/perl -w /usr/sbin/qm start 9201",
                        "perl /usr/sbin/qmrestore backup 9202", "copy /bin/dd if=boot",
                        "zfs /usr/sbin/zfs snapshot tank@daily", "sh /bin/sh -e /sbin/vzdump"):
            self.procs = "init /sbin/init\n" + command
            with self.subTest(command=command), self.assertRaises(m.Busy):
                m.quiescent("pve1")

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

    def test_scheduled_backup_needs_reviewed_opt_in_even_inside_window(self):
        self.install()
        self.calls.clear()
        scheduled = m.arguments(["backup", "--scheduled"])
        with patch.object(m.datetime, "datetime", wraps=datetime.datetime) as clock:
            clock.now.return_value = datetime.time(3, 31)
            with self.assertRaisesRegex(m.Refused, "approved window"):
                m.operate(scheduled)
            path = m.ETC / "installed.json"
            pins = m.read_json(path)
            pins["exclusive_daily_backup_window"] = True
            path.write_bytes(m.encoded(pins))
            with self.assertRaisesRegex(m.Refused, "install plan drift"):
                m.operate(scheduled)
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

    def test_busy_after_helper_stop_restores_same_pair_without_export(self):
        original = self.install()
        self.calls.clear()
        def during_stop(*args, **kwargs):
            result = self.run_command(*args, **kwargs)
            if args[:3] == ("systemctl", "stop", m.HOST):
                self.procs = "zfs zfs get available,used"
            return result
        m.run.side_effect = during_stop
        with self.assertRaisesRegex(m.Busy, "storage or VM command"):
            m.operate(m.arguments(["backup", "--external-effects-quiesced"]))
        self.assertEqual([x[2] for x in self.calls if x[:2] == ("systemctl", "start")], [m.HOST, m.DAEMON])
        self.assertEqual(m.operate(m.arguments(["status"]))["release"], original)
        self.assertFalse((m.ETC / "maintenance").exists())
        self.assertFalse(list(m.BACKUPS.iterdir()))
        self.assertFalse(list((m.STATE / "receipts").iterdir()))

    def test_late_busy_does_not_reopen_across_drift(self):
        self.install()
        def during_stop(*args, **kwargs):
            result = self.run_command(*args, **kwargs)
            if args[:3] == ("systemctl", "stop", m.HOST):
                self.tasks = [{"upid": "external"}]
                (m.ETC / "maintenance").write_bytes(m.encoded({}))
            return result
        m.run.side_effect = during_stop
        with self.assertRaisesRegex(m.Refused, "installation drift"):
            m.operate(m.arguments(["backup", "--external-effects-quiesced"]))
        self.assertTrue((m.ETC / "maintenance").exists())
        self.assertFalse(self.processes)
        self.assertFalse(self.receipts)

    def test_inspection_timeout_leaves_stopped_resumable_pair(self):
        original = self.install()
        with patch.object(m, "offline", side_effect=subprocess.TimeoutExpired("inspect-offline", 300)), \
                self.assertRaises(subprocess.TimeoutExpired):
            m.operate(m.arguments(["backup", "--external-effects-quiesced"]))
        self.assertTrue((m.ETC / "maintenance").exists())
        self.assertFalse(self.processes)
        self.procs = "zfs zfs get available"
        with self.assertRaises(m.Busy):
            self.resume()
        self.assertFalse(self.processes)
        self.assertFalse(self.receipts)
        self.procs = "init /sbin/init"
        self.assertEqual(self.resume()["release"], original)
        self.assertEqual(set(self.processes), {m.HOST, m.DAEMON})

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

    def test_backup_must_cover_every_offline_operation_before_switching(self):
        initial = self.install()
        upgrade = ["upgrade", "--bin-dir", str(self.fake_release("v2"))]
        token = m.operate(m.arguments(upgrade))["plan_sha256"]
        self.calls.clear()
        real_offline = m.offline

        def stale_export(*args):
            count = real_offline(*args)
            self.operations = []
            return count

        with patch.object(m, "offline", side_effect=stale_export), \
                self.assertRaisesRegex(m.Refused, "operation count"):
            m.operate(m.arguments(upgrade + ["--apply", token, "--compatible-state",
                                            "--external-effects-quiesced"]))
        self.assertEqual(m.installed()[2].name, initial)
        self.assertTrue((m.ETC / "maintenance").exists())
        self.assertFalse(any(cmd[:2] == ("systemctl", "start") for cmd in self.calls))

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
        self.operations.append({"status": "verified", "kind": "create_guest", "vm_id": 9201})
        upgraded = m.operate(m.arguments(upgrade + approved + confirm))
        self.assertEqual(upgraded["receipt"]["operation_count"], 2)
        self.assertEqual(m.installed()[2].name, review["plan"]["to"])
        self.operations.append({"status": "verified", "kind": "delete", "vm_id": 9201})
        with self.assertRaises(m.Refused):
            m.operate(m.arguments(["rollback", "--release", "f" * 64]))
        rollback = ["rollback", "--release", initial]
        token = m.operate(m.arguments(rollback))["plan_sha256"]
        rolled_back = m.operate(m.arguments(rollback + ["--apply", token] + confirm))
        self.assertEqual(rolled_back["receipt"]["operation_count"], 3)
        self.assertNotEqual(rolled_back["receipt"]["payload_sha256"], upgraded["receipt"]["payload_sha256"])
        self.assertEqual(rolled_back["release"], upgraded["candidate"])
        self.assertEqual(rolled_back["candidate"], initial)
        self.assertEqual(m.installed()[2].name, initial)
        self.assertEqual(len(list(m.BACKUPS.iterdir())), 2)
        self.assertEqual([c[1] for c in self.calls if c[0] == "hearth-ops"],
                         ["backup", "verify", "verify"] * 2)
        self.assertFalse(any(cmd[:2] == ("hearthd", "init") for cmd in self.calls))

    def interrupt_switch(self, command, point):
        review = m.operate(m.arguments(command))
        plan = review["plan"]
        apply = m.arguments(command + ["--apply", review["plan_sha256"], "--compatible-state",
                                       "--external-effects-quiesced"])
        activate, replace = m.activate, m.replace_json

        def switch(*args):
            if point == "before_link":
                raise InterruptedError
            activate(*args)
            if point == "after_metadata":
                raise InterruptedError

        def publish(path, value):
            if path == m.ETC / "active.json" and point == "after_link":
                raise InterruptedError
            replace(path, value)

        with patch.object(m, "activate", side_effect=switch), \
                patch.object(m, "replace_json", side_effect=publish), self.assertRaises(InterruptedError):
            m.operate(apply)
        self.assertFalse(self.processes)
        self.assertTrue((m.ETC / "maintenance").is_file())
        self.assertEqual((m.LIB / "current").readlink().name,
                         plan["from"] if point == "before_link" else plan["to"])
        self.assertEqual(m.read_json(m.ETC / "active.json")["release"],
                         plan["to"] if point == "after_metadata" else plan["from"])
        return plan

    def resume(self):
        return m.operate(m.arguments(["resume", "--external-effects-quiesced"]))

    def test_interrupted_upgrade_and_rollback_resume_on_either_side_of_commit(self):
        initial = self.install()
        upgrade = ["upgrade", "--bin-dir", str(self.fake_release("v2"))]
        rollback = ["rollback", "--release", initial]
        self.operations.append({"status": "verified", "kind": "create_guest", "vm_id": 9201})
        for point, commands in (("before_link", [upgrade]), ("after_link", [upgrade]),
                                ("before_link", [rollback]), ("after_link", [rollback]),
                                ("after_metadata", [upgrade, rollback])):
            for command in commands:
                with self.subTest(point=point, action=command[0]):
                    plan = self.interrupt_switch(command, point)
                    if point == "after_link":
                        with self.assertRaisesRegex(m.Refused, "pointer drift"):
                            m.operate(m.arguments(["check"]))
                    count = len(self.receipts)
                    expected = plan["from"] if point == "before_link" else plan["to"]
                    result = self.resume()
                    self.assertEqual(result["release"], expected)
                    self.assertEqual(result["receipt"]["operation_count"], 2)
                    self.assertEqual(len(self.receipts), count + 1)
                    self.assertFalse((m.ETC / "maintenance").exists())
                    self.assertEqual(set(self.processes), {m.HOST, m.DAEMON})
                    self.assertEqual(m.operate(m.arguments(["status"]))["release"], expected)
                    if point != "before_link":
                        self.assertEqual(m.read_json(m.ETC / "active.json")["previous"], plan["from"])

    def test_resume_requires_original_receipt_clean_workers_and_matching_release(self):
        self.install()
        plan = self.interrupt_switch(["upgrade", "--bin-dir", str(self.fake_release("v2"))], "after_link")
        active = m.ETC / "active.json"
        original = active.read_bytes()
        receipt = next((m.STATE / "receipts").iterdir())
        saved = receipt.read_bytes()
        receipt.write_bytes(m.encoded(dict(m.read_json(receipt), candidate="a" * 64)))
        with self.assertRaisesRegex(m.Refused, "receipt changed"):
            self.resume()
        receipt.write_bytes(saved)
        self.verify_ok = False
        with self.assertRaisesRegex(m.Refused, "verification failure"):
            self.resume()
        self.verify_ok = True
        self.processes[m.HOST] = 123
        with self.assertRaisesRegex(m.Refused, "cleanly stopped"):
            self.resume()
        self.processes.clear()
        active.write_bytes(m.encoded({"release": plan["from"], "previous": "3" * 64}))
        with self.assertRaisesRegex(m.Refused, "unrecognized interrupted"):
            self.resume()
        active.write_bytes(original)
        key = m.release_path(plan["to"]) / "hearth"
        binary = key.read_bytes()
        key.write_bytes(binary + b"changed")
        with self.assertRaisesRegex(m.Refused, "binary or release pointer drift"):
            self.resume()
        key.write_bytes(binary)
        self.assertEqual(active.read_bytes(), original)
        self.assertTrue((m.ETC / "maintenance").exists())
        self.assertEqual(len(self.receipts), 1)
        self.assertFalse(self.processes)
        self.assertEqual(self.resume()["release"], plan["to"])

    def test_interrupted_resume_rechecks_journals_and_remains_retryable(self):
        self.install()
        plan = self.interrupt_switch(["upgrade", "--bin-dir", str(self.fake_release("v2"))], "after_link")
        self.operations.append({"status": "verified"})
        with self.assertRaisesRegex(m.Refused, "journals changed"):
            self.resume()
        self.operations.pop()
        with patch.object(m, "replace_json", side_effect=InterruptedError), self.assertRaises(InterruptedError):
            self.resume()
        self.assertFalse(self.processes)
        self.assertEqual(m.read_json(m.ETC / "active.json")["release"], plan["from"])
        self.assertEqual(self.resume()["release"], plan["to"])

    def test_interrupted_copy_can_be_staged_again_without_publishing_partial_build(self):
        initial = self.install()
        upgrade = ["upgrade", "--bin-dir", str(self.fake_release("v2"))]
        review = m.operate(m.arguments(upgrade))
        args = m.arguments(upgrade + ["--apply", review["plan_sha256"], "--compatible-state",
                                      "--external-effects-quiesced"])
        with patch.object(m.shutil, "copyfileobj", side_effect=InterruptedError), self.assertRaises(InterruptedError):
            m.operate(args)
        self.assertFalse(m.release_path(review["plan"]["to"]).exists())
        self.assertEqual(self.resume()["release"], initial)
        self.assertEqual(m.operate(args)["candidate"], review["plan"]["to"])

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
        self.assertEqual(self.resume()["release"], initial)
        staged = m.release_path(m.fingerprint(m.binaries(Path(upgrade[-1])))) / "hearth"
        good = staged.read_bytes()
        staged.write_bytes(good + b"changed")
        with self.assertRaisesRegex(m.Refused, "staged release differs"):
            m.operate(m.arguments(upgrade))
        staged.write_bytes(good)
        retry = m.operate(m.arguments(upgrade))
        self.assertEqual(retry["plan_sha256"], token)
        self.assertEqual(m.operate(m.arguments(upgrade + ["--apply", token, "--compatible-state",
                                                          "--external-effects-quiesced"]))["candidate"],
                         retry["plan"]["to"])

    def test_offline_rollback_after_failed_start_is_reviewed_and_preserves_current_journals(self):
        initial = self.install()
        upgrade = ["upgrade", "--bin-dir", str(self.fake_release("v2"))]
        approve = ["--compatible-state", "--external-effects-quiesced"]
        reviewed = m.operate(m.arguments(upgrade))
        with patch.object(m, "start_pair", side_effect=m.Refused("new helper failed to start")), \
                self.assertRaisesRegex(m.Refused, "new helper"):
            m.operate(m.arguments(upgrade + ["--apply", reviewed["plan_sha256"]] + approve))
        self.assertFalse(self.processes)
        self.assertFalse((m.ETC / "maintenance").exists())
        rollback = ["rollback", "--offline", "--release", initial]
        with self.assertRaisesRegex(m.Refused, "last release"):
            m.operate(m.arguments(rollback[:-1] + ["b" * 64]))
        self.operations.append({"status": "verified"})
        self.calls.clear()
        plan = m.operate(m.arguments(rollback))
        self.assertTrue(plan["plan"]["offline"])
        self.assertEqual(len(self.receipts), 1)
        online = dict(plan["plan"])
        del online["offline"]
        with self.assertRaisesRegex(m.Refused, "review digest"):
            m.operate(m.arguments(rollback + ["--apply", m.fingerprint(online)] + approve))
        apply = m.arguments(rollback + ["--apply", plan["plan_sha256"]] + approve)
        self.processes[m.HOST] = 123
        with self.assertRaisesRegex(m.Refused, "cleanly stopped"):
            m.operate(apply)
        self.processes.clear()
        self.tasks = [{"upid": "other"}]
        with self.assertRaises(m.Busy):
            m.operate(apply)
        self.tasks.clear()
        result = m.operate(apply)
        self.assertEqual(result["receipt"]["operation_count"], 2)
        self.assertEqual(result["release"], reviewed["plan"]["to"])
        self.assertEqual(result["candidate"], initial)
        self.assertEqual(len(self.receipts), 2)
        self.assertEqual(m.operate(m.arguments(["status"]))["release"], initial)
        self.assertEqual([cmd[1] for cmd in self.calls if cmd[0] == "hearth-ops"], ["backup", "verify", "verify"])


if __name__ == "__main__":
    unittest.main()
