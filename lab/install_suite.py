"""Qualify packaged managed services in one new, sealed disposable lab overlay."""
import concurrent.futures
import contextlib
import hashlib
import json
import re
import secrets
import subprocess
import time
import traceback

import guest_suite
import managed_suite
import probe_kvm
from control_suite import policy_request
from install_failure import VerificationError, failure_record, require, service_diagnostics
from install_release import (INPUT, SHA, VM_IDS, approve, fingerprint, fixture, install_plan,
                             read_release)


PACKAGE = INPUT + "/current"
PREVIOUS = INPUT + "/previous"
INSTALLER = "/usr/bin/python3 -I " + PACKAGE + "/deploy/hearth_managed.py"
LIB = "/usr/local/lib/hearth"
OP = "/usr/bin/python3 -I " + LIB + "/hearth_managed.py"
CLI = LIB + "/current/hearth"
SOCKET = "/run/hearth-host/host.sock"
PIN_FIELDS = ("environment", "server_id", "pool_guid")
# Exit at the real metadata rename inside the disposable overlay. The installed
# operator and service files stay byte-for-byte identical to the archive.
INTERRUPT_SWITCH = """import os, runpy, sys
def interrupt(event, args):
    if event == "os.rename" and args[1] == "/etc/hearth/active.json":
        os._exit(75)
sys.addaudithook(interrupt)
sys.argv.pop(0)
runpy.run_path(sys.argv[0], run_name="__main__")
"""
BRIDGE = """[Unit]
Description=Isolated disposable lab guest bridge
After=network.target zfs-import.target
Before=network-online.target
Wants=zfs-import.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/ip link add vmbr77 type bridge
ExecStart=/usr/sbin/ip address add 10.77.0.1/24 dev vmbr77
ExecStart=/usr/sbin/ip link set vmbr77 up
ExecStart=/bin/sh -ec 'echo 536870912 > /sys/module/zfs/parameters/zfs_arc_max'
[Install]
WantedBy=multi-user.target
"""


def prepare_overlay(lab, directory):
    base = lab.HOME / "base"
    parent = lab.HOME / "debian.qcow2"
    for path in (base / "build.json", base / "root.qcow2", parent):
        require(path.is_file() and not path.is_symlink(), "build the sealed disposable base first")
    stamp = json.loads((base / "build.json").read_text())
    inputs = (lab.ROOT / "lab/inputs.json").read_bytes() + (lab.ROOT / "lab/bootstrap.sh").read_bytes()
    require(stamp.get("schema") == 1 and stamp.get("seal_sha256") == lab.seal_digest()
            and stamp.get("inputs_digest") == hashlib.sha256(inputs).hexdigest()
            and stamp.get("debian") == lab.INPUTS and re.fullmatch("[0-9a-f]{32}", stamp["nonce"]),
            "expected an intact sealed lab base")
    lab.verify_packages(base, lab.package_lock())
    require(stamp.get("root_sha256") == lab.sealed_disk_digest(base / "root.qcow2"),
            "sealed root disk changed")
    lab.verify_image(parent)
    lab.space()
    lab.run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b",
             str(base / "root.qcow2"), str(directory / "root.qcow2")])
    lab.seed(directory, stamp["nonce"])
    for letter in ("a", "b"):
        lab.run(["qemu-img", "create", "-f", "qcow2", str(directory / f"data-{letter}.qcow2"), "16G"])
    return stamp["nonce"]


def prepare_image(lab, remote, nonce, pool):
    # Stage the lab's verified derivative OUTSIDE the installer's cache. The
    # operator must create the final read-only cache entry itself.
    image = lab.HOME / "debian.qcow2"
    with image.open("rb") as source:
        parent = hashlib.file_digest(source, "sha256").hexdigest()
    managed_suite.validate_pins(nonce, pool, parent)
    cache = "/var/lib/pve-dev-images"
    with image.open("rb") as source:
        remote(f"set -Ce; mkdir {cache}; cat >{cache}/{parent}.qcow2; chmod 0444 {cache}/{parent}.qcow2",
               stdin=source, timeout=600)
    prepared = remote(f"python3 -I - {nonce} {pool} {parent}",
                      input=(lab.ROOT / "lab/prepare_guest_image.py").read_text(), timeout=900)
    manifest = json.loads(prepared.stdout)
    digest = manifest["image_sha256"]
    managed_suite.validate_pins(nonce, pool, digest)
    require(manifest["schema"] == "pve-dev-lab-image/1"
            and manifest["recipe"] == "pve-dev-lab-boot-policy/2" and manifest["default_user"] == "dev"
            and manifest["timeout_seconds"] == 600 and manifest["environment"] == nonce
            and manifest["parent_sha256"] == parent and manifest["parent_image_unchanged"] is True
            and digest != parent and manifest["path"] == f"{cache}/{digest}.qcow2",
            "untrusted prepared guest image")
    remote(f"mv {cache}/{digest}.qcow2 {INPUT}/guest.qcow2")
    return digest


def validate_overlap(starts, quota):
    # Also require a live sample of the helper running both jobs (see power).
    # These are helper milestones recorded in the terminal controller receipts.
    require({op["owner"]: op["vm_id"] for op in starts} == VM_IDS
            and len(starts) == 2 and all(op["kind"] == "start" for op in starts)
            and quota["owner"] == "erin" and quota["kind"] == "update_user_policy",
            "power or storage receipt has the wrong scope")
    latest_start = max(op["progress"]["started_at"] for op in starts)
    ends = [op["progress"]["finished_at"] for op in starts]
    require(latest_start <= min(ends) and quota["progress"]["started_at"] >= max(ends),
            "expected overlapping power jobs followed by exclusive quota work")


def validate_review(review, receipt, state, stage):
    evidence = review["evidence"]
    originals = {"controller": "/var/lib/hearth/controller", "helper": "/var/lib/hearth/helper",
                 "simulated_world": None}
    require(SHA.fullmatch(review["review_sha256"]) and evidence["schema"] == 1
            and evidence["quarantined"] is True and evidence["activates_workers"] is False
            and evidence["physical_activation_supported"] is False and evidence["backend"] == "managed"
            and evidence["restored"] == stage and evidence["compared_with"] == originals
            and evidence["pins"] == {key: receipt[key] for key in PIN_FIELDS}
            and evidence["bundle_sha256"] == receipt["payload_sha256"]
            and all(evidence[k] == receipt[k] for k in ("controller_revision", "helper_sequence")),
            "review did not attest the quarantined pair and stopped originals")
    devices = [{k: row[k] for k in ("endpoint_id", "user_id", "revoked")} for row in state["devices"]]
    operations = {op["operation_id"]: {k: op[k] for k in ("operation_id", "kind", "vm_id", "status", "request_id")}
                  for op in state["operations"]}
    require(evidence["devices"] == devices and len(evidence["operations"]) == len(operations)
            and {op["operation_id"]: op for op in evidence["operations"]} == operations
            and len(evidence["jobs"]) == len(operations)
            and {job["operation_id"]: job["status"] for job in evidence["jobs"]}
            == {key: "verified" for key in operations}, "restored authority or journal history mismatch")


class Qualification:
    def __init__(self, lab, directory, nonce, timeout, package, previous, summary):
        self.lab = lab
        self.directory = directory
        self.private = directory / "private"
        self.nonce = nonce
        self.timeout = timeout
        self.package = package
        self.previous = previous
        self.summary = summary
        self.maintenance = summary["maintenance_only"]
        self.marker = None
        self.identities = {}
        self.receipts = set()

    def check(self, name):
        self.lab.space()
        self.lab.check_boot_health(self.directory, self.process)
        self.summary["checks"].append(name)
        self.lab.atomic_json(self.directory / "evidence/summary.json", self.summary)
        print(f"Packaged installation passed {name}", flush=True)

    def remote(self, command, *, allow_failure=False, timeout=90, **options):
        # Every command uses lab.ssh's isolated client config, pinned key and
        # loopback port. Guard subsequent connections too, including at reboot.
        guard = (f'test "$(hostname)" = pve-lab && test "$(cat /etc/pve-dev-lab-base-id)" = {self.base} '
                 f'&& test "$(cat /etc/pve-dev-lab-id)" = {self.marker} || exit 70; umask 077; ')
        options.setdefault("text", not isinstance(options.get("input"), bytes))
        result = self.lab.ssh(self.directory, guard + command, capture_output=True, timeout=timeout, **options)
        if result.returncode and (not allow_failure or result.returncode == 70):
            raise subprocess.CalledProcessError(result.returncode, command, stderr=result.stderr)
        return result

    def read(self, command, **options):
        return json.loads(self.remote(command, **options).stdout)

    def capture_services(self):
        # Only the disposable guest can see these journals. Capture before
        # lab.boot shuts it down. Preserve the original failure on SSH errors.
        for unit in ("hearth-initialize.service", "hearth-host.service", "hearthd.service"):
            try:
                result = self.remote(
                    f"systemctl show -p ExecStartPre,ExecStart,ExecStartPost {unit}; "
                    f"journalctl -b --no-pager -o cat -n 60 -u {unit}",
                    timeout=15, allow_failure=True)
                (self.private / f"{unit}.log").write_text(result.stdout)
                details = service_diagnostics(result.stdout)
                if details:
                    self.summary.setdefault("services", {})[unit] = details
            except (OSError, subprocess.SubprocessError, UnicodeError):
                break

    def expect_refusal(self, command, reason):
        result = self.remote(command, allow_failure=True, timeout=600)
        if result.returncode and (result.returncode != 1 or reason not in result.stderr):
            raise subprocess.CalledProcessError(result.returncode, command, stderr=result.stderr)
        require(result.returncode == 1, "expected an explicit refusal from offline maintenance")

    def prepare(self, base):
        self.base = self.marker = base
        self.lab.ready(self.directory, self.process, self.timeout)
        self.remote("test -f /etc/cloud/cloud-init.disabled && "
                    "systemctl is-active --quiet pve-lab-ssh-identity.service")
        if not self.maintenance:
            capability = self.read("python3 -I -", input=probe_kvm.PROBE, timeout=45)
            require(capability["supported"] is True, "install-test requires nested VM and vCPU creation")
            self.check("nested_kvm_probed")
        require(self.read("pvesh get /cluster/resources --type vm --output-format json") == [],
                "expected empty disposable VM inventory")
        self.remote(f"echo {self.nonce} >/etc/pve-dev-lab-id")
        self.marker = self.nonce
        self.remote(f"python3 -I - {self.nonce}", input=(self.lab.ROOT / "lab/setup.py").read_text(),
                    timeout=180)
        self.pool = self.remote("zpool get -Hp -o value guid labpool").stdout.strip()
        self.machine = self.remote("sha256sum /etc/machine-id").stdout.split()[0]
        managed_suite.validate_pins(self.nonce, self.pool, self.machine)
        self.verify_host()
        self.remote("set -Ce; cat >/etc/systemd/system/lab-install-bridge.service; "
                    "systemctl daemon-reload; systemctl enable --now lab-install-bridge.service", input=BRIDGE)
        self.remote(f"mkdir {INPUT}")
        self.image = prepare_image(self.lab, self.remote, self.nonce, self.pool)
        self.package.stage(self.remote, PACKAGE)
        self.previous.stage(self.remote, PREVIOUS)
        self.check("pinned_overlay_mirror_bridge_image_and_packages")

    def verify_host(self):
        self.remote(f'test "$(zpool get -Hp -o value guid labpool)" = {self.pool} && '
                    f'test "$(zfs get -Hp -o value org.pve-dev:lab labpool)" = {self.nonce} && '
                    f'echo "{self.machine}  /etc/machine-id" | sha256sum -c -')

    def install(self):
        for name in (*managed_suite.OWNERS, "retired"):
            endpoint = self.read(f"{PACKAGE}/bin/hearth --json identity new --path {INPUT}/{name}.key")
            key = endpoint["endpoint_id"]
            require(SHA.fullmatch(key) and key not in self.identities.values(), "invalid device identity")
            self.identities[name] = key
        spec, self.config = fixture(self.nonce, self.pool, self.machine, self.image, self.identities["erin"],
                                    maintenance_only=self.maintenance)
        self.remote(f"set -C; cat >{INPUT}/spec.json", input=json.dumps(spec))
        facts = self.read(INSTALLER + " discover")
        expected = install_plan(spec, self.config, facts, self.package, self.previous, self.base)
        command = f"{INSTALLER} install --spec {INPUT}/spec.json --bin-dir {PREVIOUS}/bin"
        if self.maintenance:
            command += " --lab-maintenance-only"
        token = approve(self.read(command, timeout=300), expected)
        self.remote("test ! -e /etc/hearth && test ! -e /var/lib/hearth && test ! -e /usr/local/lib/hearth")
        installed = self.read(f"{command} --apply {token}", timeout=self.timeout)
        self.pins = installed["installed"]
        self.server = self.pins["server_id"]
        root = self.config["binding"]["scope"]["root_dataset"]
        guid = self.remote(f"zfs get -Hp -o value guid {root}").stdout.strip()
        managed_suite.validate_pins(self.nonce, guid, self.server)
        self.config["binding"]["scope"]["root_guid"] = guid
        require(installed["release"] == self.previous.release_id
                and self.pins["environment"] == self.nonce and self.pins["pool_guid"] == self.pool
                and self.pins["plan_sha256"] == token and self.pins["managed_sha256"] == fingerprint(self.config)
                and self.pins["lab_maintenance_only"] is self.maintenance
                and all(self.pins[k] == expected[k] for k in ("network", "port", "operator_sha256",
                        "unit_sha256", "admin_endpoint_id", "exclusive_daily_backup_window")),
                "installed pins differ from reviewed plan")
        self.services(self.previous)
        descriptor = self.read(OP + " descriptor")
        require(descriptor == installed["descriptor"] and descriptor["endpoint"]["id"] == self.server
                and descriptor["environment"] == self.nonce and descriptor["network"] == "loopback",
                "descriptor identity or network mismatch")
        self.remote(f"set -C; cat >{INPUT}/server.json", input=json.dumps(descriptor))
        for name in self.identities:
            self.remote(f"{CLI} profile --identity {INPUT}/{name}.key --server {INPUT}/server.json "
                        f"--expected-server {self.server} --direct-address 127.0.0.1:7777 --output {INPUT}/{name}.json")
        initial = self.invoke("erin", {"action": "dashboard"})
        require(len(initial["operations"]) == 1 and initial["operations"][0]["request_id"] == "bootstrap",
                "expected a single bootstrap operation")
        self.wait("erin", initial["operations"][0])
        self.check("reviewed_fresh_install_systemd_socket_and_iroh_identity")

    def services(self, release, *, starting=False):
        if starting:
            # Wait for automatic start. Never repair or start units after reboot.
            self.remote("timeout 240 sh -c 'until systemctl is-active --quiet hearthd.service && "
                        "test -S /run/hearth-host/host.sock && "
                        "/usr/local/lib/hearth/current/hearth-host health --socket /run/hearth-host/host.sock "
                        ">/dev/null 2>&1 && ss -Hlun sport = :7777 | grep -q 127.0.0.1:7777; "
                        "do sleep 2; done'", timeout=255)
        self.verify_host()
        self.remote(f"""set -e
systemctl is-active --quiet lab-install-bridge.service
ip -4 addr show dev vmbr77 | grep -Fq 'inet 10.77.0.1/24 '
for service in hearth-host.service hearthd.service; do
    systemctl is-enabled --quiet "$service"
    systemctl is-active --quiet "$service"
done
test "$(systemctl is-enabled hearth-backup.timer)" = disabled
test "$(systemctl is-active hearth-backup.timer)" = inactive
test "$(stat -c %U:%G:%a {SOCKET})" = root:hearth:660
test "$(stat -c %U:%G:%a /etc/hearth/identity.json)" = root:root:600
test "$(stat -c %U:%G:%a /var/lib/hearth/controller)" = hearth:hearth:700
test "$(stat -c %U:%G:%a /var/lib/hearth/helper)" = root:root:700
""")
        status = self.read(OP + " status", timeout=240)
        require(status["pins"] == self.pins and status["release"] == release.release_id
                and status["admin_ready"] is True and status["unsettled_jobs"] == {}
                and self.read("cat /etc/hearth/managed.json") == self.config,
                "service, release or authority drift")

    def invoke(self, actor, request, expected=None):
        result = self.remote(f"{CLI} --profile {INPUT}/{actor}.json --expected-environment {self.nonce} "
                             f"--expected-server-id {self.server} --expected-device-id {self.identities[actor]} rpc",
                             input=json.dumps(request), allow_failure=True)
        if result.returncode and not (expected and result.returncode == 2):
            raise subprocess.CalledProcessError(result.returncode, "hearth --profile", stderr=result.stderr)
        response = json.loads(result.stdout)
        if expected:
            require(result.returncode == 2 and response["ok"] is False and response["error"]["code"] == expected,
                    "expected RPC refusal did not occur")
            return response
        require(result.returncode == 0 and response["ok"] is True, "packaged RPC failed")
        return response["result"]

    def wait(self, actor, operation):
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            current = self.invoke(actor, {"action": "get_operation", "operation_id": operation["operation_id"]})
            require(all(current[k] == operation[k] for k in ("operation_id", "owner", "request_id", "kind", "vm_id")),
                    "accepted operation changed identity")
            if current["status"] == "verified":
                return current
            require(current["status"] in ("queued", "running"), "operation failed, cancelled or blocked")
            time.sleep(2)
        raise TimeoutError("durable operation did not settle")

    def enroll(self):
        policy = managed_suite.SMALL_POLICY if self.maintenance else managed_suite.GUEST_POLICY
        for actor in VM_IDS:
            self.wait("erin", self.invoke("erin", {"action": "create_user", "request_id": f"new-{actor}",
                                                  "user_id": actor, **policy}))
        for name in (*VM_IDS, "retired"):
            user = "frank" if name == "retired" else name
            self.invoke(name, {"action": "dashboard"}, "forbidden")
            self.invoke("erin", {"action": "enroll_device", "user_id": user,
                                 "endpoint_id": self.identities[name], "label": name + " lab"})
            require(self.invoke(name, {"action": "whoami"})["user_id"] == user, "device owner mismatch")
        self.invoke("frank", {"action": "list_devices"}, "forbidden")
        self.invoke("erin", {"action": "revoke_device", "endpoint_id": self.identities["retired"]})
        self.authority()
        self.check("members_enrolled_and_retired_device_refused")

    def authority(self):
        self.invoke("retired", {"action": "dashboard"}, "forbidden")
        view = managed_suite.dashboard(self.invoke, "erin", self.nonce)
        expected = {key: ("frank" if name == "retired" else name, name == "retired")
                    for name, key in self.identities.items()}
        require(len(view["devices"]) == len(expected) and view["identity"]["role"] == "admin"
                and {d["endpoint_id"]: (d["user_id"], d["revoked"]) for d in view["devices"]} == expected
                and not view.get("omitted_operations") and all(o["status"] == "verified" for o in view["operations"]),
                "device, administrator or settled operation mismatch")
        for actor in VM_IDS:
            member = self.invoke(actor, {"action": "dashboard"})
            require(member["identity"]["user_id"] == actor and member["identity"]["role"] == "member"
                    and not member.get("devices") and all(m["owner"] == actor for m in member["vms"])
                    and ("member_vm_actions" in member["capabilities"]) != self.maintenance,
                    "tenant isolation or capabilities changed")
        return view

    def provenance(self):
        response = self.read(f"{CLI}-host provenance --socket {SOCKET}")
        proof = response["resources"]
        binding = {"backend": "managed", "environment": self.nonce, "pool_guid": self.pool,
                   "managed": self.config["binding"]}
        require(response["status"] == "verified" and response["binding"] == proof["binding"] == binding,
                "helper does not attest the exact managed scope")
        return proof

    def snapshot(self):
        view = self.authority()
        proof = self.provenance()
        actual = self.read("pvesh get /nodes/pve-lab/qemu --output-format json")
        live = {vm["vm_id"]: vm["state"] for vm in view["vms"] if vm["state"] != "deleted"}
        machines = {str(vm["vm_id"]): (vm["owner"], "deleted" if vm["state"] == "deleted" else "present")
                    for vm in view["vms"]}
        require(not proof["unsettled_jobs"] and all(state == "stopped" for state in live.values())
                and {k: (m["owner"], m["state"]) for k, m in proof["machines"].items()} == machines
                and {int(vm["vmid"]): vm["status"] for vm in actual} == live
                and (not self.maintenance or not machines),
                "expected exact settled host and controller VM inventory")
        files = self.remote("set -e; cd /var/lib/hearth; stat -c '%i %n' controller/state.redb "
                            "helper/host-journal.redb; sha256sum controller/initialized helper/initialized "
                            "controller/config.json controller/identity.key /etc/hearth/identity.json; "
                            "zfs list -Hr -o name,guid labpool").stdout
        return {"devices": view["devices"], "users": view["users"], "operations": view["operations"],
                "vms": view["vms"], "helper": proof, "files": files}

    def reboot(self):
        before = self.snapshot()
        command = "cat /proc/sys/kernel/random/boot_id"
        boot_id = self.remote(command).stdout.strip()
        require(re.fullmatch("[0-9a-f-]{36}", boot_id), "invalid initial boot ID")
        # sshd can shut down before the exit status arrives. A dropped SSH
        # session alone is never evidence of a successful reboot.
        reboot = self.remote("systemctl --no-block reboot", allow_failure=True)
        if reboot.returncode not in (0, 255):
            reboot.check_returncode()
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            self.lab.check_boot_health(self.directory, self.process)
            try:
                result = self.remote(command, allow_failure=True, timeout=15)
            except subprocess.TimeoutExpired:
                continue
            if result.returncode not in (0, 255):
                result.check_returncode()
            if result.returncode == 0 and result.stdout.strip() != boot_id:
                require(re.fullmatch("[0-9a-f-]{36}", result.stdout.strip()), "invalid new boot ID")
                break
            time.sleep(3)
        else:
            raise TimeoutError("guest kernel did not reboot")
        self.lab.ready(self.directory, self.process, self.timeout)
        self.services(self.package, starting=True)
        require(self.snapshot() == before, "authority, journals or resources changed on reboot")
        self.check("automatic_boot_with_persistent_bridge_state_and_revocations")

    def verify_backup(self, record, source, target, state):
        bundle = record["bundle"]
        receipt = record["receipt"]
        require(re.fullmatch(r"/var/backups/hearth/[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}", bundle)
                and bundle not in self.receipts and record["release"] == source.release_id
                and record["candidate"] == (target.release_id if target else None)
                and receipt["schema"] == 1 and SHA.fullmatch(receipt["payload_sha256"])
                and receipt["operation_count"] == len(state["operations"])
                and receipt["activates_workers"] is False and receipt["quarantined"] is False
                and all(receipt[k] == self.pins[k] for k in PIN_FIELDS), "invalid maintenance receipt")
        stamp = bundle.rsplit("/", 1)[1]
        require(self.read(f"cat /var/lib/hearth/receipts/{stamp}.json") == record,
                "retained receipt mismatch")
        self.lab.atomic_json(self.private / f"receipt-{stamp}.json", record)
        self.receipts.add(bundle)
        args = (f"--bundle {bundle} --expected-server {self.server} --expected-environment {self.nonce} "
                f"--expected-pool-guid {self.pool} --expected-bundle {receipt['payload_sha256']}")
        require(self.read(f"{CLI}-ops verify {args}", timeout=600) == receipt,
                "independent verification differs from maintenance receipt")
        return args

    def interrupted_upgrade(self, arguments, source, target, before):
        result = self.remote(f"python3 -I - {LIB}/hearth_managed.py {arguments}",
                             input=INTERRUPT_SWITCH, allow_failure=True, timeout=self.timeout)
        require(result.returncode == 75, "upgrade did not stop at the metadata rename")
        self.remote(f"""set -e
test "$(readlink {LIB}/current)" = {LIB}/releases/{target.release_id}
for unit in hearthd.service hearth-host.service; do
    test "$(systemctl show "$unit" -p ActiveState --value)" = inactive
done""")
        claim = self.read("cat /etc/hearth/maintenance")
        switch = claim["switch"]
        stamp = switch["backup"]
        require(claim["release"] == source.release_id and claim["environment"] == self.nonce
                and switch["before"] == self.read("cat /etc/hearth/active.json")
                and switch["before"]["release"] == source.release_id and switch["target"] == target.release_id
                and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}", stamp),
                "missing interrupted upgrade evidence")
        saved = self.read(f"cat /var/lib/hearth/receipts/{stamp}.json")
        require(fingerprint(saved) == switch["record_sha256"], "switch receipt digest mismatch")
        self.verify_backup(saved, source, target, before)
        return self.read(f"{OP} resume --external-effects-quiesced", timeout=self.timeout)

    def switch(self, action, source, target, *, interrupt=False, offline=False):
        before = self.snapshot()
        selection = (f"upgrade --bin-dir {PACKAGE}/bin" if action == "upgrade"
                     else f"rollback --release {target.release_id}")
        expected = {"action": action, "from": source.release_id, "to": target.release_id,
                    "installation": self.pins, "binary_sha256": target.binaries}
        if offline:
            self.stop()
            selection += " --offline"
            expected["offline"] = True
        command = f"{OP} {selection}"
        token = approve(self.read(command, timeout=300), expected)
        arguments = f"{selection} --apply {token} --compatible-state --external-effects-quiesced"
        if interrupt:
            record = self.interrupted_upgrade(arguments, source, target, before)
        else:
            record = self.read(f"{OP} {arguments}", timeout=self.timeout)
        self.services(target)
        self.verify_backup(record, target if interrupt else source, None if interrupt else target, before)
        require(self.read("cat /etc/hearth/active.json") ==
                {"release": target.release_id, "previous": source.release_id}
                and self.snapshot() == before, "binary switch changed authority, journals or resources")
        if interrupt:
            self.check("interrupted_upgrade_resumed_with_verified_backups")
        elif offline:
            self.check("reviewed_offline_rollback_preserved_current_journals")
        else:
            self.check(f"reviewed_{action}_retained_journals_devices_and_resources")

    def stop(self):
        self.remote("""set -e
for unit in hearthd.service hearth-host.service; do
    systemctl stop "$unit"
    test "$(systemctl show "$unit" -p ActiveState --value)" = inactive
    test "$(systemctl show "$unit" -p Result --value)" = success
done""", timeout=1100)

    def recover(self):
        state = self.snapshot()
        self.expect_refusal(OP + " backup --scheduled", "scheduled backup outside approved window")
        record = self.read(OP + " backup --external-effects-quiesced", timeout=self.timeout)
        self.services(self.package)
        args = self.verify_backup(record, self.package, None, state)
        receipt = record["receipt"]
        wrong = args[:-1] + ("1" if args[-1] == "0" else "0")
        self.expect_refusal(f"{CLI}-ops verify {wrong}", "bundle digest/schema mismatch")
        self.check("manual_offline_backup_independent_verification_and_wrong_digest_refusal")

        # Nothing may mutate the original pair between backup and comparison.
        # Review with both stopped originals, leaving every quarantine intact.
        self.stop()
        stage = INPUT + "/restore"
        restored = self.read(f"{CLI}-ops restore {args} --output {stage}", timeout=600)
        require(restored == {**receipt, "quarantined": True}, "restore receipt differs")
        review = self.read(f"{CLI}-ops review-restore {args} --restored {stage} "
                           "--controller-dir /var/lib/hearth/controller --helper-dir /var/lib/hearth/helper",
                           timeout=600)
        self.lab.atomic_json(self.private / "review.json", review)
        validate_review(review, receipt, state, stage)
        self.remote(f"set -e; for path in {stage} {stage}/controller {stage}/helper; do "
                    'test -s "$path/restore-review-required"; done')
        self.remote("systemctl start hearth-host.service hearthd.service", timeout=240)
        self.services(self.package, starting=True)
        require(self.snapshot() == state, "quarantined review changed active state")
        self.check("quarantined_recovery_compared_against_both_stopped_journals")

    def create(self, actor, public_key):
        request = {"action": "create_vm", "request_id": "guest-" + actor, "name": "lab-" + actor,
                   "owner": None, "disk_mib": 4096, "memory_mib": 1024, "min_memory_mib": 512,
                   "cores": managed_suite.GUEST_CORES,
                   "guest": {"image_sha256": self.image, "ssh_public_key": public_key}}
        created = self.invoke(actor, request)
        require(created["vm_id"] == VM_IDS[actor] and created["owner"] == actor,
                "unexpected managed VM assignment")
        self.wait(actor, created)
        require(self.invoke(actor, request)["operation_id"] == created["operation_id"],
                "guest retry lost its accepted operation")
        self.verify_vm(actor, "stopped")
        if actor == "frank":
            managed_suite.verify_guest_config(self.remote, self.nonce)
            guest_suite.verify_storage(self.private, self.remote, VM_IDS[actor], self.image,
                                       managed_nonce=self.nonce)
            self.invoke("heidi", {"action": "get_operation", "operation_id": created["operation_id"]}, "forbidden")
            self.invoke("heidi", {"action": "vm_action", "request_id": "foreign", "kind": "start",
                                  "vm_id": VM_IDS[actor]}, "forbidden")
        self.check("managed_guest_created_for_" + actor)

    def verify_vm(self, actor, state):
        view = managed_suite.dashboard(self.invoke, actor, self.nonce)
        vm_id = VM_IDS[actor]
        address = self.config["binding"]["guest_network"]["addresses"][str(vm_id)]
        access = [] if state == "deleted" else [{"vm_id": vm_id, "username": "dev", "address": address}]
        require([(m["vm_id"], m["state"]) for m in view["vms"]] == [(vm_id, state)]
                and view.get("guest_access", []) == access
                and view["budget"]["allocated_mib"] == (0 if state == "deleted" else 4305),
                "managed lifecycle, guest access or accounting mismatch")

    def action(self, actor, kind):
        return self.invoke(actor, {"action": "vm_action", "request_id": f"{actor}-{kind}",
                                   "kind": kind, "vm_id": VM_IDS[actor]})

    def quota(self):
        admin = self.invoke("erin", {"action": "whoami"})
        return self.invoke("erin", policy_request(admin, "grow-admin", budget_mib=256))

    def verify_quota(self, actor="erin", mib=256):
        dataset = self.config["binding"]["scope"]["root_dataset"] + "/control/" + actor
        values = self.remote(f"zfs get -Hp -o value quota,reservation {dataset}").stdout.splitlines()
        require(values == [str(mib * 1024**2)] * 2, "quota operation did not change both ZFS properties")

    def power(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
            submitted = {actor: workers.submit(self.action, actor, "start") for actor in VM_IDS}
        starts = {actor: task.result() for actor, task in submitted.items()}
        ids = {op["operation_id"] for op in starts.values()}
        require(len(ids) == 2, "expected distinct power operations")
        quota = None
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            jobs = self.provenance()["unsettled_jobs"]
            running = {key for key in ids if jobs.get(key) == "running"}
            if quota is None and running == ids:
                quota = self.quota()
            elif quota is not None:
                require(running, "missed overlapping admission of exclusive storage work")
                status = jobs.get(quota["operation_id"])
                require(status in (None, "queued"), "storage work ran while power operations were active")
                if status == "queued":
                    break
            elif any(self.invoke(actor, {"action": "get_operation", "operation_id": op["operation_id"]})
                     ["status"] not in ("queued", "running") for actor, op in starts.items()):
                raise VerificationError("did not observe both power jobs running together")
            time.sleep(0.3)
        else:
            raise TimeoutError("concurrent job observation timed out")
        finished = [self.wait(actor, op) for actor, op in starts.items()]
        validate_overlap(finished, self.wait("erin", quota))
        self.verify_quota()
        for actor in starts:
            self.verify_vm(actor, "running")
        self.check("two_owners_running_concurrently_with_exclusive_zfs_quota_change")

    def lifecycle(self):
        # Each owner gets a separate key. A key from the other tenant must fail.
        key, peer_key, public = guest_suite.guest_keys(self.lab, self.directory)
        self.create("frank", public)
        self.switch("upgrade", self.previous, self.package)
        self.reboot()
        self.create("heidi", " ".join(peer_key.with_suffix(".pub").read_text().split()[:2]))
        boot = {}
        with (self.private / "guest-boot.log").open("w") as output, contextlib.redirect_stdout(output):
            guest_suite.verify_boot(self.lab, self.directory, self.private, VM_IDS["frank"], managed_suite.ADDRESS,
                                    key, peer_key, self.power, self.timeout, boot, managed=True)
        require(boot.get("nested_guest_boot_verified") is True, "nested guest boot was not verified")
        self.summary["nested_guest_boot_verified"] = True
        for actor, kind in (("frank", "shutdown"), ("heidi", "stop")):
            self.wait(actor, self.action(actor, kind))
            self.verify_vm(actor, "stopped")
        self.check("managed_cloud_init_ssh_peer_refusal_shutdown_and_stop")
        # Exercise deletion in the candidate too. Rollback must retain both a
        # verified tombstone and a previously created, still operable guest.
        self.delete("heidi")

    def delete(self, actor):
        self.wait(actor, self.action(actor, "delete"))
        self.verify_vm(actor, "deleted")
        user = self.invoke(actor, {"action": "whoami"})
        self.wait("erin", self.invoke("erin", policy_request(user, "reclaim-" + actor, budget_mib=128)))
        self.verify_quota(actor, 128)
        self.check("guest_deleted_and_reservation_reclaimed_for_" + actor)

    def exercise(self):
        self.install()
        self.enroll()
        if self.maintenance:
            self.switch("upgrade", self.previous, self.package)
            self.reboot()
            self.wait("erin", self.quota())
            self.verify_quota()
            self.check("current_release_quota_edit_with_empty_guest_inventory")
        else:
            self.lifecycle()
        self.recover()
        self.switch("rollback", self.package, self.previous)
        if not self.maintenance:
            self.delete("frank")
        self.snapshot()
        managed_suite.verify_final_inventory(self.remote, self.config)
        self.verify_quota()
        self.services(self.previous)
        self.switch("upgrade", self.previous, self.package, interrupt=True)
        self.switch("rollback", self.package, self.previous, offline=True)
        self.stop()
        self.summary["managed_vm_lifecycle_verified"] = not self.maintenance
        self.check("exact_final_inventory_and_clean_worker_stops")


def run(lab, timeout, archive, previous_archive, *, maintenance_only=False):
    """Run under lab.py's exclusive lock. Only summary.json is suitable for sharing."""
    require(type(maintenance_only) is bool and type(timeout) is int and timeout > 0,
            "invalid installation qualification mode or timeout")
    nonce = secrets.token_hex(16)
    directory = lab.HOME / (time.strftime("run-install-%Y%m%dT%H%M%S-") + nonce[:6])
    directory.mkdir(mode=0o700)
    for child in ("evidence", "private", "clients"):
        (directory / child).mkdir(mode=0o700)
    path = directory / "evidence/summary.json"
    started = time.monotonic()
    summary = {"schema": 1, "backend": "managed", "suite": "install",
               "maintenance_only": maintenance_only, "managed_vm_lifecycle_verified": False,
               "nested_guest_boot_verified": False, "production_contacted": False, "complete": False,
               "checks": []}
    lab.atomic_json(path, summary)
    try:
        emulation = lab.choose_emulation("multi")
        require(emulation["accelerator"] == "kvm" and emulation["cpu"] == "host",
                "install-test requires outer KVM with host CPU")
        package = read_release(archive)
        previous = read_release(previous_archive)
        require(package.release_id != previous.release_id, "two distinct sets of host binaries required")
        summary.update(outer_accelerator="kvm", archive_sha256=package.sha256,
                       previous_archive_sha256=previous.sha256)
        case = Qualification(lab, directory, nonce, timeout, package, previous, summary)
        base = prepare_overlay(lab, directory)
        require(base != nonce, "run identity must differ from the sealed base")
        with lab.boot(directory, nonce, data_disks=True, control_port=False, emulation=emulation) as process:
            case.process = process
            case.prepare(base)
            try:
                case.exercise()
            except (subprocess.SubprocessError, VerificationError, TimeoutError):
                case.capture_services()
                raise
            require(summary["nested_guest_boot_verified"] is (not maintenance_only)
                    and summary["managed_vm_lifecycle_verified"] is (not maintenance_only),
                    "incomplete lifecycle qualification")
            lab.check_boot_health(directory, process)
            # Explicitly wait here. A fallback terminate/kill in lab.boot's
            # finally block must never be mistaken for a clean shutdown.
            lab.qmp(directory, "system_powerdown")
            status = process.wait(timeout=180)
            if status != 0:
                raise subprocess.CalledProcessError(status, ["qemu-system-x86_64"])
        require(process.returncode == 0, "outer VM did not shut down cleanly")
    except Exception as error:
        summary["failure"] = failure_record(error)
        summary["seconds"] = round(time.monotonic() - started, 1)
        lab.atomic_json(path, summary)
        with (directory / "private/failure.log").open("w") as output:
            traceback.print_exc(file=output)
            if isinstance(error, subprocess.SubprocessError):
                print(getattr(error, "stderr", None), file=output)
        if "services" in summary:
            print(f"Packaged service diagnostics {json.dumps(summary['services'])}", flush=True)
        raise RuntimeError(f"Packaged installation failed {json.dumps(summary['failure'])}") from None
    summary["seconds"] = round(time.monotonic() - started, 1)
    summary["complete"] = True
    lab.atomic_json(path, summary)
    print(f"Packaged installation summary saved to {path}", flush=True)
