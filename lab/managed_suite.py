"""Exercise the real managed backend only inside the disposable guest lab."""
import json
import re
import subprocess

import guest_suite
import probe_kvm
from control_suite import policy_request


CONFIG_PATH = "/etc/pve-dev-controller-managed.json"
CAPACITY_MIB = 8192
VM_ID = guest_suite.MANAGED_VM_ID
# Match the packaged guests and leave headroom on the four-vCPU hypervisor.
# The separate software-emulated guest-test uses its own CPU allocation.
GUEST_CORES = 2
ADDRESS = "10.77.0.11"
OWNERS = ("erin", "frank", "heidi")
SMALL_POLICY = {"budget_mib": 128, "min_memory_budget_mib": 256,
                "max_memory_budget_mib": 1024, "max_cores": 4, "max_vms": 1}
GUEST_POLICY = {**SMALL_POLICY, "budget_mib": 5120, "min_memory_budget_mib": 512}


def require_nested_kvm(remote):
    # Recheck in this overlay before provisioning the mirror. CI's initial
    # probe booted a different kernel instance.
    result = remote("python3 -I -", input=probe_kvm.PROBE, text=True, timeout=45)
    if json.loads(result.stdout)["supported"] is not True:
        raise RuntimeError("managed-test requires nested KVM inside the disposable Proxmox VM")


def timeout_evidence(remote, nonce, operation, evidence):
    """Compare the last controller read with independent, read-only lab observations."""
    report = {}
    serial = evidence / "guest-serial.log"
    if serial.exists():
        report["guest_serial_bytes"] = serial.stat().st_size
    if not re.fullmatch(r"[0-9a-f]{32}", nonce):
        return report
    guard = (f'test "$(hostname)" = pve-lab && test "$(cat /etc/pve-dev-lab-id)" = {nonce} && ')
    try:
        output = remote(guard + "/usr/local/sbin/hearth-host provenance --socket /run/pve-dev-host/control.sock",
                        text=True, timeout=15)
        helper = json.loads(output.stdout)
        if helper["binding"]["environment"] == nonce:
            state = helper["resources"]["unsettled_jobs"].get(operation["operation_id"], "settled_or_absent")
            if state in ("queued", "running", "blocked", "settled_or_absent"):
                report["helper_job"] = state
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
        pass
    report.setdefault("helper_job", "unknown")
    if operation.get("vm_id") == VM_ID:
        try:
            output = remote(guard + f"qm status {VM_ID}", text=True, timeout=15)
            if output.stdout.strip() in ("status: running", "status: stopped"):
                report["proxmox_vm"] = output.stdout.split()[-1]
        except (RuntimeError, OSError, subprocess.SubprocessError):
            pass
        report.setdefault("proxmox_vm", "unknown")
    return report


def validate_pins(nonce, pool_guid, image_sha256):
    if not re.fullmatch(r"[0-9a-f]{32}", nonce) or not re.fullmatch(r"[0-9a-f]{64}", image_sha256):
        raise ValueError("invalid disposable managed environment or image pin")
    if not re.fullmatch(r"[1-9][0-9]{0,19}", pool_guid) or int(pool_guid) >= 2**64:
        raise ValueError("invalid disposable pool GUID")


def managed_config(nonce, pool_guid, root_guid, machine_digest, image_sha256):
    validate_pins(nonce, pool_guid, image_sha256)
    if (not re.fullmatch(r"[1-9][0-9]{0,19}", root_guid) or int(root_guid) >= 2**64
            or not re.fullmatch(r"[0-9a-f]{64}", machine_digest)):
        raise ValueError("invalid disposable managed root or machine pin")
    scope = {
        "node": "pve-lab", "pool": "labpool", "root_dataset": f"labpool/pve-dev-managed-{nonce}",
        "root_guid": root_guid, "machine_id_sha256": machine_digest,
        "storage_prefix": f"managed-{nonce[:8]}-", "owners": list(OWNERS), "vm_ids": [VM_ID],
        "capacity_mib": CAPACITY_MIB, "min_memory_capacity_mib": 1024,
        "memory_capacity_mib": 1024, "cores_capacity": 4,
        "limits": {"disk_mib": 5120, "budget_mib": 5120, "min_memory_mib": 512,
                   "memory_mib": 1024, "cores": 4},
    }
    image = {"path": f"/var/lib/pve-dev-images/{image_sha256}.qcow2",
             "image_sha256": image_sha256, "label": "Debian 13 disposable lab",
             "os_version": "13", "default_user": "dev", "min_disk_mib": 4096}
    return {"environment": nonce, "binding": {
        "pool_guid": pool_guid, "scope": scope, "admin_user": "erin",
        "admin_policy": dict(SMALL_POLICY), "admin_only_mutations": False,
        "guest_network": {"bridge": "vmbr77", "subnet": "10.77.0.0/24",
                          "gateway": "10.77.0.1", "dns": "10.77.0.1",
                          "addresses": {str(VM_ID): ADDRESS}},
        "cpu": "host", "images": [image], "imported_vms": []}}


def prepare_namespace(remote, nonce, pool_guid, image_sha256):
    validate_pins(nonce, pool_guid, image_sha256)
    root = f"labpool/pve-dev-managed-{nonce}"
    # Never reuse a namespace or adopt an existing guest. setup.py already
    # required the two blank virtio lab disks before creating this mirror.
    if json.loads(remote("pvesh get /cluster/resources --type vm --output-format json",
                         text=True, timeout=90).stdout) != []:
        raise RuntimeError("managed-test requires an empty disposable VM inventory")
    remote(f'test "$(hostname)" = pve-lab && test "$(cat /etc/pve-dev-lab-id)" = {nonce} && '
           f'test "$(zpool get -Hp -o value guid labpool)" = {pool_guid} && '
           f'test "$(zfs get -Hp -o value org.pve-dev:lab labpool)" = {nonce} && '
           f'zfs create -o mountpoint=none -o quota={CAPACITY_MIB}M -o reservation={CAPACITY_MIB}M '
           f'-o org.pve-dev:managed={nonce} {root}', text=True, timeout=60)
    guid = remote(f"zfs get -Hp -o value guid {root}", text=True, timeout=45).stdout.strip()
    machine = remote("sha256sum /etc/machine-id", text=True, timeout=45).stdout.split()[0]
    return managed_config(nonce, pool_guid, guid, machine, image_sha256)


def attest_helper(remote, config, state=None):
    result = json.loads(remote("/usr/local/sbin/hearth-host provenance --socket /run/pve-dev-host/control.sock",
                               text=True, timeout=90).stdout)
    proof = result["resources"]
    binding = {"backend": "managed", "environment": config["environment"],
               "pool_guid": config["binding"]["pool_guid"], "managed": config["binding"]}
    if (result["status"] != "verified" or result["binding"] != binding
            or proof["binding"] != binding or proof["unsettled_jobs"]):
        raise RuntimeError("helper did not attest the exact settled managed binding")
    machines = proof["machines"]
    if state is None:
        if machines:
            raise RuntimeError("managed helper did not start empty")
    elif (set(machines) != {str(VM_ID)} or machines[str(VM_ID)]["owner"] != "frank"
          or machines[str(VM_ID)]["state"] != state):
        raise RuntimeError("managed helper machine provenance mismatch")


def dashboard(invoke, actor, nonce):
    view = invoke(actor, {"action": "dashboard"})
    if (view["environment"] != nonce or view["backend"] != "managed"
            or view["identity"]["user_id"] != actor or not view["identity"]["ready"]):
        raise RuntimeError("managed dashboard identity or binding mismatch")
    if actor != "erin":
        if (view["identity"]["role"] != "member" or "member_vm_actions" not in view["capabilities"]
                or view.get("devices")
                or [user["user_id"] for user in view["users"]] != [actor]
                or any(row["owner"] != actor for row in view["operations"] + view["vms"])
                or view.get("imported_vms") or view.get("storage_allocations")):
            raise RuntimeError("member capabilities or tenant visibility mismatch")
    return view


def verify_devices(invoke, identities, nonce, revoked=False):
    admin = dashboard(invoke, "erin", nonce)
    if admin["identity"]["role"] != "admin" or "manage_devices" not in admin["capabilities"]:
        raise RuntimeError("administrator device capability missing")
    devices = admin["devices"]
    if (len(devices) != len(OWNERS)
            or {d["endpoint_id"] for d in devices} != {identities[u] for u in OWNERS}
            or devices != invoke("erin", {"action": "list_devices"})):
        raise RuntimeError("unexpected managed device inventory")
    for user in ("frank", "heidi"):
        expected = {"endpoint_id": identities[user], "user_id": user,
                    "label": f"{user} lab", "revoked": user == "frank" and revoked}
        if expected not in devices:
            raise RuntimeError("device enrollment or revocation mismatch")


def verify_member_vm(invoke, nonce, state, budget=5120):
    view = dashboard(invoke, "frank", nonce)
    machines = view["vms"]
    if len(machines) != 1 or machines[0]["vm_id"] != VM_ID or machines[0]["state"] != state:
        raise RuntimeError(f"member VM did not reach {state}")
    active = state != "deleted"
    access = [{"vm_id": VM_ID, "address": ADDRESS, "username": "dev"}] if active else []
    if view.get("guest_access", []) != access:
        raise RuntimeError("guest access differs from pinned managed image/network or survived deletion")
    # 4 GiB root + 4 MiB cloud-init + ceil(4096/20) MiB accounting margin.
    charge = 4305 if active else 0
    expected = {"budget_mib": budget, "allocated_mib": charge, "remaining_mib": budget - charge,
                "memory_allocated_mib": 1024 if active else 0,
                "min_memory_allocated_mib": 512 if active else 0,
                "cores_allocated": GUEST_CORES if active else 0}
    if view["budget"] != expected or invoke("frank", {"action": "budget"}) != expected:
        raise RuntimeError("managed member resource accounting mismatch")
    return view


def verify_guest_config(remote, nonce):
    config = json.loads(remote(f"pvesh get /nodes/pve-lab/qemu/{VM_ID}/config --output-format json",
                               text=True, timeout=90).stdout)
    storage = f"managed-{nonce[:8]}-frank:vm-{VM_ID}-"
    if (config["description"].strip() != f"pve-dev-control:{nonce}:frank:{VM_ID}"
            or config["cpu"] != "host" or int(config["kvm"]) != 1 or int(config["protection"]) != 1
            or int(config["cores"]) != GUEST_CORES or int(config.get("sockets", 1)) != 1
            or "bridge=vmbr77" not in config["net0"].split(",")
            or config["ipconfig0"] != f"ip={ADDRESS}/24,gw=10.77.0.1"
            or config["scsi0"].split(",")[0] != storage + "disk-0"
            or config["ide2"].split(",")[0] != storage + "cloudinit"):
        raise RuntimeError("Proxmox guest differs from the pinned managed profile")
    return {key: config[key] for key in ("cpu", "cores", "kvm", "protection", "net0", "ipconfig0", "scsi0", "ide2")}


def verify_final_inventory(remote, config):
    scope = config["binding"]["scope"]
    root = scope["root_dataset"]
    control = root + "/control"
    machines = json.loads(remote("pvesh get /cluster/resources --type vm --output-format json",
                                 text=True, timeout=90).stdout)
    datasets = remote("zfs list -H -r -t all -o name labpool", text=True, timeout=60).stdout.splitlines()
    expected = {"labpool", "labpool/people", root, control, *(f"{control}/{u}" for u in OWNERS)}
    if machines != [] or set(datasets) != expected:
        raise RuntimeError("unexpected managed guest, snapshot, dataset or volume remains")
    stores = json.loads(remote("pvesh get /storage --output-format json", text=True, timeout=90).stdout)
    scoped = {s["storage"]: s.get("pool") for s in stores
              if s["storage"].startswith("managed-") or s.get("pool", "").startswith("labpool/")}
    if scoped != {scope["storage_prefix"] + user: f"{control}/{user}" for user in OWNERS}:
        raise RuntimeError("managed storage inventory mismatch")
    props = remote(f"zfs get -Hp -o property,value quota,reservation,org.pve-dev:owner {control}/frank",
                   text=True, timeout=60).stdout
    values = dict(row.split("\t") for row in props.splitlines())
    if (any(int(values[key]) != 128 * 1024**2 for key in ("quota", "reservation"))
            or values["org.pve-dev:owner"] != f"pve-dev-control:{config['environment']}:frank"):
        raise RuntimeError("physical managed owner reservation was not reclaimed")
    return {"datasets": datasets, "storage": scoped, "vms": machines, "member": values}


def run(lab, directory, evidence, invoke, operation, remote, timeout, config, identities, summary, check):
    nonce = config["environment"]
    binding = config["binding"]
    image = binding["images"][0]
    digest = image["image_sha256"]
    scope = binding["scope"]
    if nonce != summary["environment"] or config != managed_config(
            nonce, binding["pool_guid"], scope["root_guid"], scope["machine_id_sha256"], digest):
        raise ValueError("unexpected managed fixture scope")
    dashboard(invoke, "erin", nonce)
    attest_helper(remote, config)
    check("managed_helper_and_controller_bound_to_disposable_namespace")
    for user, policy in (("frank", GUEST_POLICY), ("heidi", SMALL_POLICY)):
        operation("erin", invoke("erin", {"action": "create_user", "request_id": f"new-{user}",
                                          "user_id": user, **policy}))
        invoke(user, {"action": "dashboard"}, "forbidden")
        invoke("erin", {"action": "enroll_device", "user_id": user, "endpoint_id": identities[user],
                        "label": f"{user} lab"})
        dashboard(invoke, user, nonce)
    verify_devices(invoke, identities, nonce)
    invoke("frank", {"action": "enroll_device", "user_id": "frank", "endpoint_id": identities["unknown"],
                     "label": "forbidden"}, "forbidden")
    invoke("frank", {"action": "revoke_device", "endpoint_id": identities["heidi"]}, "forbidden")
    invoke("frank", {"action": "list_devices"}, "forbidden")
    invoke("frank", {"action": "host_inventory"}, "forbidden")
    check("managed_member_enrollment_and_admin_only_device_management")

    catalog = invoke("frank", {"action": "list_image_catalog"})
    if catalog != [{k: v for k, v in image.items() if k != "path"}]:
        raise RuntimeError("member image catalog differs from the pinned Debian derivative")
    key, wrong_key, public_key = guest_suite.guest_keys(lab, directory)
    summary["guest_vcpus"] = GUEST_CORES
    request = {"action": "create_vm", "request_id": "member-guest", "name": "managed-lab",
               "owner": None, "disk_mib": 4096, "memory_mib": 1024, "min_memory_mib": 512,
               "cores": GUEST_CORES, "guest": {"image_sha256": digest, "ssh_public_key": public_key}}
    invoke("heidi", {**request, "request_id": "spoof", "owner": "frank"}, "forbidden")
    invoke("frank", {**request, "request_id": "blank", "guest": None}, "invalid")
    foreign_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
    invoke("frank", {**request, "request_id": "unapproved",
                     "guest": {**request["guest"], "image_sha256": foreign_digest}}, "invalid")
    invoke("frank", {**request, "request_id": "undersized", "disk_mib": 3072}, "invalid")
    invoke("frank", {**request, "request_id": "over-quota", "disk_mib": 5120}, "conflict")
    created = invoke("frank", request)
    guest_suite.validate_vm_id(created["vm_id"], managed=True)
    operation("frank", created)
    if invoke("frank", request)["operation_id"] != created["operation_id"]:
        raise RuntimeError("managed create retry duplicated an accepted operation")
    view = verify_member_vm(invoke, nonce, "stopped")
    contraction = policy_request(view["identity"], "reclaim", budget_mib=128)
    invoke("erin", {**contraction, "request_id": "in-use"}, "conflict")
    attest_helper(remote, config, "present")
    guest_config = verify_guest_config(remote, nonce)
    guest_suite.verify_storage(evidence, remote, VM_ID, digest, managed_nonce=nonce)
    lab.atomic_json(evidence / "managed-guest.json", {"vm_id": VM_ID, "config": guest_config,
                    "access": view["guest_access"], "budget": view["budget"]})
    check("managed_member_guest_import_thick_backing_and_budget_admission")

    peer = dashboard(invoke, "heidi", nonce)
    if peer["vms"] or peer.get("guest_access") or invoke("heidi", {"action": "list_vms"}):
        raise RuntimeError("member guest or access details leaked to another member")
    invoke("heidi", {"action": "get_operation", "operation_id": created["operation_id"]}, "forbidden")
    for kind in ("start", "shutdown", "stop", "delete"):
        invoke("heidi", {"action": "vm_action", "request_id": f"foreign-{kind}",
                         "kind": kind, "vm_id": VM_ID}, "forbidden")
    check("managed_cross_member_guest_access_operations_and_lifecycle_refused")

    def lifecycle(kind, state, request_id):
        operation("frank", invoke("frank", {"action": "vm_action", "request_id": request_id,
                                           "kind": kind, "vm_id": VM_ID}))
        verify_member_vm(invoke, nonce, state)

    guest_suite.verify_boot(lab, directory, evidence, VM_ID, view["guest_access"][0]["address"],
                            key, wrong_key, lambda: lifecycle("start", "running", "boot"),
                            timeout, summary, managed=True)
    check("managed_guest_cloud_init_owner_ssh_and_wrong_key_refusal")
    lifecycle("shutdown", "stopped", "shutdown")
    lifecycle("start", "running", "restart")
    lifecycle("stop", "stopped", "stop")
    lifecycle("delete", "deleted", "delete")
    attest_helper(remote, config, "deleted")
    operation("erin", invoke("erin", contraction))
    final = verify_member_vm(invoke, nonce, "deleted", budget=128)
    attest_helper(remote, config, "deleted")
    inventory = verify_final_inventory(remote, config)
    lab.atomic_json(evidence / "managed-inventory.json", {**inventory, "budget": final["budget"]})
    check("managed_member_shutdown_restart_stop_delete_and_physical_quota_reclamation")

    invoke("erin", {"action": "revoke_device", "endpoint_id": identities["frank"]})
    invoke("frank", {"action": "dashboard"}, "forbidden")
    dashboard(invoke, "heidi", nonce)
    verify_devices(invoke, identities, nonce, revoked=True)
    check("managed_live_device_revocation_and_peer_continuity")
