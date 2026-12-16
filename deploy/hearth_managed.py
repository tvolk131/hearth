"""Local Hearth v0.1 operator. Run with /usr/bin/python3 -I on a Proxmox node."""
import argparse
import datetime
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time
import traceback
import uuid

MIB = 1024 ** 2
PROGRAM = Path(__file__)
ETC = Path("/etc/hearth")
LIB = Path("/usr/local/lib/hearth")
STATE = Path("/var/lib/hearth")
BACKUPS = Path("/var/backups/hearth")
CACHE = Path("/var/lib/pve-dev-images")
SYSTEM = Path("/etc/systemd/system")
SOCKET = Path("/run/hearth-host/host.sock")
PROC = Path("/proc")
KVM = Path("/dev/kvm")
LAB_ID = Path("/etc/pve-dev-lab-id")
LAB_BASE_ID = Path("/etc/pve-dev-lab-base-id")
HOST = "hearth-host.service"
DAEMON = "hearthd.service"
TIMER = "hearth-backup.timer"
INIT = "hearth-initialize.service"
UNITS = (HOST, DAEMON, "hearth-backup.service", TIMER)
BINS = ("hearth", "hearthd", "hearth-host", "hearth-ops")
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
SHA = re.compile(r"[0-9a-f]{64}")
LABEL = re.compile(r"[a-z](?:[a-z0-9-]*[a-z0-9])?")
CONTROLLER = ("state.redb", "initialized", "config.json", "identity.key")
PLAN_PINS = ("unit_sha256", "operator_sha256", "admin_endpoint_id",
             "network", "port", "exclusive_daily_backup_window", "lab_maintenance_only")


class Refused(Exception):
    pass


class Busy(Refused):
    """Activity observed while draining admission, before stopping the helper."""


def require(condition, message):
    if not condition:
        raise Refused(message)


def refusal_site(error):
    """Identify the failing checks without disclosing argv or frame locals."""
    lines = [str(line) for frame, line in traceback.walk_tb(error.__traceback__)
             if frame.f_code.co_filename == __file__]
    return "hearth_managed.py lines " + ",".join(lines)


def unique(items):
    obj = {}
    for key, value in items:
        require(key not in obj, "duplicate field")
        obj[key] = value
    return obj


def decode(s):
    return json.loads(s, object_pairs_hook=unique)


def encoded(value):
    return (json.dumps(value, sort_keys=True, allow_nan=False, indent=2) + "\n").encode()


def fingerprint(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def run(*argv, timeout=60, user=None, allow_missing_unit=False):
    # ExecStartPre/Post inherit Group=hearth for the helper socket. pmxcfs
    # requires both UID and primary GID 0 for privileged PVE commands.
    uid, gid = user if user is not None else (0, 0)
    result = subprocess.run(
        list(map(str, argv)), stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=timeout, env={"PATH": SAFE_PATH, "LANG": "C", "HOME": "/nonexistent" if user else "/root"},
        cwd="/", user=uid, group=gid, extra_groups=[],
    )
    # Some systemctl versions report LSB "unknown service" even when show
    # printed the requested properties. Only fresh-host probes accept that.
    if result.returncode and not (allow_missing_unit and argv[:2] == ("systemctl", "show")
                                  and result.returncode == 4):
        raise Refused(f"{Path(argv[0]).name} {argv[1]} failed ({result.returncode}): "
                      f"{result.stderr.strip()[:400]}")
    return result.stdout.strip()


def pve(path, *args):
    return decode(run("pvesh", "get", path, *args, "--output-format", "json"))


def trusted(path, directory=False):
    require(path.is_absolute() and path.resolve(strict=True) == path, f"unsafe path {path}")
    for item in (path, *path.parents):
        st = item.lstat()
        require(st.st_uid == 0 and not st.st_mode & 0o022, f"untrusted owner or mode {item}")
        if item == path and not directory:
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, f"unsafe file {item}")
        else:
            require(stat.S_ISDIR(st.st_mode), f"unsafe directory {item}")
    return path.lstat()


def absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise Refused(f"already exists, including possible link: {path}")


def private(path, uid=0, directory=False):
    st = path.lstat()
    valid = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
    require(valid and st.st_uid == uid and not st.st_mode & 0o077, f"unsafe private path {path}")
    return st


def read_private(path, uid, limit):
    before = private(path, uid)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        metadata = os.fstat(f.fileno())
        require(os.path.samestat(before, metadata) and stat.S_ISREG(metadata.st_mode)
                and metadata.st_uid == uid and metadata.st_nlink == 1
                and not metadata.st_mode & 0o077 and metadata.st_size <= limit,
                f"invalid private file {path}")
        data = f.read(limit + 1)
        require(len(data) == metadata.st_size, f"private file changed while reading {path}")
        return data


def read_json(path, uid=0):
    return decode(read_private(path, uid, 65536))


def identity_pin(controller, uid, server):
    key = read_private(controller / "identity.key", uid, 32)
    require(len(key) == 32, "invalid controller identity length")
    return {"server_id": server, "key_sha256": hashlib.sha256(key).hexdigest()}


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for part in iter(lambda: f.read(MIB), b""):
            h.update(part)
    return h.hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def new_file(path, content, mode=0o600):
    with path.open("xb") as out:
        if isinstance(content, Path):
            with content.open("rb") as src:
                shutil.copyfileobj(src, out, MIB)
        else:
            out.write(encoded(content))
        out.flush()
        os.fchmod(out.fileno(), mode)
        os.fsync(out.fileno())
    sync_dir(path.parent)


def mkdir(path, mode=0o700):
    path.mkdir(mode=mode)
    path.chmod(mode)


def fields(obj, names):
    require(isinstance(obj, dict) and set(obj) == set(names.split()),
            f"expected exactly these fields: {names}")


def number(value, low, high, name):
    require(type(value) is int and low <= value <= high, f"{name} must be {low}..{high}")
    return value


def label(value, size):
    require(len(value) <= size and LABEL.fullmatch(value), "invalid node, pool, owner or bridge")


def check_network(network):
    fields(network, "bridge subnet gateway dns addresses")
    label(network["bridge"], 15)
    subnet = ipaddress.IPv4Network(network["subnet"])
    require(str(subnet) == network["subnet"] and 8 <= subnet.prefixlen <= 30, "invalid subnet")
    addresses = network["addresses"]
    require(isinstance(addresses, dict) and addresses, "explicit VMID map required")
    ids = []
    for key in addresses:
        require(re.fullmatch(r"92[0-9]{2}", key) and int(key) >= 9201, "VMID outside 9201..9299")
        ids.append(int(key))
    ips = [network["gateway"], *addresses.values()]
    require(len(set(ips)) == len(ips), "duplicate guest address or gateway")
    for value in ips + [network["dns"]]:
        ip = ipaddress.IPv4Address(value)
        require(str(ip) == value and not (ip.is_multicast or ip.is_unspecified or ip.is_loopback),
                "invalid network address")
        if value in ips:
            require(ip in subnet and ip not in (subnet.network_address, subnet.broadcast_address),
                    "address outside usable subnet")
    require(network["dns"] not in addresses.values(), "guest IP already used as DNS")
    return sorted(ids)


def managed_config(spec, root_guid, *, lab_maintenance_only=False):
    """Validate all operator fields before the first effect. Derive authority-only fields here."""
    spec = {"admin_only_mutations": True, "exclusive_daily_backup_window": False, **spec}
    fields(spec, "environment node pool pool_guid machine_id_sha256 admin_endpoint_id network port "
           "exclusive_daily_backup_window admin_only_mutations admin_user owners admin_policy "
           "capacity_mib min_memory_capacity_mib memory_capacity_mib cores_capacity limits cpu "
           "guest_network image")
    env = spec["environment"]
    require(re.fullmatch(r"[a-f0-9]{32}", env), "expected random 32-hex environment")
    require(SHA.fullmatch(spec["machine_id_sha256"]) and SHA.fullmatch(spec["admin_endpoint_id"]),
            "invalid machine hash or public administrator ID")
    require(re.fullmatch(r"[1-9][0-9]{0,19}", spec["pool_guid"]), "invalid pool GUID")
    for key in ("admin_only_mutations", "exclusive_daily_backup_window"):
        require(type(spec[key]) is bool, f"{key} must be boolean")
    require(spec["network"] in ("public", "direct", "loopback"), "unknown transport")
    if spec["network"] == "public":
        number(spec["port"], 0, 0, "public transport uses dynamic ports")
    else:
        number(spec["port"], 1024, 65535, "fixed UDP port")
    label(spec["node"], 63)
    label(spec["pool"], 32)
    owners = spec["owners"]
    require(isinstance(owners, list) and 1 <= len(owners) <= 64 and len(set(owners)) == len(owners)
            and spec["admin_user"] in owners, "invalid owner allowlist or missing administrator")
    for owner in owners:
        label(owner, 24)
    ids = check_network(spec["guest_network"])
    require(spec["cpu"] in ("host", "x86-64-v2-AES", "x86-64-v3"), "invalid CPU model")
    disk = number(spec["capacity_mib"], 8192, 4 * MIB, "capacity_mib")
    ram = number(spec["memory_capacity_mib"], 256, MIB, "memory_capacity_mib")
    minimum = number(spec["min_memory_capacity_mib"], 256, ram, "min_memory_capacity_mib")
    cores = number(spec["cores_capacity"], 1, 256, "cores_capacity")
    limits, policy = spec["limits"], spec["admin_policy"]
    fields(limits, "disk_mib budget_mib min_memory_mib memory_mib cores")
    fields(policy, "budget_mib min_memory_budget_mib max_memory_budget_mib max_cores max_vms")
    # Allow for ZFS metadata and the helper's 512 MiB admission floor.
    number(limits["budget_mib"], 4096, disk - 1024, "budget_mib")
    number(limits["disk_mib"], 4096, limits["budget_mib"], "disk_mib")
    number(limits["memory_mib"], 128, ram, "memory_mib")
    number(limits["min_memory_mib"], 128, min(minimum, limits["memory_mib"]), "min_memory_mib")
    number(limits["cores"], 1, cores, "cores")
    number(policy["budget_mib"], 64, limits["budget_mib"], "admin budget")
    number(policy["min_memory_budget_mib"], 128, limits["min_memory_mib"], "admin minimum RAM")
    number(policy["max_memory_budget_mib"], policy["min_memory_budget_mib"], limits["memory_mib"],
           "admin maximum RAM")
    number(policy["max_cores"], 1, limits["cores"], "admin cores")
    number(policy["max_vms"], 1, 8, "admin VM count")
    image = dict(spec["image"])
    fields(image, "source image_sha256 label os_version default_user min_disk_mib")
    require(Path(image.pop("source")).is_absolute(), "absolute image source required")
    checksum = image["image_sha256"]
    require(SHA.fullmatch(checksum), "invalid image pin")
    size = number(image["min_disk_mib"], 4096, limits["disk_mib"], "image minimum")
    if lab_maintenance_only:
        require(spec["node"] == "pve-lab" and spec["pool"] == "labpool" and
                spec["network"] == "loopback" and spec["admin_only_mutations"] is True,
                "lab maintenance requires pve-lab, labpool, loopback and admin-only mutations")
        # Both workers pin these ceilings. Managed creation requires this
        # image and charges strictly more than its minimum disk, even for
        # the admin and after any otherwise permitted account policy edit.
        spec["limits"] = dict(limits, disk_mib=size, budget_mib=size)
        spec["admin_policy"] = dict(policy, budget_mib=min(policy["budget_mib"], size))
    else:
        require(size + 4 + (size + 19) // 20 <= limits["budget_mib"], "image exceeds charged budget")
    label(image["default_user"], 32)
    for key, maximum in (("label", 80), ("os_version", 32)):
        require(image[key].isprintable() and 0 < len(image[key].encode()) <= maximum,
                "invalid image metadata")
    if checksum == "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94":
        require(image["default_user"] == "ubuntu" and image["os_version"] == "24.04",
                "incorrect Ubuntu 24.04 metadata")
    image["path"] = str(CACHE / (checksum + ".qcow2"))
    scope = {k: spec[k] for k in ("node", "pool", "machine_id_sha256", "capacity_mib",
                                  "min_memory_capacity_mib", "memory_capacity_mib",
                                  "cores_capacity", "limits")}
    scope.update(root_dataset=f'{spec["pool"]}/pve-dev-managed-{env}', root_guid=root_guid,
                 storage_prefix=f"managed-{env[:8]}-", owners=sorted(owners), vm_ids=ids)
    binding = {k: spec[k] for k in ("pool_guid", "admin_user", "admin_policy",
                                    "admin_only_mutations", "guest_network", "cpu")}
    binding.update(scope=scope, images=[image], imported_vms=[])
    return {"environment": env, "binding": binding}


def standalone(value):
    if isinstance(value, list):
        return all(map(standalone, value))
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ("backing-filename", "full-backing-filename", "data-file") and item != "":
                return False
            if key in ("encrypted", "corrupt") and item is not False:
                return False
            if not standalone(item):
                return False
    return True


def check_image_file(path, cached):
    st = trusted(path)
    require(0 < st.st_size <= 1024 * MIB and (not cached or not st.st_mode & 0o222),
            "invalid image size or writable cache")


def check_image(path, image, cached=False):
    check_image_file(path, cached)
    require(digest(path) == image["image_sha256"], "guest image checksum mismatch")
    info = decode(run("qemu-img", "info", "-f", "qcow2", "--output=json", path))
    require(info["format"] == "qcow2" and standalone(info), "standalone clean qcow2 required")
    number(info["virtual-size"], 1, image["min_disk_mib"] * MIB, "image virtual size")


def discover():
    node = Path("/proc/sys/kernel/hostname").read_text().strip()
    label(node, 63)
    machine_id = Path("/etc/machine-id").read_bytes()
    require(re.fullmatch(rb"[0-9a-f]{32}\n?", machine_id), "invalid machine identity")
    status = pve(f"/nodes/{node}/status")
    pools = {}
    for line in run("zpool", "list", "-Hp", "-o", "name,guid,health").splitlines():
        name, guid, health = line.split("\t")
        avail = run("zfs", "get", "-Hp", "-o", "value", "available", name)
        pools[name] = {"guid": guid, "health": health, "available_mib": int(avail) // MIB}
    bridges = decode(run("ip", "-j", "link", "show", "type", "bridge"))
    return {
        "node": node, "machine_id_sha256": hashlib.sha256(machine_id).hexdigest(),
        "pve_version": status["pveversion"], "logical_cpus": status["cpuinfo"]["cpus"],
        "ram_mib": status["memory"]["total"] // MIB, "pools": pools,
        "bridges_up": sorted(b["ifname"] for b in bridges if "UP" in b["flags"]),
        "vm_ids_in_use": sorted(int(v["vmid"]) for v in pve("/cluster/resources", "--type", "vm")),
        "storage": {row["storage"]: row.get("pool", "") for row in pve("/storage")},
    }


def lab_seal(config, facts, network):
    binding = config["binding"]
    scope = binding["scope"]
    require(scope["node"] == facts["node"] == "pve-lab" and scope["pool"] == "labpool"
            and network == "loopback" and binding["admin_only_mutations"] is True
            and facts["vm_ids_in_use"] == [] and not binding["imported_vms"]
            and not binding.get("adopted_vms") and len(binding["images"]) == 1
            and scope["limits"]["budget_mib"] == scope["limits"]["disk_mib"]
            == binding["images"][0]["min_disk_mib"], "unsafe lab maintenance scope or inventory")
    for path in (LAB_ID, LAB_BASE_ID):
        trusted(path)
        require(private(path).st_size in (32, 33) and
                re.fullmatch(rb"[0-9a-f]{32}\n?", path.read_bytes()), f"invalid lab marker {path}")
    # seal.sh records the base identity before a new run gets its own nonce.
    require(LAB_ID.read_text().strip() == config["environment"] ==
            run("zfs", "get", "-Hp", "-o", "value", "org.pve-dev:lab", "labpool"),
            "disposable lab identity mismatch")
    return digest(LAB_BASE_ID)


def host_checks(config, facts, fresh, *, network, lab_maintenance_only):
    binding = config["binding"]
    scope = binding["scope"]
    require(all(scope[k] == facts[k] for k in ("node", "machine_id_sha256")), "host identity drift")
    pool = facts["pools"][scope["pool"]]
    require(pool["guid"] == binding["pool_guid"] and pool["health"] == "ONLINE",
            "pool GUID or health mismatch")
    require(scope["cores_capacity"] <= facts["logical_cpus"] and
            scope["memory_capacity_mib"] < facts["ram_mib"], "compute exceeds installed capacity")
    bridge = binding["guest_network"]["bridge"]
    require(bridge in facts["bridges_up"], "approved bridge missing or down")
    seal = lab_seal(config, facts, network) if lab_maintenance_only else None
    if not fresh:
        return seal
    require(lab_maintenance_only or KVM.is_char_device(), "KVM missing")
    require(pool["available_mib"] >= scope["capacity_mib"] + 1024, "insufficient unreserved space")
    require(set(scope["vm_ids"]).isdisjoint(facts["vm_ids_in_use"]), "VMID in use")
    root = scope["root_dataset"]
    for name, dataset in facts["storage"].items():
        require(not name.startswith(scope["storage_prefix"]) and
                dataset != root and not dataset.startswith(root + "/"), "storage conflict")
    names = run("zfs", "list", "-Hr", "-o", "name", "-t", "filesystem,volume", scope["pool"])
    require(scope["pool"] in names.splitlines(), "incomplete ZFS inventory")
    for name in names.splitlines():
        require(name != root and not name.startswith(root + "/"), "namespace already exists")
        require(not any(re.search(rf"/(?:vm|subvol)-{vmid}-", name) for vmid in scope["vm_ids"]),
                "VMID has retained ZFS storage")
    local = decode(run("ip", "-j", "-4", "addr", "show"))
    known = {a["local"] for link in local for a in link["addr_info"]}
    known.update(n["dst"] for n in decode(run("ip", "-j", "-4", "neigh", "show", "dev", bridge)))
    require(known.isdisjoint(binding["guest_network"]["addresses"].values()), "guest IP in use")
    return seal


def storage_command(line):
    # ps reports comm, argv[0], and any remaining arguments. PVE scripts
    # may appear as either "qm /usr/bin/perl /usr/sbin/qm" or "perl ...".
    names = {"pvesh", "pvesm", "qm", "qmrestore", "vzdump", "qemu-img",
             "zfs", "zpool", "zstream", "dd"}
    fields = line.split()
    if any(Path(word).name in names for word in fields[:2]):
        return True
    if len(fields) >= 3 and re.fullmatch(r"perl|python[0-9.]*|(?:ba|da)?sh", Path(fields[1]).name):
        script = next((word for word in fields[2:] if not word.startswith("-")), "")
        return Path(script).name in names
    return False


def quiescent(node):
    tasks = pve(f"/nodes/{node}/tasks", "--source", "active", "--limit", "1")
    require(isinstance(tasks, list), "unknown Proxmox task state")
    if tasks:
        raise Busy("active Proxmox tasks")
    commands = run("ps", "-eo", "comm=,args=")
    require(commands, "empty process list")
    if any(storage_command(line) for line in commands.splitlines()):
        raise Busy("possible external storage or VM command still running")


def binaries(directory):
    result = {}
    for name in BINS:
        path = directory / name
        st = trusted(path)
        with path.open("rb") as f:
            header = f.read(20)
        require(st.st_mode & 0o111 and not st.st_mode & 0o6000 and header[:6] == b"\x7fELF\x02\x01" and
                header[18:20] == b"\x3e\x00", f"expected Linux x86-64 executable {path}")
        result[name] = digest(path)
    return result


def release_path(release):
    require(SHA.fullmatch(release), "invalid release ID")
    return LIB / "releases" / release


def stage(directory, hashes):
    release = fingerprint(hashes)
    dest = release_path(release)
    # Publish only complete directories. A cancelled copy must not reserve the
    # release ID or force the operator to remove files before a reviewed retry.
    pending = dest.with_name(".stage-" + uuid.uuid4().hex)
    mkdir(pending, 0o755)
    for name in BINS:
        new_file(pending / name, directory / name, 0o755)
    require(binaries(pending) == hashes, "binary changed during staging")
    absent(dest)
    pending.rename(dest)
    sync_dir(dest.parent)
    return release


def replace_json(path, value):
    pending = path.with_name(f".{path.name}-{uuid.uuid4().hex}")
    new_file(pending, value)
    pending.replace(path)
    sync_dir(path.parent)


def activate(release, previous):
    # The durable link selects the release. Only an explicit resume with the
    # verified switch record may reconcile an interrupted metadata update.
    link = LIB / "current"
    pending = LIB / (".current-" + uuid.uuid4().hex)
    if previous is None:
        absent(link)
        absent(ETC / "active.json")
    else:
        require(link.readlink() == release_path(previous), "current release drift")
    pending.symlink_to(release_path(release))
    pending.replace(link)
    sync_dir(LIB)
    replace_json(ETC / "active.json", {"release": release, "previous": previous})


def unit_hashes(directory):
    result = {}
    for name in UNITS:
        trusted(directory / name)
        result[name] = digest(directory / name)
    return result


def properties(unit, *keys, allow_missing=False):
    output = run("systemctl", "show", "--all", "--property=" + ",".join(keys), unit,
                 allow_missing_unit=allow_missing)
    values = unique(line.split("=", 1) for line in output.splitlines())
    require(values.keys() == set(keys), f"incomplete systemd response for {unit}")
    return values


def check_units():
    for name in UNITS:
        props = properties(name, "FragmentPath", "DropInPaths", "NeedDaemonReload", "LoadState")
        require(props == {"FragmentPath": str(SYSTEM / name), "DropInPaths": "",
                          "NeedDaemonReload": "no", "LoadState": "loaded"},
                f"unexpected unit, drop-in or pending reload for {name}")


def check_account_tools():
    # These are the absolute paths used by useradd and the Rust helper.
    for path in (Path("/usr/sbin/nologin"), Path("/usr/bin/id")):
        trusted(path)
        require(os.access(path, os.X_OK), f"missing executable {path}")


def new_host():
    for path in (ETC, LIB, STATE, BACKUPS, SOCKET.parent):
        trusted(path.parent, directory=True)
        absent(path)
    trusted(SYSTEM, directory=True)
    for name in (*UNITS, INIT):
        absent(SYSTEM / name)
        absent(SYSTEM / (name + ".d"))
        props = properties(name, "LoadState", "ActiveState", allow_missing=True)
        require(props == {"LoadState": "not-found", "ActiveState": "inactive"},
                f"existing systemd unit {name}")
    for lookup in (pwd.getpwnam, grp.getgrnam):
        try:
            lookup("hearth")
        except KeyError:
            continue
        raise Refused("existing hearth account or group")
    require(run("systemctl", "is-active", "pve-cluster.service") == "active", "pmxcfs unavailable")
    for cmd in ("pvesh", "pvesm", "qm", "zfs", "zpool", "qemu-img", "systemd-run",
                "systemd-analyze", "useradd", "groupadd", "ip", "ss", "ps"):
        require(shutil.which(cmd, path=SAFE_PATH), f"missing {cmd}")
    check_account_tools()


def install_plan(spec, directory, *, lab_maintenance_only=False):
    config = managed_config(spec, "assigned-on-create", lab_maintenance_only=lab_maintenance_only)
    new_host()
    trusted(PROGRAM)
    facts = discover()
    seal = host_checks(config, facts, True, network=spec["network"],
                       lab_maintenance_only=lab_maintenance_only)
    image = config["binding"]["images"][0]
    check_image(Path(spec["image"]["source"]), image)
    if CACHE.exists():
        trusted(CACHE, directory=True)
    else:
        absent(CACHE)
    absent(Path(image["path"]))
    if spec["port"]:
        require(not run("ss", "-Huan", "sport", "=", f':{spec["port"]}'), "UDP port in use")
    quiescent(spec["node"])
    # Byte counts, neighbors, etc. are admission checks, not stable identity pins.
    return {
        "action": "fresh-install", "managed": config, "pve_version": facts["pve_version"],
        "inventory_sha256": fingerprint({k: v for k, v in facts.items() if k != "pools"}),
        "spec_sha256": fingerprint(spec), "admin_endpoint_id": spec["admin_endpoint_id"],
        "network": spec["network"], "port": spec["port"],
        "lab_maintenance_only": lab_maintenance_only, "lab_base_id_sha256": seal,
        "exclusive_daily_backup_window": spec.get("exclusive_daily_backup_window", False),
        "binary_sha256": binaries(directory), "unit_sha256": unit_hashes(PROGRAM.parent / "systemd"),
        "operator_sha256": digest(PROGRAM),
    }


def root_properties(config):
    scope = config["binding"]["scope"]
    size = str(scope["capacity_mib"] * MIB)
    expected = {"type": "filesystem", "org.pve-dev:managed": config["environment"],
                "quota": size, "reservation": size, "mountpoint": "none"}
    data = run("zfs", "get", "-Hp", "-o", "property,value", "guid," + ",".join(expected),
               scope["root_dataset"])
    actual = dict(line.split("\t") for line in data.splitlines())
    guid = actual.pop("guid")
    require(actual == expected and re.fullmatch(r"[1-9][0-9]{0,19}", guid),
            "ZFS namespace properties differ")
    return guid


def create_namespace(config):
    scope = config["binding"]["scope"]
    size = str(scope["capacity_mib"] * MIB)
    run("zfs", "create", "-o", "mountpoint=none", "-o", "quota=" + size,
        "-o", "reservation=" + size, "-o", "org.pve-dev:managed=" + config["environment"],
        scope["root_dataset"])
    scope["root_guid"] = root_properties(config)


def account():
    check_account_tools()
    user = pwd.getpwnam("hearth")
    group = grp.getgrnam("hearth")
    require(user.pw_name == group.gr_name == "hearth" and
            user.pw_uid > 0 and user.pw_gid == group.gr_gid > 0 and not group.gr_mem and
            user.pw_shell == "/usr/sbin/nologin" and user.pw_dir == "/nonexistent" and
            run("/usr/bin/id", "-u", "hearth") == str(user.pw_uid) and
            set(os.getgrouplist("hearth", user.pw_gid)) == {user.pw_gid} and
            [p.pw_name for p in pwd.getpwall()
             if p.pw_uid == user.pw_uid or p.pw_gid == group.gr_gid] == ["hearth"] and
            [g.gr_name for g in grp.getgrall() if g.gr_gid == group.gr_gid] == ["hearth"],
            "hearth user or socket group drift")
    return user.pw_uid, group.gr_gid


def host_response(release, config, command):
    reply = decode(run(release / "hearth-host", command, "--socket", SOCKET))
    expected = {"backend": "managed", "environment": config["environment"],
                "pool_guid": config["binding"]["pool_guid"], "managed": config["binding"]}
    require(reply["status"] == "verified" and reply["environment"] == config["environment"] and
            reply["binding"] == expected, "helper binding mismatch")
    if command == "provenance":
        resources = reply["resources"]
        require(resources["binding"] == expected and isinstance(resources["unsettled_jobs"], dict)
                and isinstance(resources["owners"], dict), "invalid helper provenance")
    return reply


def wait_for(probe, message, seconds=90):
    deadline = time.monotonic() + seconds
    while not probe():
        require(time.monotonic() < deadline, message)
        time.sleep(1)


def helper_ready(release, config, gid):
    def ready():
        try:
            st = SOCKET.lstat()
        except FileNotFoundError:
            return False
        parent = trusted(SOCKET.parent, directory=True)
        require(parent.st_gid == gid and stat.S_IMODE(parent.st_mode) == 0o750 and
                stat.S_ISSOCK(st.st_mode) and st.st_uid == 0 and st.st_gid == gid,
                "unexpected helper runtime directory or socket")
        # bind() creates 0700 under UMask=0077 before chmod sets 0660.
        mode = stat.S_IMODE(st.st_mode)
        require(mode in (0o700, 0o660), "unexpected helper socket mode")
        return mode == 0o660

    wait_for(ready, "helper socket not ready")
    host_response(release, config, "health")


def stop(name):
    run("systemctl", "stop", name, timeout=1020 if name == HOST else 90)
    require(properties(name, "ActiveState", "Result") ==
            {"ActiveState": "inactive", "Result": "success"}, f"unclean stop of {name}")


def require_stopped():
    for unit in (DAEMON, HOST):
        require(properties(unit, "ActiveState", "Result", "MainPID") ==
                {"ActiveState": "inactive", "Result": "success", "MainPID": "0"},
                "maintenance requires both workers cleanly stopped")


def initialize(config, plan, release, uid, gid):
    controller = STATE / "controller"
    # ManagedConfig::read requires root ownership, 0600 and root ancestry.
    # Bootstrap once with a temporary helper, before handing off any state.
    run("systemd-run", "--quiet", "--unit=" + INIT, "--property=Group=hearth",
        "--property=UMask=0077", "--property=RuntimeDirectory=hearth-host",
        "--property=RuntimeDirectoryMode=0750", release / "hearth-host", "serve",
        "--state-dir", STATE / "helper", "--socket", SOCKET, "--controller-user", "hearth", "--managed-config", ETC / "managed.json")
    try:
        helper_ready(release, config, gid)
        result = decode(run(release / "hearthd", "init", "--backend", "managed",
                            "--managed-config", ETC / "managed.json", "--data-dir", controller,
                            "--environment", config["environment"], "--host-socket", SOCKET,
                            "--network", plan["network"], "--port", plan["port"],
                            "--admin", plan["admin_endpoint_id"]))
        require(result["initialized"] is True, "bootstrap failed")
        server = decode(run(release / "hearth", "identity", "show", "--path",
                            controller / "identity.key"))["endpoint_id"]
        require(SHA.fullmatch(server), "unexpected server ID")
    finally:
        # A successful transient unit can be unloaded immediately after stop.
        run("systemctl", "stop", INIT)
    require({p.name for p in controller.iterdir()} == set(CONTROLLER), "unexpected init files")
    # Bind the public ID derived by the CLI to the exact root-owned key before
    # the controller gains write access. Keep this pin out of status/receipts.
    new_file(ETC / "identity.json", identity_pin(controller, 0, server))
    for name in CONTROLLER:
        private(controller / name)
        os.chown(controller / name, uid, gid, follow_symlinks=False)
    os.chown(controller, uid, gid, follow_symlinks=False)
    return server


def install(plan, directory, spec):
    mkdir(ETC)  # Exclusive install claim. Never resume a partial initialization.
    new_file(ETC / "plan.json", plan)
    mkdir(LIB, 0o755)
    mkdir(LIB / "releases", 0o755)
    new_file(LIB / PROGRAM.name, PROGRAM, 0o644)
    require(digest(LIB / PROGRAM.name) == plan["operator_sha256"], "installer changed")
    release_id = stage(directory, plan["binary_sha256"])
    activate(release_id, None)
    release = release_path(release_id)
    for name in UNITS:
        new_file(SYSTEM / name, PROGRAM.parent / "systemd" / name, 0o644)
    require(unit_hashes(SYSTEM) == plan["unit_sha256"], "unit changed")
    run("groupadd", "--system", "hearth")
    run("useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
        "--shell", "/usr/sbin/nologin", "--gid", "hearth", "hearth")
    uid, gid = account()
    mkdir(STATE, 0o750)
    os.chown(STATE, 0, gid)
    mkdir(STATE / "helper")
    mkdir(STATE / "receipts")
    mkdir(BACKUPS)
    run("systemd-analyze", "verify", *(SYSTEM / name for name in UNITS))
    run("systemctl", "daemon-reload")
    check_units()
    config = managed_config(spec, "assigned-on-create", lab_maintenance_only=plan["lab_maintenance_only"])
    require(config == plan["managed"], "reviewed managed policy changed during staging")
    image = config["binding"]["images"][0]
    if not CACHE.exists():
        mkdir(CACHE)
    trusted(CACHE, directory=True)
    new_file(Path(image["path"]), Path(spec["image"]["source"]), 0o400)
    check_image(Path(image["path"]), image, cached=True)
    # Recheck after staging, including any pool space consumed by this install.
    facts = discover()
    seal = host_checks(config, facts, True, network=plan["network"],
                       lab_maintenance_only=plan["lab_maintenance_only"])
    require(seal == plan["lab_base_id_sha256"], "lab seal changed during staging")
    require(fingerprint({k: v for k, v in facts.items() if k != "pools"}) == plan["inventory_sha256"],
            "host inventory changed during staging")
    quiescent(spec["node"])
    create_namespace(config)
    new_file(ETC / "managed.json", config)
    server = initialize(config, plan, release, uid, gid)
    pins = {k: plan[k] for k in PLAN_PINS}
    pins.update(environment=config["environment"], server_id=server, uid=uid, gid=gid,
                pool_guid=config["binding"]["pool_guid"], managed_sha256=fingerprint(config),
                plan_sha256=fingerprint(plan))
    new_file(ETC / "installed.json", pins)
    installed()
    start_pair(pins, config, release)
    admin = config["binding"]["admin_user"]

    def ready():
        resources = host_response(release, config, "provenance")["resources"]
        return not resources["unsettled_jobs"] and resources["owners"].get(admin, {}).get("ready") is True

    run("systemctl", "enable", HOST, DAEMON)
    if pins["exclusive_daily_backup_window"]:
        run("systemctl", "enable", "--now", TIMER)
    wait_for(ready, "administrator allocation did not settle, inspect the journals and check status", seconds=180)
    return {"installed": pins, "release": release_id, "descriptor": running(pins, release)}


def controller_binding(config):
    binding = config["binding"]
    scope = binding["scope"]
    return {"backend": "managed", "environment": config["environment"], "managed": binding,
            "disk_capacity_mib": scope["capacity_mib"],
            "min_memory_capacity_mib": scope["min_memory_capacity_mib"],
            "guest_images": [image["image_sha256"] for image in binding["images"]]}


def installed(*, resume_claim=None, helper_post_start=False):
    trusted(ETC, directory=True)
    private(ETC, directory=True)
    pins = read_json(ETC / "installed.json")
    config = read_json(ETC / "managed.json")
    binding = config["binding"]
    plan = read_json(ETC / "plan.json")
    require(fingerprint(plan) == pins["plan_sha256"] and all(plan[k] == pins[k] for k in PLAN_PINS),
            "install plan drift")
    require(fingerprint(config) == pins["managed_sha256"] and
            config["environment"] == pins["environment"] and binding["pool_guid"] == pins["pool_guid"],
            "managed configuration drift")
    trusted(LIB / "hearth_managed.py")
    require(digest(LIB / "hearth_managed.py") == pins["operator_sha256"] and
            unit_hashes(SYSTEM) == pins["unit_sha256"], "unit or operator drift")
    check_units()
    active = read_json(ETC / "active.json")
    if resume_claim is not None:
        active = resume_selection(resume_claim, pins, active)
    release = release_path(active["release"])
    require((LIB / "current").lstat().st_uid == trusted(LIB, directory=True).st_uid and
            (LIB / "current").readlink() == release and
            fingerprint(binaries(release)) == active["release"], "binary or release pointer drift")
    uid, gid = account()
    require((uid, gid) == (pins["uid"], pins["gid"]), "account drift")
    trusted(STATE, directory=True)
    controller, helper = STATE / "controller", STATE / "helper"
    for path, owner, names in ((controller, uid, CONTROLLER),
                               (helper, 0, ("initialized", "host-journal.redb"))):
        private(path, owner, directory=True)
        absent(path / "restore-review-required")
        for name in names:
            private(path / name, owner)
    cfg = read_json(controller / "config.json", uid)
    require(cfg == {"schema": 1, "host_socket": str(SOCKET), "network": pins["network"],
                    "port": pins["port"], "binding": controller_binding(config)},
            "controller configuration drift")
    # ExecStartPre/Post run inside the hardened helper service. They cannot
    # switch to the controller UID to launch another copy of the identity CLI.
    require(read_json(ETC / "identity.json") == identity_pin(controller, uid, pins["server_id"]),
            "server identity changed")
    seal = host_checks(config, discover(), False, network=pins["network"],
                       lab_maintenance_only=pins["lab_maintenance_only"])
    require(seal == plan["lab_base_id_sha256"], "lab seal changed")
    require(root_properties(config) == binding["scope"]["root_guid"], "ZFS root GUID changed")
    for image in binding["images"]:
        # ExecStartPre already hashed and inspected the entire pinned qcow2.
        # ExecStartPost rechecks file trust and waits for the bound helper.
        if helper_post_start:
            check_image_file(Path(image["path"]), cached=True)
        else:
            check_image(Path(image["path"]), image, cached=True)
    return pins, config, release


def descriptor(pins):
    data = read_json(STATE / "controller" / "server.json", pins["uid"])
    fields(data, "schema endpoint environment network")
    require(data["schema"] == 1 and data["environment"] == pins["environment"] and
            data["network"] == pins["network"] and data["endpoint"]["id"] == pins["server_id"],
            "server descriptor differs from installation")
    return data


def running(pins, release):
    for unit, uid, binary in ((HOST, 0, "hearth-host"), (DAEMON, pins["uid"], "hearthd")):
        state = properties(unit, "ActiveState", "MainPID")
        pid = int(state["MainPID"])
        require(state["ActiveState"] == "active" and pid > 0, f"{unit} inactive")
        proc = PROC / str(pid)
        ids = {line.split()[0]: line.split()[1:] for line in (proc / "status").read_text().splitlines()
               if line.startswith(("Uid:", "Gid:"))}
        require(ids == {"Uid:": [str(uid)] * 4, "Gid:": [str(pins["gid"])] * 4} and
                (proc / "exe").readlink() == release / binary,
                f"unexpected running process for {unit}")
    return descriptor(pins)


def start_pair(pins, config, release):
    run("systemctl", "start", HOST, timeout=200)
    helper_ready(release, config, pins["gid"])
    start_controller(pins, release)


def start_controller(pins, release):
    path = STATE / "controller" / "server.json"

    def version():
        try:
            st = path.lstat()
            return st.st_ino, st.st_mtime_ns
        except FileNotFoundError:
            return None

    previous = version()
    run("systemctl", "start", DAEMON)
    wait_for(lambda: version() not in (None, previous), "controller did not publish a new descriptor")
    running(pins, release)


def idle(pins, config, release):
    helper_ready(release, config, pins["gid"])
    response = host_response(release, config, "provenance")
    jobs = response["resources"]["unsettled_jobs"]
    if jobs:
        raise Busy("unsettled helper jobs")
    quiescent(config["binding"]["scope"]["node"])


def offline(pins, config, release):
    # Run controller inspection with exactly its normal privileges.
    result = decode(run(release / "hearthd", "inspect-offline", "--data-dir", STATE / "controller",
                        "--expected-server", pins["server_id"], "--expected-environment",
                        pins["environment"], user=(pins["uid"], pins["gid"]), timeout=300))
    require(result["server_id"] == pins["server_id"] and result["binding"] == controller_binding(config)
            and isinstance(result["operations"], list), "controller binding or operation list changed")
    for op in result["operations"]:
        if op["status"] in ("queued", "running", "blocked"):
            raise Busy("controller operations still pending")
        require(op["status"] in ("verified", "failed", "cancelled"), "unknown controller operation")
    return len(result["operations"])


def pin_args(pins):
    return ("--expected-environment", pins["environment"], "--expected-server", pins["server_id"],
            "--expected-pool-guid", pins["pool_guid"])


def verify(release, pins, bundle, receipt):
    trusted(bundle, directory=True)
    private(bundle, directory=True)
    private(bundle / "bundle.json")
    checksum = receipt["payload_sha256"]
    require(receipt["schema"] == 1 and SHA.fullmatch(checksum) and all(receipt[k] == pins[k] for k in
            ("environment", "server_id", "pool_guid")) and receipt["activates_workers"] is False
            and receipt["quarantined"] is False, "invalid backup receipt")
    for key in ("controller_revision", "helper_sequence", "operation_count"):
        number(receipt[key], 0, 2**64 - 1, key)
    checked = decode(run(release / "hearth-ops", "verify", "--bundle", bundle,
                         "--expected-bundle", checksum, *pin_args(pins), timeout=600))
    require(checked == receipt, "backup verification receipt differs")


def export(pins, release, candidate):
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex
    for path in (BACKUPS, STATE / "receipts"):
        trusted(path, directory=True)
        private(path, directory=True)
    bundle = BACKUPS / stamp
    absent(bundle)
    receipt = decode(run(release / "hearth-ops", "backup", "--controller-dir", STATE / "controller",
                         "--helper-dir", STATE / "helper", "--output", bundle,
                         "--external-effects-quiesced", *pin_args(pins), timeout=600))
    verify(release, pins, bundle, receipt)
    record = {"bundle": str(bundle), "receipt": receipt, "release": release.name,
              "candidate": candidate.name if candidate else None}
    new_file(STATE / "receipts" / (stamp + ".json"), record)
    # Emit the verified receipt even if the subsequent compatibility check or restart fails.
    print(f"verified {bundle} {receipt['payload_sha256']}", file=sys.stderr, flush=True)
    return record


def resume_selection(claim, pins, active):
    """Select an already approved release, without changing either pointer."""
    require(claim["environment"] == pins["environment"], "maintenance environment drift")
    if "switch" not in claim:
        require(claim == {"release": active["release"], "environment": pins["environment"]},
                "maintenance gate differs from the installed release")
        return active
    fields(claim, "release environment switch")
    switch = claim["switch"]
    fields(switch, "before target backup record_sha256")
    before = switch["before"]
    fields(before, "release previous")
    after = {"release": switch["target"], "previous": claim["release"]}
    require(before["release"] == claim["release"] != switch["target"],
            "invalid maintenance switch")
    link = (LIB / "current").readlink()
    if link == release_path(before["release"]):
        require(active == before, "unexpected previous release metadata")
        return before
    require(link == release_path(after["release"]) and active in (before, after),
            "unrecognized interrupted release switch")
    return after


def switch_receipt(claim, pins, release):
    switch = claim["switch"]
    stamp = switch["backup"]
    require(re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}", stamp), "invalid backup name")
    record = read_json(STATE / "receipts" / (stamp + ".json"))
    require(fingerprint(record) == switch["record_sha256"] and
            record["release"] == claim["release"] and record["candidate"] == switch["target"]
            and record["bundle"] == str(BACKUPS / stamp), "switch receipt changed")
    verify(release, pins, BACKUPS / stamp, record["receipt"])
    return record["receipt"]


def drain(pins, config, release, gate, claim):
    """Close admission. A busy host can skip the window before any export."""
    running(pins, release)
    idle(pins, config, release)
    new_file(gate, claim)
    stop(DAEMON)
    try:
        operations = offline(pins, config, release)
        idle(pins, config, release)
    except Busy:
        # Admission raced the stop. Keep the original helper running.
        try:
            require(installed() == (pins, config, release) and read_json(gate) == claim,
                    "installation drift during drain")
            helper_ready(release, config, pins["gid"])
        except Exception:
            stop(HOST)
            raise
        gate.unlink()
        sync_dir(ETC)
        start_controller(pins, release)
        raise
    except Exception:
        # Inspection or attestation failed. Leave a stopped pair for resume.
        stop(HOST)
        raise
    stop(HOST)
    try:
        quiescent(config["binding"]["scope"]["node"])
    except Busy:
        # External activity began during helper shutdown. No backup or switch
        # has begun. Restore only the exact, unchanged, cleanly stopped pair.
        require_stopped()
        require(installed() == (pins, config, release) and read_json(gate) == claim,
                "installation drift after drain")
        gate.unlink()
        sync_dir(ETC)
        start_pair(pins, config, release)
        raise
    return operations


def maintenance(pins, config, release, candidate=None, resume_claim=None, new_binaries=None,
                offline_rollback=False):
    gate = ETC / "maintenance"
    claim = {"release": release.name, "environment": pins["environment"]}
    original = None
    already_stopped = resume_claim is not None or offline_rollback
    if already_stopped:
        if offline_rollback:
            new_file(gate, claim)
        else:
            claim = resume_claim
        require_stopped()
        quiescent(config["binding"]["scope"]["node"])
        if "switch" in claim:
            original = switch_receipt(claim, pins, release)
    else:
        operations = drain(pins, config, release, gate, claim)
    # Strict export rejects a dirty stopped pair before any normal DB open.
    record = export(pins, release, candidate)
    if already_stopped:
        operations = offline(pins, config, release)
    require(record["receipt"]["operation_count"] == operations, "backup operation count differs")
    if candidate:
        if new_binaries:
            stage(*new_binaries)
        require(fingerprint(binaries(candidate)) == candidate.name, "candidate changed")
        verify(candidate, pins, Path(record["bundle"]), record["receipt"])
        before = read_json(ETC / "active.json")
        require(before["release"] == release.name and read_json(gate) == claim,
                "release or maintenance gate changed during verification")
        claim["switch"] = {"before": before, "target": candidate.name,
                           "backup": Path(record["bundle"]).name, "record_sha256": fingerprint(record)}
        replace_json(gate, claim)
        activate(candidate.name, release.name)
    if original is not None:
        require(all(record["receipt"][key] == original[key] for key in
                    ("controller_revision", "helper_sequence", "operation_count")),
                "journals changed during interrupted switch")
        active = read_json(ETC / "active.json")
        selected = resume_selection(claim, pins, active)
        require(selected["release"] == release.name and read_json(gate) == claim,
                "release or maintenance gate changed during resume")
        if selected != active:
            # A crash can interrupt the link rename before its directory fsync.
            sync_dir(LIB)
            replace_json(ETC / "active.json", selected)
    new_pins, new_config, current = installed()
    require(new_pins == pins and new_config == config and current == (candidate or release)
            and read_json(gate) == claim,
            "installation drift during maintenance")
    gate.unlink()
    sync_dir(ETC)
    start_pair(pins, config, current)
    return record


def review(plan, approval):
    token = fingerprint(plan)
    if approval is None:
        return {"review_only": True, "plan_sha256": token, "plan": plan}
    require(SHA.fullmatch(approval) and approval == token, "review digest differs, re-run dry run")
    return None


def authorize_backup(args, pins):
    if args.scheduled:
        utc = datetime.datetime.now(datetime.timezone.utc)
        require(pins["exclusive_daily_backup_window"] is True and utc.hour == 3 and
                30 <= utc.minute < 35, "scheduled backup outside approved window")
    else:
        require(args.external_effects_quiesced, "operator must assert external effects quiesced")


def operate(args):
    resume_claim = None
    if args.action == "resume":
        resume_claim = read_json(ETC / "maintenance")
        require(isinstance(resume_claim, dict), "invalid maintenance gate")
    pins, config, release = installed(resume_claim=resume_claim,
                                      helper_post_start=args.action == "check" and args.helper_ready)
    if args.action == "check":
        if args.helper_ready:
            helper_ready(release, config, pins["gid"])
        return {"checked": True, "release": release.name}
    if args.action != "resume":
        absent(ETC / "maintenance")
    if args.action == "descriptor":
        return running(pins, release)
    if args.action == "status":
        running(pins, release)
        helper_ready(release, config, pins["gid"])
        resources = host_response(release, config, "provenance")["resources"]
        scheduled = (properties("hearth-backup.service", "ActiveState", "Result", "ExecMainExitTimestamp")
                     if pins["exclusive_daily_backup_window"] else None)
        return {"pins": pins, "release": release.name,
                "scheduled_backup": scheduled,
                "unsettled_jobs": resources["unsettled_jobs"],
                "admin_ready": resources["owners"][config["binding"]["admin_user"]]["ready"]}
    if args.action in ("backup", "resume"):
        authorize_backup(args, pins)
        return maintenance(pins, config, release, resume_claim=resume_claim)

    offline_rollback = args.action == "rollback" and args.offline
    if offline_rollback:
        require_stopped()
        quiescent(config["binding"]["scope"]["node"])
    else:
        running(pins, release)
        idle(pins, config, release)
    source = None
    if args.action == "upgrade":
        hashes = binaries(args.bin_dir)
        target = fingerprint(hashes)
        require(target != release.name, "release is already active")
        dest = release_path(target)
        # An interrupted switch may have published the entire immutable build.
        if dest.exists() or dest.is_symlink():
            trusted(dest, directory=True)
            require(set(p.name for p in dest.iterdir()) == set(BINS) and binaries(dest) == hashes,
                    "staged release differs from reviewed binaries")
        else:
            source = (args.bin_dir, hashes)
    else:
        target = read_json(ETC / "active.json")["previous"]
        require(target and target == args.release, "rollback restricted to the last release")
        hashes = binaries(release_path(target))
        require(fingerprint(hashes) == target, "rollback binary drift")
    plan = {"action": args.action, "from": release.name, "to": target,
            "installation": pins, "binary_sha256": hashes}
    if offline_rollback:
        plan["offline"] = True
    dry_run = review(plan, args.apply)
    if dry_run:
        return dry_run
    require(args.compatible_state and args.external_effects_quiesced,
            "confirm state compatibility and exclusive maintenance window")
    return maintenance(pins, config, release, release_path(target), new_binaries=source,
                       offline_rollback=offline_rollback)


def arguments(argv):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="action", required=True)
    for name in ("discover", "status", "descriptor"):
        commands.add_parser(name, allow_abbrev=False)
    check = commands.add_parser("check", allow_abbrev=False)
    check.add_argument("--helper-ready", action="store_true",
                       help="post-start socket and binding check after a full image preflight")
    install_cmd = commands.add_parser("install", help="review a fresh installation by default",
                                      allow_abbrev=False)
    install_cmd.add_argument("--spec", type=Path, required=True)
    install_cmd.add_argument("--bin-dir", type=Path, required=True)
    install_cmd.add_argument("--lab-maintenance-only", action="store_true",
                             help="sealed empty pve-lab only, loopback maintenance without guest admission or KVM")
    install_cmd.add_argument("--apply", metavar="PLAN_SHA256")
    for name in ("upgrade", "rollback", "backup", "resume"):
        cmd = commands.add_parser(name, allow_abbrev=False)
        cmd.set_defaults(scheduled=False)
        if name == "backup":
            group = cmd.add_mutually_exclusive_group(required=True)
            group.add_argument("--scheduled", action="store_true")
            group.add_argument("--external-effects-quiesced", action="store_true")
        else:
            cmd.add_argument("--external-effects-quiesced", action="store_true", required=name == "resume")
        if name in ("upgrade", "rollback"):
            if name == "upgrade":
                cmd.add_argument("--bin-dir", type=Path, required=True)
            else:
                cmd.add_argument("--release", required=True)
                cmd.add_argument("--offline", action="store_true",
                                 help="review or apply rollback with both units cleanly stopped")
            cmd.add_argument("--compatible-state", action="store_true")
            cmd.add_argument("--apply", metavar="PLAN_SHA256")
    return cli.parse_args(argv)


def main(argv):
    args = arguments(argv)
    require(sys.platform == "linux" and os.geteuid() == 0, "run locally on Proxmox as root")
    os.umask(0o077)
    if args.action == "discover":
        return discover()
    if args.action == "install":
        trusted(args.spec)
        spec = read_json(args.spec)
        plan = install_plan(spec, args.bin_dir, lab_maintenance_only=args.lab_maintenance_only)
        return review(plan, args.apply) or install(plan, args.bin_dir, spec)
    require(PROGRAM == LIB / "hearth_managed.py", "use the installed operator for this command")
    if args.action in ("check", "status", "descriptor"):
        return operate(args)
    trusted(ETC, directory=True)
    lock = os.open(ETC, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return operate(args)
    finally:
        os.close(lock)


if __name__ == "__main__":
    try:
        sys.stdout.buffer.write(encoded(main(sys.argv[1:])))
    except (Refused, ValueError, TypeError, KeyError, AttributeError, OSError,
            subprocess.SubprocessError) as error:
        sys.exit(f"refused: {refusal_site(error)}: {error}")
