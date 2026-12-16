"""Verify the two Linux packages and independently pin the operator's plans."""
from dataclasses import dataclass
import hashlib
import io
import json
import re
import tarfile

import managed_suite
from install_failure import require


INPUT = "/root/hearth-input"
HOST_TOOLS = ("hearth", "hearth-host", "hearthd", "hearth-ops")
UNITS = ("hearth-host.service", "hearthd.service", "hearth-backup.service", "hearth-backup.timer")
SHA = re.compile("[0-9a-f]{64}")
VM_IDS = {"frank": 9201, "heidi": 9202}


def fingerprint(value):
    body = json.dumps(value, sort_keys=True, allow_nan=False, indent=2) + "\n"
    return hashlib.sha256(body.encode()).hexdigest()


@dataclass(frozen=True, repr=False)
class Release:
    data: bytes
    sha256: str
    hashes: dict

    @property
    def binaries(self):
        return {name: self.hashes["bin/" + name] for name in HOST_TOOLS}

    @property
    def release_id(self):
        return fingerprint(self.binaries)

    def stage(self, remote, destination):
        # Only extract in the pinned disposable VM. Recheck the exact bytes
        # sent over SSH before extraction, then all files before execution.
        remote(f"umask 077; set -Ce; mkdir {destination}; cd {destination}; "
               f"cat >package.tar.gz; echo '{self.sha256}  package.tar.gz' | sha256sum -c -; "
               "tar -xzf package.tar.gz --strip-components=1 --keep-old-files --no-same-owner; "
               "sha256sum --strict -c SHA256SUMS", input=self.data, timeout=300)


def read_release(path):
    """Freeze a trusted build without loading any code from it on the runner."""
    require(path.is_file() and not path.is_symlink(), "expected a regular Linux release archive")
    data = path.read_bytes()
    hashes = {}
    manifest = None
    with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as archive:
        root = archive.next()
        require(root and root.isdir() and re.fullmatch(r"hearth-[0-9][0-9A-Za-z.+-]*-linux-x86_64",
                                                       root.name), "invalid Linux archive root")
        for entry in iter(archive.next, None):
            prefix, _, name = entry.name.partition("/")
            require(prefix == root.name and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*", name)
                    and not entry.mode & 0o7022, "unsafe release path or mode")
            if entry.isdir():
                require(name in ("bin", "deploy", "deploy/systemd", "docs"), "unexpected directory")
                continue
            require(entry.isreg() and name not in hashes, "release contains a link or duplicate")
            with archive.extractfile(entry) as source:
                if name == "SHA256SUMS":
                    require(manifest is None and entry.size < 65536, "invalid manifest")
                    manifest = source.read()
                    continue
                header = source.read(20)
                if name.startswith("bin/"):
                    require(entry.mode & 0o111 and header[:6] == b"\x7fELF\x02\x01"
                            and header[18:] == b"\x3e\x00", "expected Linux amd64 executable")
                digest = hashlib.sha256(header)
                for block in iter(lambda: source.read(1024**2), b""):
                    digest.update(block)
                hashes[name] = digest.hexdigest()
    expected = "".join(f"{hashes[name]}  {name}\n" for name in sorted(hashes)).encode()
    require(manifest == expected, "release SHA256SUMS does not cover the exact archive")
    required = {"deploy/hearth_managed.py", "deploy/managed.example.json", "bin/hearth-inventory",
                *("bin/" + name for name in HOST_TOOLS), *("deploy/systemd/" + name for name in UNITS)}
    require(required <= hashes.keys(), "incomplete Linux release")
    return Release(data, hashlib.sha256(data).hexdigest(), hashes)


def fixture(nonce, pool_guid, machine, image, admin, *, maintenance_only=False):
    """Build the operator input and the expected root policy independently of deploy/."""
    require(SHA.fullmatch(admin), "invalid administrator endpoint")
    config = managed_suite.managed_config(nonce, pool_guid, "1", machine, image)
    binding = config["binding"]
    binding["admin_only_mutations"] = maintenance_only
    scope = binding["scope"]
    scope.update(capacity_mib=12288, min_memory_capacity_mib=1536, memory_capacity_mib=2048,
                 vm_ids=list(VM_IDS.values()), root_guid="assigned-on-create")
    if maintenance_only:
        scope["limits"].update(disk_mib=4096, budget_mib=4096)
    binding["guest_network"]["addresses"]["9202"] = "10.77.0.12"
    spec = {key: value for key, value in scope.items()
            if key not in ("root_dataset", "root_guid", "storage_prefix", "vm_ids")}
    spec.update({key: value for key, value in binding.items()
                 if key not in ("scope", "images", "imported_vms")})
    metadata = {k: v for k, v in binding["images"][0].items() if k != "path"}
    spec.update(environment=nonce, admin_endpoint_id=admin, network="loopback", port=7777,
                exclusive_daily_backup_window=False, image={**metadata, "source": INPUT + "/guest.qcow2"})
    return spec, config


def install_plan(spec, config, facts, package, previous, base):
    require(facts["node"] == "pve-lab" and facts["machine_id_sha256"] == spec["machine_id_sha256"]
            and facts["pools"]["labpool"]["guid"] == spec["pool_guid"]
            and facts["pools"]["labpool"]["health"] == "ONLINE"
            and "vmbr77" in facts["bridges_up"] and facts["vm_ids_in_use"] == [],
            "discovery differs from the empty disposable Proxmox fixture")
    return {
        "action": "fresh-install", "managed": config, "pve_version": facts["pve_version"],
        "inventory_sha256": fingerprint({k: v for k, v in facts.items() if k != "pools"}),
        "spec_sha256": fingerprint(spec), "admin_endpoint_id": spec["admin_endpoint_id"],
        "network": "loopback", "port": 7777, "exclusive_daily_backup_window": False,
        "lab_maintenance_only": spec["admin_only_mutations"],
        "lab_base_id_sha256": (hashlib.sha256((base + "\n").encode()).hexdigest()
                               if spec["admin_only_mutations"] else None),
        "binary_sha256": previous.binaries,
        "unit_sha256": {name: package.hashes["deploy/systemd/" + name] for name in UNITS},
        "operator_sha256": package.hashes["deploy/hearth_managed.py"],
    }


def approve(review, expected):
    token = fingerprint(expected)
    require(review.get("review_only") is True and review.get("plan_sha256") == token
            and fingerprint(review["plan"]) == token, "operator review differs from pinned plan")
    return token
