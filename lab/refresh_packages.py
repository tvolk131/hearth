#!/usr/bin/env python3
"""Resolve a candidate lock in a throwaway lab, or import trusted packages.txt.

Review the inputs.json and packages.lock diff and verify with a clean, pinned
lab.py build before adopting it. The discovery VM never becomes a cached base.
"""
import argparse
import datetime
import fcntl
import hashlib
import pathlib
import secrets
import tempfile

import lab


def discover(snapshot, timeout):
    lab.HOME.mkdir(mode=0o700, exist_ok=True)
    with (lab.HOME / "lab.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        source = lab.download()
        with tempfile.TemporaryDirectory(prefix="refresh-", dir=lab.HOME) as temporary:
            directory = pathlib.Path(temporary)
            nonce = secrets.token_hex(16)
            lab.run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b",
                     str(source), str(directory / "root.qcow2"), "16G"])
            lab.seed(directory, nonce, refresh_snapshot=snapshot)
            with lab.boot(directory, nonce) as process:
                lab.ready(directory, process, timeout, installing=True)
                result = lab.ssh(directory, "dpkg-query -W", capture_output=True, text=True, check=True, timeout=120)
            if process.returncode != 0:
                raise RuntimeError("Discovery VM did not shut down cleanly")
            return result.stdout


def update(snapshot, report):
    inventory = lab.package_inventory(report)
    names = [line.split("\t")[0] for line in inventory.splitlines()]
    required = {"apt", "dpkg", "proxmox-default-kernel", "proxmox-ve", "pve-manager",
                "pve-qemu-kvm", "postfix", "open-iscsi", "chrony", "zfsutils-linux"}
    if len(names) != len(set(names)) or required.difference(names):
        raise RuntimeError("Duplicate packages or missing bootstrap packages in inventory")
    digest = hashlib.sha256(inventory.encode("ascii")).hexdigest()
    lock = lab.ROOT / "lab/packages.lock"
    temporary = lock.with_suffix(".tmp")
    temporary.write_text(inventory)
    temporary.replace(lock)
    lab.atomic_json(lab.ROOT / "lab/inputs.json", dict(lab.INPUTS, debian_snapshot=snapshot, packages_sha256=digest))
    print(f"Locked {len(names)} packages. Review both files and verify with a fresh lab.py build.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", required=True, help="Past Debian snapshot in UTC, YYYYMMDDTHHMMSSZ")
    parser.add_argument("--from-inventory", type=pathlib.Path, help="Trust an existing base/packages.txt and skip discovery")
    parser.add_argument("--timeout", type=int, default=5400)
    args = parser.parse_args()
    fmt = "%Y%m%dT%H%M%SZ"
    try:
        date = datetime.datetime.strptime(args.snapshot, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        parser.error("Expected a UTC snapshot timestamp in YYYYMMDDTHHMMSSZ format")
    if date.strftime(fmt) != args.snapshot or date >= datetime.datetime.now(datetime.timezone.utc):
        parser.error("Specify a past UTC snapshot in YYYYMMDDTHHMMSSZ format")
    report = args.from_inventory.read_text() if args.from_inventory else discover(args.snapshot, args.timeout)
    update(args.snapshot, report)


if __name__ == "__main__":
    main()
