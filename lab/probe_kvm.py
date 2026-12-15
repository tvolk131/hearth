"""Test nested VM and vCPU creation inside a disposable sealed Proxmox boot."""
import argparse
import fcntl
import json
import os
import pathlib
import re
import tempfile

import lab


# Only an absent CPU feature or device is a capability result. Broken KVM,
# a failed boot and transport errors must not quietly skip qualification.
PROBE = """import fcntl, json, os, pathlib
flags = set(pathlib.Path('/proc/cpuinfo').read_text().split())
extensions = sorted(flags & {'vmx', 'svm'})
device = pathlib.Path('/dev/kvm').is_char_device()
result = dict(extensions=extensions, device=device, supported=False)
if extensions and device:
    fd = os.open('/dev/kvm', os.O_RDWR | os.O_CLOEXEC)
    try:
        result['api'] = fcntl.ioctl(fd, 0xAE00)
        if result['api'] != 12:
            raise RuntimeError('unsupported KVM API')
        vm = fcntl.ioctl(fd, 0xAE01, 0)
        try:
            cpu = fcntl.ioctl(vm, 0xAE41, 0)
            os.close(cpu)
            result['supported'] = True
        finally:
            os.close(vm)
    finally:
        os.close(fd)
print(json.dumps(result))
"""


def probe(timeout):
    base = lab.HOME / "base"
    lab.build(timeout)
    info = json.loads((base / "build.json").read_text())
    nonce = info["nonce"]
    if not re.fullmatch("[0-9a-f]{32}", nonce) or info.get("seal_sha256") != lab.seal_digest():
        raise RuntimeError("Expected a sealed lab base and a valid nonce")
    emulation = lab.choose_emulation("multi")
    with tempfile.TemporaryDirectory(prefix="probe-", dir=lab.HOME) as tmp:
        directory = pathlib.Path(tmp)
        lab.run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b",
                 str(base / "root.qcow2"), str(directory / "root.qcow2")])
        lab.seed(directory, nonce)
        with lab.boot(directory, nonce, emulation=emulation) as process:
            version = lab.ready(directory, process, timeout)
            reply = lab.ssh(directory, f'test "$(hostname)" = pve-lab && '
                            f'test "$(cat /etc/pve-dev-lab-id)" = {nonce} && python3 -I -',
                            input=PROBE, text=True, capture_output=True, check=True, timeout=45)
            result = json.loads(reply.stdout)
        if process.returncode != 0 or type(result.get("supported")) is not bool:
            raise RuntimeError("Unclean shutdown or invalid KVM probe response")
    return {"schema": 1, "proxmox": version, "outer": emulation, **result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--require", action="store_true", help="Fail when nested KVM is absent")
    arguments = parser.parse_args()
    os.environ["PVE_LAB_ACCEL"] = "kvm"
    lab.HOME.mkdir(mode=0o700, exist_ok=True)
    with (lab.HOME / "lab.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = lab.HOME / "nested-kvm.json"
        path.unlink(missing_ok=True)
        result = probe(arguments.timeout)
        lab.atomic_json(path, result)
    print(json.dumps(result))
    if arguments.require and not result["supported"]:
        raise SystemExit("Nested KVM unavailable inside disposable Proxmox")


if __name__ == "__main__":
    main()
