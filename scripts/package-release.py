"""Assemble portable Hearth archives. Uses only allowlisted files from this checkout."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import struct
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def run(*args, cwd=ROOT):
    subprocess.run(args, cwd=cwd, check=True)


def output(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def version():
    metadata = json.loads(output("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"))
    return next(pkg["version"] for pkg in metadata["packages"] if pkg["name"] == "hearth")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def check_static_linux(path):
    # ELF64, little-endian, AMD64, executable or PIE, without a runtime loader.
    with path.open("rb") as src:
        header = src.read(64)
        require(len(header) == 64 and header[:6] == b"\x7fELF\x02\x01" and
                header[16:20] in (b"\x02\x00\x3e\x00", b"\x03\x00\x3e\x00"),
                f"{path} is not an x86_64 Linux executable")
        offset, = struct.unpack_from("<Q", header, 32)
        size, count = struct.unpack_from("<HH", header, 54)
        require(size >= 56 and count > 0, f"No program headers in {path}")
        for index in range(count):
            src.seek(offset + index * size)
            kind, = struct.unpack("<I", src.read(4))
            require(kind != 3, f"{path} requires an external dynamic loader")


def linux(stage, release, destination, binary):
    folder = stage / f"hearth-{release}-linux-x86_64"
    for directory in ("bin", "deploy/systemd", "docs"):
        (folder / directory).mkdir(parents=True)
    for name in ("hearth", "hearth-inventory", "hearth-ops", "hearth-host", "hearthd"):
        path = binary / name
        check_static_linux(path)
        require(os.access(path, os.X_OK), f"Missing executable {path}")
        shutil.copy2(path, folder / "bin" / name)
    for name in ("hearth_managed.py", "managed.example.json", "systemd/hearth-host.service",
                 "systemd/hearthd.service", "systemd/hearth-backup.service", "systemd/hearth-backup.timer"):
        shutil.copyfile(DEPLOY / name, folder / "deploy" / name)
    for name in ("LICENSE", "docs/cli.md", "docs/install.md", "docs/deployment-recovery.md",
                 "docs/storage-retention.md", "docs/persistent-management.md"):
        shutil.copyfile(ROOT / name, folder / name)
    manifest = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(folder)}\n"
                       for p in sorted(folder.rglob("*")) if p.is_file())
    (folder / "SHA256SUMS").write_text(manifest)
    with destination.open("wb") as raw, gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=0) as stream, tarfile.open(
                fileobj=stream, mode="w|") as archive:
        def portable(info):
            # Host account names, file owners and local timestamps are irrelevant.
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = 0
            info.mode = 0o755 if info.isdir() or info.name.startswith(folder.name + "/bin/") else 0o644
            return info
        archive.add(folder, arcname=folder.name, filter=portable)


def macos(stage, release, destination, binary):
    require(platform.system() == "Darwin", "Building the macOS app requires macOS.")
    swift = "/usr/bin/swift"
    package = ROOT / "macos"
    run(swift, "build", "-c", "release", cwd=package)
    built = Path(output(swift, "build", "--show-bin-path", "-c", "release", cwd=package))
    app = stage / "Hearth.app"
    contents = app / "Contents"
    resources = contents / "Resources"
    (resources / "bin").mkdir(parents=True)
    (contents / "MacOS").mkdir()
    shutil.copy2(built / "Hearth", contents / "MacOS/Hearth")
    shutil.copyfile(ROOT / "LICENSE", resources / "LICENSE")
    iconset = stage / "Hearth.iconset"
    iconset.mkdir()
    run(swift, package / "scripts/icon.swift", iconset)
    run("/usr/bin/iconutil", "-c", "icns", iconset, "-o", resources / "Hearth.icns")
    metadata = dict(CFBundleExecutable="Hearth", CFBundleIdentifier="dev.hearth.Hearth",
                    CFBundleName="Hearth", CFBundleDisplayName="Hearth", CFBundlePackageType="APPL",
                    CFBundleShortVersionString=release, CFBundleVersion=release, LSMinimumSystemVersion="14.0",
                    CFBundleIconFile="Hearth.icns", NSHighResolutionCapable=True,
                    PveDevSettingsSuite="dev.hearth.Hearth", PveDevLedgerNamespace="Hearth")
    (contents / "Info.plist").write_bytes(plistlib.dumps(metadata))
    identity = os.environ.get("HEARTH_SIGN_IDENTITY") or "-"
    args = ["/usr/bin/codesign", "--force", "--sign", identity]
    if identity != "-":
        args.extend(["--timestamp", "--options", "runtime"])
    for name in ("hearth", "hearth-inventory"):
        path = resources / "bin" / name
        shutil.copy2(binary / name, path)
        require(output(path, "--version").split() == [name, release], f"Wrong version of {name}")
        for line in output("/usr/bin/otool", "-L", path).splitlines()[1:]:
            require(line.strip().startswith(("/usr/lib/", "/System/Library/")), f"Nonportable dependency {line}")
        run(*args, path)
    run(*args, app)
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", app)
    run("/usr/bin/ditto", "-c", "-k", "--keepParent", app, destination)
    run("/usr/bin/unzip", "-tq", destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system", choices=("macos", "linux"))
    parser.add_argument("--bin-dir", type=Path, help="Directory of release binaries for that platform")
    parser.add_argument("--out", type=Path, default=ROOT / "target/dist")
    args = parser.parse_args()
    release = version()
    if args.system == "macos":
        builder = macos
        filename = f"Hearth-{release}-macos-{platform.machine()}.zip"
        default = ROOT / "target/release"
    else:
        builder = linux
        filename = f"hearth-{release}-linux-x86_64.tar.gz"
        default = ROOT / "target/x86_64-unknown-linux-musl/release"
    directory = args.out.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        stage = Path(temporary)
        archive = stage / filename
        builder(stage, release, archive, (args.bin_dir or default).resolve())
        receipt = stage / (filename + ".sha256")
        receipt.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {filename}\n")
        for item in (archive, receipt):
            print(item.replace(directory / item.name))


if __name__ == "__main__":
    main()
