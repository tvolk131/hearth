"""Verify CI's fresh disposable lab summaries against the exact Linux packages."""
import argparse
import json
import pathlib
import subprocess

import lab
from install_failure import require
from install_release import read_release


def summary(home, suite, backend):
    paths = list(home.glob(f"run-{suite}-*/evidence/summary.json"))
    require(len(paths) == 1, f"Expected exactly one {suite} summary from a fresh workspace")
    evidence = json.loads(paths[0].read_text())
    require(evidence["complete"] is True and evidence["production_contacted"] is False
            and evidence["backend"] == backend and evidence["checks"] and "error" not in evidence,
            f"Invalid or incomplete {suite} evidence")
    return evidence


def verify(home, candidate, baseline):
    probe = json.loads((home / "nested-kvm.json").read_text())
    nested = probe["supported"]
    require(type(nested) is bool and probe["outer"]["accelerator"] == "kvm",
            "Expected an explicit capability result inside hardware-accelerated Proxmox")
    require(candidate.release_id != baseline.release_id, "Identical binary releases")
    binaries = {name: candidate.binaries[name] for name in ("hearth", "hearthd", "hearth-host")}
    suites = {"controller": "real-proxmox-iroh-controller"}
    if nested:
        suites["managed"] = "managed"
    else:
        require(not list(home.glob("run-managed-*")), "Unexpected managed run without nested KVM")
    counts = {}
    for suite, backend in suites.items():
        result = summary(home, suite, backend)
        require(result["nested_guest_boot_verified"] is True and result["emulation"]["accelerator"] == "kvm"
                and result["proxmox"] == probe["proxmox"] and result["artifacts_sha256"] == binaries,
                f"{suite} did not boot a guest with the expected Proxmox and candidate binaries")
        counts[suite] = len(result["checks"])
    install = summary(home, "install", "managed")
    require("interrupted_upgrade_resumed_with_verified_backups" in install["checks"],
            "Installer did not exercise interrupted upgrade recovery")
    require("reviewed_offline_rollback_preserved_current_journals" in install["checks"],
            "Installer did not exercise offline rollback")
    require(install["suite"] == "install" and install["outer_accelerator"] == "kvm"
            and install["archive_sha256"] == candidate.sha256 and install["previous_archive_sha256"] == baseline.sha256
            and install["maintenance_only"] is (not nested) and install["nested_guest_boot_verified"] is nested
            and install["managed_vm_lifecycle_verified"] is nested, "Installer scope or package mismatch")
    counts["install"] = len(install["checks"])
    return {"schema": 1, "managed_guest_qualified": nested, "proxmox": probe["proxmox"],
            "archive_sha256": candidate.sha256, "previous_archive_sha256": baseline.sha256,
            "checks_passed": counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=pathlib.Path)
    parser.add_argument("--previous-archive", required=True, type=pathlib.Path)
    args = parser.parse_args()
    result = verify(lab.HOME, read_release(args.archive), read_release(args.previous_archive))
    result["commit"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=lab.ROOT, text=True).strip()
    lab.atomic_json(lab.HOME / "qualification.json", result)
    for name, count in result["checks_passed"].items():
        print(f"- {name.capitalize()} passed {count} checks.")
    print("- The upgrade and rollback used two builds of this revision.")
    if not result["managed_guest_qualified"]:
        print("- **Maintenance only. Managed guest boot and concurrency remain unverified.**")


if __name__ == "__main__":
    main()
