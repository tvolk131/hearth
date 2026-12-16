"""Allowlisted diagnostics for a CI summary. Raw exceptions stay in the private run tree."""
from pathlib import Path
import re
import subprocess
import traceback


class VerificationError(RuntimeError):
    """Only static assertion labels may be passed here."""


def require(condition, label):
    if not condition:
        raise VerificationError(label)


def operation(command):
    if isinstance(command, (list, tuple)):
        program = Path(command[0]).name
        if program in ("ssh-keygen", "qemu-img", "qemu-system-x86_64", "xorriso"):
            return program
        command = command[-1] if program == "ssh" else ""
    for action in ("discover", "install", "status", "descriptor", "backup", "upgrade", "rollback", "resume"):
        if "hearth_managed.py " + action in command:
            if action in ("install", "upgrade", "rollback"):
                return action + ("_apply" if " --apply " in command else "_review")
            return action
    for name, label in (("hearth-ops verify", "verify_backup"), ("hearth-ops restore", "restore"),
                        ("hearth-ops review-restore", "review_restore"), ("hearth-host provenance", "provenance"),
                        ("hearth --profile", "rpc"), ("hearth profile", "profile"), ("identity new", "identity"),
                        ("systemctl", "systemd"), ("sha256sum --strict", "extract_archive"),
                        ("pvesh", "pve_inventory"), ("zfs ", "zfs"), ("zpool ", "zpool"),
                        ("python3 -I -", "guest_python")):
        if name in command:
            return label
    return "lab_command"


def category(status, stderr):
    if status == 70:
        return "disposable_identity_mismatch"
    message = str(stderr).lower()
    for phrase, label in (("review digest", "review_mismatch"), ("inventory changed", "inventory_drift"),
                          ("failed to connect", "connection_failure"), ("permission denied", "permission_denied"),
                          ("no space", "disk_full"), ("timeout", "timeout"), ("timed out", "timeout"),
                          ("helper socket", "helper_socket"), ("controller", "controller"),
                          ("kvm", "kvm_unavailable"), ("active proxmox tasks", "busy"),
                          ("still running", "busy"), ("systemctl", "systemd"), ("systemd", "systemd"),
                          ("checksum", "checksum"), ("binding", "binding"), ("refused:", "operator_refusal")):
        if phrase in message:
            return label
    return "ssh_transport" if status == 255 else "command_failed"


def service_diagnostics(text):
    """Copy only source line numbers, fixed labels and systemd exit codes."""
    text = str(text)
    result = {}
    sites = re.findall(r"hearth_managed\.py lines (\d{1,5}(?:,\d{1,5}){0,20}):", text)
    if sites:
        result["operator_lines"] = [list(map(int, row.split(","))) for row in dict.fromkeys(sites)]
    codes = re.findall(r"code=(?:exited|killed), status=(\d{1,3})(?:/|\b)", text)
    if codes:
        result["exit_codes"] = sorted(set(map(int, codes)))
    for phase in ("ExecStartPre", "ExecStart", "ExecStartPost"):
        status = re.search(rf"^{phase}=.*?code=(?:exited|killed)\s*;\s*status=(\d{{1,3}})\b", text, re.M)
        if status:
            result[phase] = int(status[1])
    labels = ("systemd-analyze verify", "systemd-run", "systemctl start", "systemctl stop",
              "systemctl show", "systemctl daemon-reload", "systemctl enable",
              "hearth-host.service", "hearthd.service", "hearth-initialize.service",
              "hearth-backup.service", "hearth-backup.timer", "incomplete systemd response",
              "failed at step", "failed to set up mount namespacing", "read-only file system",
              "no such file or directory", "permission denied", "operation not permitted",
              "address family not supported", "pvesh get failed", "zfs get failed", "zpool list failed",
              "helper socket", "controller account lookup failed", "unexpected unit", "binding mismatch")
    lower = text.lower()
    matches = [label for label in labels if label in lower]
    if matches:
        result["signals"] = matches
    return result


def failure_record(error):
    frames = [{"file": Path(frame.filename).name, "function": frame.name, "line": frame.lineno}
              for frame in traceback.extract_tb(error.__traceback__)]
    record = {"class": type(error).__name__, "frames": frames}
    if isinstance(error, VerificationError):
        record["check"] = str(error)
    if isinstance(error, subprocess.TimeoutExpired):
        record.update(operation=operation(error.cmd), status="timeout", category="timeout")
    if isinstance(error, subprocess.CalledProcessError):
        record.update(operation=operation(error.cmd), status=error.returncode,
                      category=category(error.returncode, error.stderr))
        record.update(service_diagnostics(error.stderr))
    return record
