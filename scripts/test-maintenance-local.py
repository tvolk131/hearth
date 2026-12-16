#!/usr/bin/env python3
"""Run real Hearth processes in temporary state with a simulated helper only."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import secrets
import signal
import subprocess
import tempfile
import time


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=Path(__file__).resolve().parent.parent / "target/debug")
    binary = parser.parse_args().bin_dir.resolve()
    client = binary / "hearth"
    daemon_bin = binary / "hearthd"
    helper_bin = binary / "hearth-host"
    ops = binary / "hearth-ops"
    temp_parent = Path("/private/tmp") if Path("/private/tmp").is_dir() else Path("/tmp").resolve()
    with tempfile.TemporaryDirectory(prefix="hearth-drill-", dir=temp_parent) as temporary, contextlib.ExitStack() as cleanup:
        root = Path(temporary).resolve()
        environment = secrets.token_hex(16)
        identity = root / "admin.key"
        retired = root / "retired.key"

        def stop(child):
            if child.poll() is None:
                child.send_signal(signal.SIGCONT)
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)

        def start(name, *parts):
            log = cleanup.enter_context((root / f"{name}.log").open("w+"))
            child = subprocess.Popen([str(p) for p in parts], stdout=log, stderr=log)
            cleanup.callback(stop, child)
            return child, log

        def wait(service, predicate):
            child, log = service
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline and child.poll() is None:
                if predicate():
                    return
                time.sleep(0.1)
            log.seek(0)
            raise RuntimeError(f"fixture did not become ready (exit {child.poll()}): {log.read()}")

        def run(*parts, request=None, code=0):
            result = subprocess.run([str(p) for p in parts], input=json.dumps(request) if request else None,
                                    capture_output=True, text=True, timeout=35)
            require(result.returncode == code, f"{parts[:2]} exited {result.returncode}: {result.stderr}")
            return result

        def command(*parts):
            return json.loads(run(*parts).stdout)

        def invoke(profile, request, denied=False):
            result = run(client, "--profile", profile, "rpc", request=request, code=2 if denied else 0)
            response = json.loads(result.stdout)
            if denied:
                require(not response["ok"] and response["error"]["code"] == "forbidden", response)
                return
            require(response["ok"], response)
            return response["result"]

        def serve(name, state, world, socket, expected=None):
            helper = start(name + "-helper", helper_bin, "serve", "--state-dir", state / "helper",
                           "--socket", socket, "--simulate", "--environment", environment, "--world", world)
            wait(helper, socket.exists)
            controller = state / "controller"
            daemon = start(name + "-daemon", daemon_bin, "serve", "--data-dir", controller)
            descriptor = controller / "server.json"
            wait(daemon, descriptor.exists)
            server_id = json.loads(descriptor.read_text())["endpoint"]["id"]
            require(not expected or server_id == expected, "wrong rehearsal server identity")
            profile = root / f"{name}.json"
            run(client, "profile", "--identity", identity, "--server", descriptor,
                "--expected-server", server_id, "--output", profile)
            wait(daemon, lambda: invoke(profile, {"action": "whoami"})["ready"])
            return daemon[0], helper[0], profile, server_id

        def source(state, world):
            return ["--controller-dir", state / "controller", "--helper-dir", state / "helper",
                    "--simulated-world", world]

        def pinned(server_id):
            return ["--expected-environment", environment, "--expected-server", server_id,
                    "--expected-pool-guid", pool_guid]

        def restore(bundle, receipt, output, pins):
            args = ["--bundle", bundle, "--expected-bundle", receipt["payload_sha256"], *pins]
            verified = command(ops, "verify", *args)
            require(verified == receipt, "verification receipt differs")
            restored = command(ops, "restore", *args, "--output", output)
            require(restored["quarantined"] and not restored["activates_workers"], restored)
            return [*args, "--restored", output]

        # The only runnable copy is a new loopback simulator with one active
        # device and a fully settled bootstrap. Exercise revocation over RPC.
        admin = command(client, "identity", "new", "--path", identity)["endpoint_id"]
        revoked = command(client, "identity", "new", "--path", retired)["endpoint_id"]
        socket = root / "host.sock"
        world = root / "world.json"
        run(daemon_bin, "init", "--data-dir", root / "controller", "--admin", admin,
            "--environment", environment, "--host-socket", socket, "--backend", "simulated")
        daemon, helper, profile, server = serve("original", root, world, socket)
        invoke(profile, {"action": "enroll_device", "user_id": "erin", "endpoint_id": revoked, "label": "retired"})
        invoke(profile, {"action": "revoke_device", "endpoint_id": revoked})
        stop(daemon)
        stop(helper)
        require(daemon.returncode == helper.returncode == 0, "original service shutdown failed")
        pool_guid = json.loads(world.read_text())["pool_guid"]
        current = source(root, world)
        clean = root / "clean"
        receipt = command(ops, "backup", *current, "--output", clean, "--external-effects-quiesced", *pinned(server))
        review_args = restore(clean, receipt, root / "clean-restore", pinned(server)) + current
        review = command(ops, "review-restore", *review_args)
        evidence = review["evidence"]
        require(evidence["simulation_blocker"] is None, evidence["simulation_blocker"])
        require(any(d["endpoint_id"] == revoked and d["revoked"] for d in evidence["devices"]), "revocation missing")
        active = root / "simulation"
        activation = command(ops, "activate-simulation", *review_args, "--output", active,
                             "--expected-review", review["review_sha256"], "--expected-admin", admin,
                             "--external-effects-quiesced")
        require(activation["new_server_id"] != server and activation["restored_quarantined"], activation)
        state = active / "ready"
        world = state / "simulated-world.json"
        daemon, helper, profile, server = serve("rehearsal", state, world, Path(activation["host_socket"]),
                                                activation["new_server_id"])
        denied = root / "denied.json"
        run(client, "profile", "--identity", retired, "--server", state / "controller/server.json",
            "--expected-server", server, "--output", denied)
        invoke(denied, {"action": "whoami"}, denied=True)

        # Stop the helper before admission. Neither the crash nor recovery may
        # submit this intent or create a simulated VM.
        helper.send_signal(signal.SIGSTOP)
        request_id = "offline-backup-durable-create"
        accepted = invoke(profile, {"action": "create_vm", "request_id": request_id, "name": "restore-me",
                                    "disk_mib": 32, "memory_mib": 128, "min_memory_mib": 128,
                                    "cores": 1, "owner": None})
        require(accepted["status"] == "queued", accepted)
        for child in [daemon, helper]:
            child.kill()
            require(child.wait(timeout=10) == -signal.SIGKILL, "expected SIGKILL")

        def originals():
            return [hashlib.sha256(p.read_bytes()).hexdigest() for p in
                    (state / "controller/state.redb", state / "helper/host-journal.redb", world)]

        before = originals()
        backup = root / "crash"
        args = [*source(state, world), "--output", backup, "--external-effects-quiesced", *pinned(server)]
        refused = run(ops, "backup", *args, code=1)
        require("Database repair aborted" in refused.stderr and not backup.exists(), refused.stderr)
        receipt = command(ops, "recover-offline", *args)
        require(originals() == before, "offline recovery changed an original")
        restored = root / "restore"
        review_args = restore(backup, receipt, restored, pinned(server))
        evidence = command(ops, "review-restore", *review_args)["evidence"]
        saved = next(op for op in evidence["operations"] if op["operation_id"] == accepted["operation_id"])
        require(saved["status"] == "queued" and saved["vm_id"] == accepted["vm_id"]
                and saved["request_id"] == request_id, saved)
        require(evidence["simulation_blocker"] and evidence["compared_with"] is None, "queued state approved")
        require(all(job["operation_id"] != accepted["operation_id"] for job in evidence["jobs"]), "unexpected job")
        require(not json.loads((restored / "simulated-world.json").read_text())["vms"], "unexpected VM effect")
        for parts in [
            [daemon_bin, "serve", "--data-dir", restored / "controller"],
            [helper_bin, "serve", "--state-dir", restored / "helper", "--socket", root / "restore.sock",
             "--simulate", "--environment", environment, "--world", restored / "simulated-world.json"],
        ]:
            result = run(*parts, code=1)
            require("quarantin" in result.stderr, result.stderr)
        print(json.dumps({"complete": True, "backend": "simulated", "production_contacted": False,
                          "checks": ["paired_offline_export", "matching_reviewed_simulator_boot",
                                     "revoked_device_refused", "sigkill_after_acceptance",
                                     "dirty_backup_refused", "cold_copy_recovery_preserves_originals",
                                     "pinned_bundle_verify", "accepted_operation_identity_preserved",
                                     "no_helper_submission_or_vm_effect",
                                     "restored_daemon_and_helper_refuse_activation"]}, indent=2))


if __name__ == "__main__":
    main()
