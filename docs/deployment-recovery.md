# Offline recovery and service templates

**A Hearth bundle recovers control-plane records. VM disks, guest data, ZFS
snapshots and external task state need separate protection.** For a real
incident, keep admission and execution fenced until a human has accounted for
the latest state on both sides and on the infrastructure.

| Situation | Supported action | Result |
| --- | --- | --- |
| Both databases closed cleanly | `backup`, then `verify` | Pinned logical export |
| Backup reports that redb repair was aborted | `recover-offline`, then `verify` | Logical export from recovered cold copies. Originals unchanged |
| Inspect any verified pair | `restore`, then `review-restore` | Fresh quarantined state and reconciliation evidence |
| Original pair survives, clean and stopped | Include both original directories in `review-restore` | Reject stale or divergent histories |
| Lab, physical trial or managed restore | Keep both workers fenced | No supported physical activation or replay |
| Settled, bootstrap-only local simulator | Reviewed `activate-simulation` rehearsal | Fresh loopback simulator with a new key and socket |

The managed backend also has a separate, narrowly scoped
[`prepare-adoption` procedure](persistent-management.md). It does not approve
a disaster restore.

## What is backed up

`hearth-ops backup` exclusively opens **both** stopped redb databases before
reading either logical record, and holds both locks through export. It exports
the controller catalog, complete helper journal, controller configuration and
server identity key together in one new private directory. A simulated backend
also requires its separate external-world file. The tool refuses to copy an
active controller or helper.

The catalog includes enrolled/revoked devices, accepted intents, deduplication
keys, resource claims and VM tombstones. The journal includes frozen jobs,
fingerprints, resource identities and task receipts. Validation checks frozen
payloads, controller outcomes, helper proofs, bindings, server public identity
and pool GUID. The helper can be ahead after a lost acknowledgement. A
pre-journal rejection can leave a failed controller intent without a helper
row. A finished helper job can outlive the controller operation only when its
[request-ID tombstone](storage-retention.md) survives pruning.

The export is one versioned JSON bundle with a payload SHA-256. Retain its
printed receipt independently, and require that digest at verification/restore.
The digest detects accidental corruption and mixed files; it is **not a
signature** or an encryption scheme. The bundle contains the server's private
key and all enrollment metadata. Keep it mode 0600 in a mode 0700 directory and
use encrypted, access-controlled off-host backup storage. Do not publish it.

## Quiescence is more than stopping two processes

Stop the controller first to prevent admission. Stop the helper second, then
inspect outstanding Proxmox task UPIDs and orphan `pvesh`, `qm`, ZFS/image-import
commands, including tasks accepted by Proxmox before the helper died. They can
outlive a killed helper or its service. Wait for a settled outcome and preserve
the corresponding task and resource evidence. Do not kill a storage operation
just to obtain a backup. Confirm no other automation can mutate this environment.

With `--external-effects-quiesced`, the operator explicitly attests that
external work has stopped. Database locks exclude other database writers.
They cannot prove physical infrastructure is quiescent.
Pending durable jobs may remain, provided no external effect is still running.
Record the quiescence procedure/task evidence alongside the separate receipt.

## Export, verify and stage

Use the controller and helper paths from the installation. These examples use
the lab paths. Get the environment nonce, public server ID and pool GUID from
independently retained installation records. Save stdout from the export
securely and keep its `payload_sha256` off-host. Substitute that value for
`RECEIPT_SHA256` in later commands. For a simulation only, add
`--simulated-world /absolute/path/to/world.json` to the export command.

```sh
hearth-ops backup --controller-dir /var/lib/pve-dev/controller \
  --helper-dir /var/lib/pve-dev-host --output /secure/new-backup \
  --external-effects-quiesced --expected-environment ENVIRONMENT \
  --expected-server SERVER_PUBLIC_ID --expected-pool-guid POOL_GUID

hearth-ops verify --bundle /secure/new-backup --expected-bundle RECEIPT_SHA256 \
  --expected-environment ENVIRONMENT --expected-server SERVER_PUBLIC_ID \
  --expected-pool-guid POOL_GUID

hearth-ops restore --bundle /secure/new-backup --output /secure/new-restore \
  --expected-bundle RECEIPT_SHA256 --expected-environment ENVIRONMENT \
  --expected-server SERVER_PUBLIC_ID --expected-pool-guid POOL_GUID
```

Use absolute canonical paths (`/private/tmp`, not the macOS `/tmp` symlink).
Output parents must be 0700 and owned by the offline operator. Their ancestors
must belong to that operator or root and must not be group/world-writable,
except for sticky trusted temporary directories. A private child inside an
ordinary publicly writable directory is refused because the child can be renamed.
Existing output directories, linked/nonprivate source files, partial state,
wrong pins, corrupt bundles and inconsistent pairs fail closed. A failed write
can leave a partial staging directory. Keep it isolated and choose a fresh output path.

### After an unclean shutdown

`backup` deliberately aborts native redb recovery. A busy lock, unsafe path,
schema error, missing file or mismatched pin is a separate incident. Do not
interpret every open error as a dirty database. If the diagnostic includes
`Database repair aborted`, keep both services stopped and disable automatic
restarts, backup timers and other writers. Record hashes of the original
files and preserve an independent cold copy under restricted access. Recheck
external quiescence before continuing.

```sh
hearth-ops recover-offline --controller-dir /var/lib/pve-dev/controller \
  --helper-dir /var/lib/pve-dev-host --output /secure/recovered-backup \
  --external-effects-quiesced --expected-environment ENVIRONMENT \
  --expected-server SERVER_PUBLIC_ID --expected-pool-guid POOL_GUID
```

The command takes both exclusive file locks before copying either database.
It opens the private copies normally so redb can recover committed transactions,
closes them and reopens both with automatic repair disabled. It applies the
same schema, identity, binding and cross-journal checks as `backup`. No
controller, helper worker, socket or Proxmox command runs. The original files
remain byte-for-byte as found, including their dirty state.

Allow space for both raw copies plus the export. Protect the entire output,
including `native-recovery/`, as sensitive evidence. Only `bundle.json` is the
portable backup. Use the new receipt and `/secure/recovered-backup` in the
verify and restore commands above. Never install the working copies. A failed
recovery, missing receipt or failed verification is a stop condition. Preserve
evidence, investigate the first error and use a fresh path for any new attempt.

## Review a quarantined restore

Restore creates `controller/`, `helper/` and, only for a simulation,
`simulated-world.json`. It writes `restore-review-required` at the root and
in both service directories before creating databases. Both executables refuse
these markers, including links and unreadable entries. There is no generic
activation, force-unblock or replay command. Leave every marker in place.

For a clean, stopped installation, compare the **current original** pair with
both the pinned bundle and the new restore. Keep the output private.

```sh
umask 077
hearth-ops review-restore --bundle /secure/new-backup \
  --expected-bundle RECEIPT_SHA256 --restored /secure/new-restore \
  --expected-environment ENVIRONMENT --expected-server SERVER_PUBLIC_ID \
  --expected-pool-guid POOL_GUID --controller-dir /var/lib/pve-dev/controller \
  --helper-dir /var/lib/pve-dev-host > /secure/review.json
```

The command checks all three markers and the restore receipt. It reads both
staged databases, configuration, identity and simulated world back from disk.
It compares complete logical records, including retained audit events, request
tombstones, every device and revocation, job steps and task receipts. Only the
export timestamp is normalized. A matching revision or sequence alone cannot
pass this comparison. As described in [storage retention](storage-retention.md),
the bundle preserves audit events in order and restore renumbers audit cursors.

When originals are lost or still dirty, omit **both** current directories and
the current world. This produces historical evidence only, with
`compared_with: null`. Do not substitute another copy of the backup as current
state. On mismatch preserve both sets, investigate divergence and review any
newer independent receipts. Never discard newer records to obtain a match.

### Independent incident checklist

1. Record the incident time, operator, host, binary and configuration hashes,
   last known good receipt and all later export and retention records. Verify
   the host identity, root binding, pool and parent dataset GUIDs against
   independent installation records. Fence peers during any handoff.
2. Compare the report's `devices` against the latest independently maintained
   enrollment, revocation and account-deletion history. Confirm every still
   authorized administrator. A journal match cannot prove that a revocation
   after the last surviving copy never occurred.
3. Account for each `operation_id` in `operations` and `jobs`. Inspect
   `tasks_and_intents` against current and historical Proxmox UPIDs, results,
   orphan processes and any interrupted ZFS or guest-image commands. Include
   missing acknowledgements and rejected, blocked or queued work. Preserve
   original intent IDs, holds, task logs and request tombstones.
4. Compare `control`, `owners` and `machines` with an independently collected
   inventory. Check VM IDs and UUIDs, effective and pending configuration,
   locks and power state, storage mappings, dataset and volume GUIDs, quota
   and reservation properties, snapshots, tombstones, retained shrink copies and
   both sides of migrations. Investigate missing, reappeared and extra resources.
   Use the protected bundle for details omitted from the report.
5. Keep the incident record, receipts, inventories, revocation evidence
   and decision together. Any missing proof, active task or drift keeps the
   installation stopped. Escalate to the responsible infrastructure and access
   owners for case-specific reconciliation. Preserve both original journals
   and disks. Do not reinitialize or swap in restored databases.

**Physical restoration ends in quarantine even when all comparisons pass.**
The report cannot observe Proxmox, prove the latest authority history, or
authorize physical activation. `review_sha256` identifies the reviewed evidence.
It is neither a signature nor permission to restart a host.

## Rehearse on disposable state

From the repository root, build all four binaries and run the local process drill.

```sh
cargo build --locked --bins
python3 scripts/test-maintenance-local.py
```

The drill creates all keys, profiles, databases and sockets in a private
temporary directory. It boots the reviewed simulator, verifies denial of a
revoked device, pauses the helper, queues a VM create, then kills both processes.
It requires a dirty-backup refusal, recovers the cold copies and compares
original file hashes. It verifies the pinned export and reads back the staged
operation, request and VM IDs. It checks for the absence of a helper job and VM
effect and confirms both restored binaries refuse startup. It uses loopback
and local sockets only, with no host configuration or credentials.

To reproduce just the positive rehearsal manually, use a stopped, disposable,
loopback-only simulated pair with exactly the verified bootstrap allocation,
one independently known active admin device and no VM, task or migration
history. The simulator must match the deterministic bootstrap model in full.
Run the export and restore steps above, then use the same paths and pins for
both commands below. Inspect the evidence before supplying its review digest.

```sh
hearth-ops review-restore --bundle /secure/sim-backup --restored /secure/sim-stage \
  --expected-bundle RECEIPT_SHA256 --expected-environment ENVIRONMENT \
  --expected-server SERVER_PUBLIC_ID --expected-pool-guid POOL_GUID \
  --controller-dir /secure/sim/controller --helper-dir /secure/sim/helper \
  --simulated-world /secure/sim/world.json

hearth-ops activate-simulation --bundle /secure/sim-backup --restored /secure/sim-stage \
  --expected-bundle RECEIPT_SHA256 --expected-environment ENVIRONMENT \
  --expected-server SERVER_PUBLIC_ID --expected-pool-guid POOL_GUID \
  --controller-dir /secure/sim/controller --helper-dir /secure/sim/helper \
  --simulated-world /secure/sim/world.json --expected-review REVIEW_SHA256 \
  --expected-admin ADMIN_DEVICE_PUBLIC_ID --external-effects-quiesced \
  --output /secure/rehearsal
```

Activation repeats the checks under both pairs' locks. It creates a new
server key and private socket path, forces an ephemeral loopback port, checks
the new pair and publishes it under `/secure/rehearsal/ready/`. It starts no
process. Use only a completed `ready/` tree with its matching receipt. Never
use a partial output. The quarantined stage stays intact. Use two terminals
to start the simulated helper first and the controller second.

```sh
hearth-host serve --simulate --environment ENVIRONMENT \
  --state-dir /secure/rehearsal/ready/helper --socket /secure/rehearsal/host.sock \
  --world /secure/rehearsal/ready/simulated-world.json
hearthd serve --data-dir /secure/rehearsal/ready/controller
```

Pin a new disposable profile to the receipt's `new_server_id`. Stop the
controller first and the helper second when finished. The crashed pair with a
queued create cannot pass the activation checks. Its intent remains available
for investigation without running it.

## Managed service units

The [managed installer](install.md) supplies `hearth-host.service`,
`hearthd.service` and an optional backup service and timer. It uses
`/var/lib/hearth/controller` and `/var/lib/hearth/helper`. Use those paths
in place of the lab examples for an installation created with that operator.
Its binary switch retains both journals and requires compatible state.

## Lab service templates

The lab templates in `deploy/systemd/` are `pve-devd.service` for the
unprivileged controller and `pve-dev-host.service` for the root helper.
`tests/maintenance.rs` checks the properties described below. Build the
static Linux binaries with `scripts/build-lab-binaries.sh` (output in
`target/x86_64-unknown-linux-musl/release`) and keep their build provenance.

Record the binary and unit hashes before installing. The lab instructions
below are separate from the managed deployment tooling.

The daemon uses a dedicated `pve-dev` account/group, no capabilities, private
state, no access to home directories/devices and a restrictive systemd sandbox.
Only that account/group can use the helper's 0660 Unix socket. The root helper
retains the privileges required for ZFS/Proxmox and has no network listener.
Its unit requires `ConditionHost=pve-lab`, a separate lab config and lab identity
file. The executable additionally attests hostname, nonce, labpool property and
exact pool GUID before accepting effects. The service templates do not bypass
any of these checks. They still need a real systemd smoke test.

### Disposable Linux lab installation

1. Verify the binary and unit hashes and executable provenance. Create a
   system `pve-dev` group/account with no login shell or home. Do not grant
   sudo/PVE roles.
2. Install `hearthd` and `hearth-host` (which the units run), plus
   `hearth` and `hearth-ops` for administration, under root-owned
   `/usr/local/libexec/pve-dev/` (0755), and the units under
   `/etc/systemd/system/` (0644). The binary directory must not be writable by
   the daemon account.
3. Create root-owned `/etc/pve-dev-host` (0700) and install the independently
   reviewed nonce/pool-GUID/image allowlist `lab.json` (0600). Preserve image
   hashes, identity and pool pins. Never initialize during an upgrade.
4. Create `/var/lib/pve-dev` owned by `pve-dev` (0700), then run the existing
   `hearthd init` **as that account** to create its new `controller/` with the
   exact lab binding, socket `/run/pve-dev-host/host.sock`, admin public key and
   explicitly chosen transport. Keep the default loopback route until tested.
5. Run `systemd-analyze verify` on both units, `systemctl daemon-reload`, start
   the helper, inspect `hearth-host health`, then start the daemon. Validate
   actual socket mode/ownership, unprivileged daemon UID, descriptor identity,
   enrollment, auth refusal and a disposable VM lifecycle before enabling boot.
   Enabling services is a separate operational step after these checks.

For upgrades, preserve both private state directories and independently pinned
identities. Quiesce, make a paired backup, verify compatible schemas and operation
plans and restart in helper-then-daemon order. No schema migration tool exists,
so a version needing a migration is a stop condition. Do not downgrade against
newer state. If an upgrade fails, preserve evidence and avoid resetting state.

To uninstall, stop and disable the daemon, then the helper. Inspect external
tasks, then remove units/binaries and daemon-reload. Retain both state directories,
configuration, receipts, identities and resource ownership evidence. Uninstall
must not delete VMs, datasets, accounts with retained evidence or a journal.

## Transport evidence and limits

The direct-mode regression test uses real authenticated iroh UDP endpoints with
temporary local state, restarts the endpoint with the same identity and a new
route, then verifies device revocation. This checks direct-mode endpoint setup
and reconnection on one machine. It does **not** exercise two machines, packet
loss, restrictive NAT, public discovery or relay fallback. Public mode still
uses the iroh N0 preset, but public relay/NAT reliability is unverified. A
cross-network matrix and a reviewed public-listener deployment are still needed.

The paired backup tests in `tests/maintenance.rs` cover queued accepted intents,
helper-submitted work and interrupted helper intents with their exact
fingerprints, deduplication, identity and revocation preservation, terminal-proof
mismatch, active database locks, corruption, missing files, wrong pins,
symlinks/hardlinks, private modes, writable output parents and ancestors, and
direct-binary quarantine. Schema-specific cases check that policy edits, user
deletion, shrink holds, growth claims and partially committed profiles survive a
quarantined restore without activating. The recovery tests in
`tests/maintenance/recovery.rs` cover exclusive cold-copy locks, unchanged
originals, divergent receipts, markers, device revocation, drift at backup
time, pending work and isolated simulator startup. The managed fixture also
rejects physical activation. These checks do not qualify physical recovery,
systemd installation or a real host reboot.
