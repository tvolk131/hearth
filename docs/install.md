# Install a fresh managed Hearth v0.1 host

Use this procedure on one **fresh Hearth installation** on x86-64 Proxmox VE with systemd,
Python 3.9+, KVM, a healthy local ZFS pool and an existing Linux bridge. Run the
host commands locally as root. Set aside an exclusive change window. First qualify
the release on a disposable node. The local tests below simulate the operating
system and do not qualify a live PVE boot, guest lifecycle or off-host recovery.

The installer provisions a new namespace. It never imports guests, modifies bridge,
firewall or SSH settings, formats disks, deletes datasets or initializes over old
state. Existing accounts, artifacts at the target paths, an occupied VMID or storage
prefix, and a partial install are reasons to stop. The separate `pve-dev*` units
are for disposable labs.

The disposable harness can request `install --lab-maintenance-only` to test the
packaged services on a sealed `pve-lab` without nested KVM. It requires matching
lab identity markers, an empty guest inventory, `labpool`, loopback transport
and an administrator-only policy that cannot fund a guest. The normal install
requires KVM. Never use the lab flag on a managed host.

## Prepare the release and device

Use the following layout under `/root/hearth-0.1.0-linux-x86_64` for these examples. The operator
reads the units relative to itself. The four host binaries must come from one
reviewed build. The archive also includes the standalone read-only inventory client. Verify the release against separately obtained checksums and
provenance **before** executing it. A plan digest identifies the local review and
does not authenticate the publisher.

```text
bin/hearth
bin/hearthd
bin/hearth-host
bin/hearth-ops
deploy/hearth_managed.py
deploy/managed.example.json
deploy/systemd/hearth-host.service
deploy/systemd/hearthd.service
deploy/systemd/hearth-backup.service
deploy/systemd/hearth-backup.timer
docs/install.md
```

For the release archive, first compare the full archive digest against a trusted
value from the publisher. Use a fresh extraction path and local root ownership.

```sh
cd /root
sha256sum hearth-0.1.0-linux-x86_64.tar.gz
tar --no-same-owner --keep-old-files -xzf hearth-0.1.0-linux-x86_64.tar.gz
(cd hearth-0.1.0-linux-x86_64 && sha256sum -c SHA256SUMS)
```

Use root-owned real directories and single-link files with no group or other
write permissions throughout their ancestry. Make the binaries executable.
The operator uses only the Python standard library. PVE must provide `pvesh`,
`pvesm`, `qm`, `zpool`, `zfs`, `qemu-img`, `ip`, `ss`, `ps`, `systemd-run`,
`systemd-analyze`, `useradd`, `groupadd`, `/usr/bin/id` and `/usr/sbin/nologin`.

On the **administrator's device**, create the identity once. For an existing
identity use `identity show` instead of `identity new`.

```sh
umask 077
mkdir -p "$HOME/.config/hearth"
hearth --json identity new --path "$HOME/.config/hearth/admin.key"
hearth --json identity show --path "$HOME/.config/hearth/admin.key"
```

Confirm the full public `endpoint_id` out of band. Only this public ID goes on
the host. Never transfer the device key, an SSH private key or a password.

## Discover and specify the host

On the node, set up a new private input directory. `discover` reads host,
PVE and ZFS inventory. It exports the hash of the raw machine ID, pool GUIDs,
available space, CPU and RAM totals, active bridges, storage IDs and used VMIDs.
It makes no host changes.

```sh
umask 077
set -C
RELEASE=/root/hearth-0.1.0-linux-x86_64
INPUT=/root/hearth-input
TOOL="$RELEASE/deploy/hearth_managed.py"
/usr/bin/python3 -I "$TOOL" discover
mkdir -m 0700 "$INPUT" &&
  install -m 0600 "$RELEASE/deploy/managed.example.json" "$INPUT/spec.json"
/usr/bin/python3 -I -c 'import secrets; print(secrets.token_hex(16))'
```

Stage the approved cloud-init qcow2 locally under `$INPUT` and verify its
publisher and SHA-256 using independent evidence. Edit the new
[specification](../deploy/managed.example.json). The placeholders intentionally
fail validation. Replace the documentation subnet with an approved guest subnet.

| Input | Operator decision |
| --- | --- |
| `environment` | Use the new 32 lowercase hex digits printed above. Never reuse an environment. |
| `node`, `machine_id_sha256`, `pool`, `pool_guid` | Confirm the exact host and local pool against independent records. Keep the decimal GUID as a string. |
| `admin_endpoint_id`, `admin_user`, `owners`, `admin_policy` | Pin the 64-hex public device ID. Include the administrator and each permitted future member among up to 64 unique lowercase names. The administrator alone is created at bootstrap. |
| `admin_only_mutations` | Defaults to true. Explicitly set **false** to allow enrolled members to create and operate their own guests within their budgets. Account and device administration remain admin-only. This decision is part of both journals' binding. |
| `network`, `port` | `loopback` stays host-local. For a remote workstation use `direct` over a trusted routed network or VPN and a fixed UDP port 1024–65535. Direct binds all IPv4 interfaces. Restrict ingress separately. `public` explicitly opts into iroh discovery and relays, requires port 0, and can fail readiness without relay access. |
| `guest_network` | Specify the existing bridge, canonical IPv4 CIDR, gateway, DNS and one reserved IP per VMID. Only 9201–9299 are allowed. IDs retire after deletion. Independently reserve IDs and addresses fleet-wide, outside DHCP. Host and neighbor checks cannot detect silent guests or future leases. |
| `capacity_mib`, `limits`, `admin_policy` | The namespace gets equal ZFS quota and reservation. Reserve space for other workloads and at least 1024 MiB above this grant. Keep the individual budget limit at least 1024 MiB below the grant, and leave headroom across all accounts for metadata and the helper's 512 MiB floor. Disk charge includes 4 MiB plus the larger of 8 MiB or 5% rounded up. |
| `min_memory_capacity_mib`, `memory_capacity_mib`, `cores_capacity`, `cpu` | Choose conservative aggregate minimum RAM, maximum RAM and vCPU ceilings after existing commitments, host overhead and ARC. `limits` bounds individual policies and VM profiles. Check hardware support for `host`, `x86-64-v2-AES` or `x86-64-v3`. Totals are not evidence of spare capacity. |
| `image` | One local standalone unencrypted qcow2 up to 1 GiB, lowercase digest, display label, OS version, actual cloud login and minimum disk in MiB. The minimum must fit the virtual size and be at least 4096 MiB. Verify SSH key injection and guest compatibility separately. |
| `exclusive_daily_backup_window` | Defaults to false. Set true only to authorize the daily offline interruption and guarantee external quiescence throughout it. See the backup section. |

## Review and install

Both invocations repeat the preflight. The first prints a plan and makes no
persistent changes. Review its complete managed binding, admin ID, network
exposure, schedule, host inventory and hashes. The ZFS root GUID is assigned
by ZFS after creation. Copy the exact `plan_sha256` from the review into
`PLAN_SHA256` yourself. Keep the review independently.

```sh
/usr/bin/python3 -I "$TOOL" install --spec "$INPUT/spec.json" --bin-dir "$RELEASE/bin"
read -r PLAN_SHA256
/usr/bin/python3 -I "$TOOL" install --spec "$INPUT/spec.json" --bin-dir "$RELEASE/bin" \
  --apply "$PLAN_SHA256"
```

Apply exclusively creates `/etc/hearth`, the locked-down `hearth` system
account and group, releases under `/usr/local/lib/hearth`, private controller
and helper directories under `/var/lib/hearth`, and `/var/backups/hearth`.
It installs the image read-only at `/var/lib/pve-dev-images/<sha256>.qcow2`.
It creates exactly `POOL/pve-dev-managed-ENVIRONMENT` with mountpoint
`none`, a managed marker and the approved space grant. It reads back the
GUID and properties into root-only `/etc/hearth/managed.json`.

The helper's pre-start `check` verifies the image digest and qcow2 metadata.
The post-start `check --helper-ready` rechecks the trusted file path, size
and permissions and waits for the bound socket. Use plain `check` to repeat
the full preflight.

A temporary managed helper attests the binding. Root runs `hearthd init`
once because that command reads the root-only policy. Before transferring
the controller directory to the unprivileged account, the installer records
the CLI-derived server ID and a fingerprint of its key in root-only
`/etc/hearth/identity.json`. Startup and maintenance verify both against
that original record. A missing or changed record blocks startup. Preserve
it for investigation if a check fails.
The permanent root helper exposes a group-restricted 0660 Unix socket.
It verifies each peer's UID against root and the dedicated `hearth` account
selected by `--controller-user hearth`.
Hearth creates its own control dataset and the administrator's allocation
and storage entry under the derived `managed-<first eight hex digits>-`
prefix. Once the helper, descriptor and running processes are verified, the
installer enables both services at boot and activates the backup timer if
approved. It then waits for the administrator allocation. If this last step
times out, inspect the service journals and `status` until `admin_ready` is
true and no work remains unsettled. Keep users off the host until then.
The installer preserves partial results on error.
Investigate them in place. Never delete a journal, remove a quarantine marker,
reuse the namespace or retry initialization over an interrupted install.

## Export the descriptor and enroll members

On the node, check the installed artifacts, state, binding and running pair.
Save `server_id`, `environment`, `pool_guid`, the release digest and root
GUID independently. `descriptor` prints the current public descriptor, which
can contain private network addresses. Use a new destination and transfer
only that file to the administrator over a trusted channel.

```sh
OP=/usr/local/lib/hearth/hearth_managed.py
/usr/bin/python3 -I "$OP" status
/usr/bin/python3 -I "$OP" descriptor > "$INPUT/server.json"
systemctl status hearth-host.service hearthd.service
cat /etc/hearth/managed.json
```

On the administrator's device, verify the descriptor's environment and
routes and supply the independently trusted server ID. For direct mode,
append `--direct-address "$NODE_IP:$PORT"` to `hearth profile` if needed.
A loopback descriptor requires a client on the node. Keep private device
keys local to the device that created them.

```sh
read -r SERVER_ID
hearth profile --identity "$HOME/.config/hearth/admin.key" --server ./server.json \
  --expected-server "$SERVER_ID" --name admin
hearth --profile admin profile-info
hearth --profile admin dashboard
hearth --profile admin image-catalog
```

Check the administrator is ready and the bootstrap operation verified.
For the example allowlist and budgets, the following creates the member and
waits for durable verification. Have the recipient generate their own identity
and independently confirm their public endpoint ID first. `invite` enrolls
that device immediately. Share the invitation with the intended member and
the server ID via a separate trusted channel.

```sh
hearth --profile admin create-user --user-id member --request-id member-initial \
  --budget-mib 8192 --min-memory-budget-mib 512 --max-memory-budget-mib 2048 \
  --max-cores 2 --max-vms 1 --wait
read -r MEMBER_ENDPOINT_ID
hearth --profile admin invite --user-id member --endpoint-id "$MEMBER_ENDPOINT_ID" \
  --label 'Member laptop' --output ./member-invite.json
hearth --profile admin devices
```

Follow [the CLI guide](cli.md) for `join`, retry semantics and revocation.
Verify access, denial from an unregistered device, owner isolation and a
disposable guest lifecycle before admitting real users. Never edit the
pinned managed policy to expand an existing installation.

## Scheduled and manual verified backups

With `exclusive_daily_backup_window: true` in the approved fresh spec,
`hearth-backup.timer` runs daily at 03:30 UTC with no missed-run catch-up.
Reserve the entire window through verified restart, allow at least 90 minutes
and monitor overruns. This is a standing operator assertion that no other
automation, users or orphan operations can mutate the infrastructure during
the window. If you cannot guarantee exclusivity, keep scheduling disabled.
For manual runs, establish that same exclusion, inspect all outstanding
UPIDs and orphan commands, and wait for settled outcomes before asserting it.

```sh
systemctl list-timers hearth-backup.timer
journalctl -u hearth-backup.service
/usr/bin/python3 -I "$OP" backup --external-effects-quiesced
```

The operator checks unit, identity, policy, binary and image pins, helper jobs,
active PVE tasks and visible command processes. It blocks concurrent
maintenance, closes admission by stopping the controller, checks offline
operation status and rechecks helper work. If work raced the stop it reopens
the same verified controller and skips that run. If external activity starts
during helper shutdown, it verifies the unchanged installation, restarts both
services and reports a skipped run. An inspection or binding failure instead
leaves maintenance in effect and attempts a clean helper stop. Once both
services are stopped and the host is idle, the operator uses
`hearth-ops backup` and `verify` on both stopped journals with independent
pins. It starts the helper first, checks health, starts the controller and
waits for a fresh matching descriptor. Guests stay on their hosts. Process
and task samples cannot prove external quiescence. Investigate every missed
or failed run. When scheduling is enabled, `status` includes the systemd
service state, result and exit timestamp in `scheduled_backup`. A blank
timestamp gives no evidence of a completed backup. Check the service journal
and retained receipts. Queued, running or blocked work prevents a new backup.

Bundles under `/var/backups/hearth` contain **private server keys and
enrollment history**. They exclude guest disks. Use encrypted off-host storage,
independent VM backups and separate custody for receipts from
`/var/lib/hearth/receipts`. Monitor available space and retention. Nothing
is pruned automatically. Verify again with the saved receipt's payload digest
and independently retained host pins, using the absolute bundle directory.

```sh
/usr/local/lib/hearth/current/hearth-ops verify --bundle "$BUNDLE" \
  --expected-bundle "$PAYLOAD_SHA256" --expected-server "$SERVER_ID" \
  --expected-environment "$ENVIRONMENT" --expected-pool-guid "$POOL_GUID"
```

A failure after stopping begins can leave one or both services down with
`/etc/hearth/maintenance` blocking startup. Preserve logs, task receipts and
both journals. After independent investigation, only if the original pair is
intact, all work is settled and both units are cleanly stopped, run
`/usr/bin/python3 -I "$OP" resume --external-effects-quiesced`. This requires
the gate, checks the installed release and takes a new verified backup before
allowing restart. A startup failure after the gate opens requires diagnosis
of the installed release. Never force a restart across drift or uncertain
effects. [Recovery](deployment-recovery.md) keeps physical restores quarantined.

## Binary-only upgrade and rollback

Use the installed operator and a separately verified new binary directory.
Keep the original units, managed configuration, operator, accounts and both
journals. Review release notes and test compatibility with the current schemas,
operation plans and wire formats first. Stop if migration or a policy change
is required. Close other access and reserve exclusive maintenance as for a
manual backup. Review the printed source and target digests before applying.

```sh
NEXT=/root/hearth-next/bin
/usr/bin/python3 -I "$OP" upgrade --bin-dir "$NEXT"
read -r UPGRADE_PLAN
/usr/bin/python3 -I "$OP" upgrade --bin-dir "$NEXT" --apply "$UPGRADE_PLAN" \
  --compatible-state --external-effects-quiesced
/usr/bin/python3 -I "$OP" status
```

An online switch requires a healthy running pair, a fresh verified backup and
successful verification by the candidate's `hearth-ops`. The operator
switches a root-owned symlink to a new release directory named by its digest.
Repeat the authenticated dashboard and lifecycle checks. A successful bundle
verification alone cannot prove binary compatibility.

### Recover an interrupted switch

If the operator stops during an upgrade or rollback, keep the maintenance
window exclusive. Preserve both journals, the maintenance marker, the release
directories, the backup and its receipt. Inspect service logs and outstanding
Proxmox tasks. When both services are cleanly stopped, the original journals
are intact and all external work has settled, use the installed operator.

```sh
/usr/bin/python3 -I "$OP" resume --external-effects-quiesced
/usr/bin/python3 -I "$OP" status
```

Before changing the `current` link, the operator records both approved release
IDs and the verified backup receipt's digest in the private maintenance marker.
If the link still selects the original release, resume restarts that release.
Repeat the reviewed switch to try again. If the link already selects the new
release, resume completes any missing `active.json` update and starts that
release. It rechecks the saved backup, takes a fresh verified backup and compares
the controller revision, helper sequence and operation count before proceeding.
Check the resulting release ID against your review. Investigate any refusal
without editing either pointer or removing the marker.

### Roll back a healthy installation

Rollback uses the same process with the **current** journals. Only the
immediately previous release digest from the original receipt is eligible.
Confirm that it can read and safely operate on all state written since the
upgrade. Never downgrade across incompatible state.

```sh
read -r PREVIOUS_RELEASE
/usr/bin/python3 -I "$OP" rollback --release "$PREVIOUS_RELEASE"
read -r ROLLBACK_PLAN
/usr/bin/python3 -I "$OP" rollback --release "$PREVIOUS_RELEASE" --apply "$ROLLBACK_PLAN" \
  --compatible-state --external-effects-quiesced
/usr/bin/python3 -I "$OP" status
```

### Roll back after a failed service start

If a completed switch left no maintenance marker and the new pair cannot
start, preserve the logs and diagnose the failure. Confirm the same state
compatibility and external quiescence as above. Stop the controller first,
then the helper. Both must be inactive with a successful stop and no main
process. If a unit failed or the journals may be dirty, investigate before
proceeding. Do not clear failure indicators to force this check.

```sh
systemctl stop hearthd.service
systemctl stop hearth-host.service
systemctl show -p ActiveState,Result,MainPID hearthd.service hearth-host.service
read -r PREVIOUS_RELEASE
/usr/bin/python3 -I "$OP" rollback --offline --release "$PREVIOUS_RELEASE"
read -r OFFLINE_PLAN
/usr/bin/python3 -I "$OP" rollback --offline --release "$PREVIOUS_RELEASE" \
  --apply "$OFFLINE_PLAN" --compatible-state --external-effects-quiesced
/usr/bin/python3 -I "$OP" status
```

The offline plan has its own review digest. The installed maintenance tools
must still be able to export and inspect the stopped journals. The previous
release must verify that fresh backup before the operator switches binaries.
Any maintenance marker requires the interrupted maintenance procedure above.

There is no automatic revert on a failed start, restore activation, forced
unlock or supported replacement of a live database with an older snapshot.
When health or compatibility is uncertain, preserve the pair and investigate.

## Local tests

From the source checkout, with no root access, network, VMs or PVE tools required,
run the fixture suite against the example and the Rust managed-config fixture.

```sh
python3 -B -m unittest discover -s deploy -p 'test_*.py' -v
python3 -I deploy/hearth_managed.py --help
```
