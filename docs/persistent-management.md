# Managed hosts

Each Proxmox node runs its own unprivileged controller and a root helper. The controller authenticates device keys, tracks budgets and admits work. The helper verifies the environment, node, machine identity, pool and dataset GUIDs, image digests and resource scope before operating. A profile pins one server and environment. Always check the selected host. VM IDs alone do not identify a guest across controllers.

Use the [installer](install.md) for a **fresh namespace**. The plan is review-only until applied with its exact digest. It cannot adopt existing guests, replace an existing installation or change the immutable binding in place. The November fleet record in the source repository describes a separate historical installation.

## Access and account limits

1. Choose a network and the administrator's public device key at installation. Loopback is the default. Direct mode requires a trusted route and firewall policy. Public relay access is opt-in.
2. Include permitted account names, VM IDs, addresses, an approved image and resource limits in the root-owned configuration. Only the administrator is created at bootstrap. Create accounts within that allowlist and wait for their allocations to be verified.
3. Verify each recipient's public endpoint ID before creating an invitation. This grants access immediately. The recipient verifies the server ID through a separate channel and joins with the matching private key. Use [the CLI](cli.md) or Hearth for Mac. Revocation prevents new requests, while already accepted work continues.
4. The default `admin_only_mutations: true` restricts changes to administrators. Choose `false` during setup to enable `member_vm_actions`. Members can see their own budget, VMs, guest connections and operations. Administrators can also inspect host inventory, devices and allocations, edit account budgets and retire empty accounts. Account deletion never cascades into VM deletion.

## Provisioning and lifecycle

Select a catalog image and supply a canonical Ed25519 public SSH key. The installer pins one independently verified qcow2 image in a root-owned content-addressed cache. A managed creation requires an approved digest, minimum disk size, available owner budget and host capacity. No blank-disk fallback exists. Creation leaves the guest stopped. Request Start separately and verify cloud-init and SSH readiness in the guest.

The controller supplies the pinned guest address and default username for a provisioned running or stopped guest. A copied SSH command assumes a working route, the matching private SSH key and a verified guest host key. Hearth does not configure VPNs, jump accounts, guest firewall rules or SSH routing. Device credentials and SSH keys have separate lifecycles.

Prefer graceful shutdown. The Mac restart flow waits for a verified shutdown and a separate Start review. The Mac member UI omits Force Stop. With member changes enabled, the API and CLI permit an owner to force off their own VM. The CLI requires `--confirm-stop`. Forced power loss can corrupt guest data. Deletion destroys the guest's disks and requires `--confirm-delete` in the CLI.

- Stopped guests still count toward capacity. Disk charges cover the root disk, 4 MiB cloud-init and the larger of 8 MiB or 5% of the root size rounded up. Quota changes use the policy revision and never shrink a VM disk.
- Verified deletion frees the guest's budget. Each pinned VM ID in 9201–9299 is single-use, including after deletion. Reserve enough IDs and corresponding guest addresses at install time.
- Managed operation excludes disk growth, shrink and migration. Those capabilities have separate restricted test scopes. Catalog state records verified transitions. It cannot continuously detect changes made directly in Proxmox.

## Existing allocations and storage retirement

Read-only discovery and imported observations grant no authority to change a VM. The offline `hearth-ops prepare-adoption` command can prepare quarantined state for separate operator review. It cannot authorize activation. Separately adopted guests require an explicit root binding for configuration, storage and dataset identities. Their fixed allocations remain separate from the provisioning budget. Deletion checks for unexpected resources, snapshots and bookmarks before stopping a guest.

Ordinary deletion removes the adopted VM and both zvols while preserving the allocation dataset, reservation and Proxmox storage entry. After verified deletion an administrator can request retirement of that exact allocation.

```sh
hearth --profile admin vm retire-storage --vm-id "$VM_ID" \
  --dataset "$ADOPTED_DATASET" --confirm-retire-storage --wait
```

Alternatively, `vm delete --confirm-delete --retire-storage` asks the controller to queue a separate retirement once deletion verifies. Review **Also release its storage allocation** in the Mac confirmation. It starts enabled when offered. Check the follow-up operation in Activity. If queuing fails, deletion remains verified and the audit entry explains why the allocation remains.

Retirement requires a deleted adopted VM, no unfinished work or outstanding references, absent guest volumes, exact storage and dataset pins, no descendants, snapshots or bookmarks, and at most 16 MiB used by the dataset itself. The helper rechecks before removing the storage entry and then destroying the exact dataset non-recursively. A missing receipt requires evidence that the effect happened. Retired allocations remain in the journals and root binding as provenance.

## Blocked work and recovery

Inspect the original operation. A blocked request retains its claims. Only an administrator can approve a supported action against a fresh inspection. The helper repeats its checks under exclusive execution.

- `acknowledge_failed_start` requires the exact failed Proxmox task receipt, a stopped guest without a lock or PID, unchanged VM, storage and owner policy, and no active task for that guest. It closes the failed attempt and retains its evidence. Starting again is a new request.
- `acknowledge_refusal` can close a supported refusal before any step began. There must be no effect intent, receipt or witness. The helper verifies the machine record, resources and absence of conflicting work. The controller records cancellation and preserves the previous state. Resolve the cause before requesting another change.

Other uncertain outcomes require investigation. Preserve both journals, task receipts and the infrastructure. Follow [offline recovery](deployment-recovery.md) for stopped-state backup, cold-copy repair and quarantined review. A physical restore cannot be activated by these commands. Back up VM disks independently.
