# Hearth for macOS

Hearth is a native SwiftUI client for macOS 14 and later. It connects to one or more independent Hearth controllers. The packaged app includes the Rust command line tools. Each controller decides what you can see and change.

## Connect this Mac

Open **Settings** from the sidebar or press **⌘,**. Choose **Set Up This Mac…**. You can close setup while you wait for an invitation.

1. Choose **Create Identity…** and save the private device identity in a local, private folder. To resume setup with the same identity, choose **Use Existing Identity…**. Both dialogs start in `~/Library/Application Support`.
2. Send the **Public endpoint ID** to the administrator. Keep the identity file on your Mac. An invitation issued for a different endpoint will not work.
3. Get the invitation file and verify the **Server ID** with the administrator through a separate trusted channel.
4. Choose the invitation and enter that Server ID. **Verify and Save Profile…** connects to verify the assigned account and writes a new profile. Review the account, server, environment and device IDs. Name the connection and choose **Trust and Add Server**.
5. In **Overview**, check the server name, account, role and backend. A managed controller can allow members to create and operate their own VMs. An administrator can enable that policy on the controller.

If you already have a controller profile, use **Settings → Add Controller**, give it a name, choose its **Profile JSON** and select **Save and Trust Profile**. This route inspects the local profile and key through the CLI. Every subsequent request checks the saved public IDs with the exact profile and key it uses. Changing paths clears trust. Replacing a key or profile in place with different IDs causes requests to fail locally until reviewed again.

Use **Add Read-only Host** for a separate pinned SSH observation profile. The sidebar lists these hosts individually. Their collector shows a snapshot of the host and guest inventory. Observation profiles have no VM mutation, enrollment or retry route. See [read-only host setup](../docs/read-only-gui.md).

## Create a VM and connect over SSH

1. Select **New VM** in Overview or **Virtual Machines**. When several controllers are configured, choose the target server. Check the name in the creation sheet.
2. Enter a name of up to 48 lowercase letters, digits and hyphens, beginning with a letter and ending with a letter or digit. Administrators can choose a different ready owner.
3. On a managed controller, choose an approved boot image. Check the minimum disk and SSH account shown for that image. Paste a single **Ed25519 public key** from a `.pub` file. This key grants guest access and is separate from the Hearth device identity.
4. Optionally select **Save Key** to keep a reusable public key on this Mac for that controller, environment, device and owner. **Use Saved Key** fills the field on a later creation. Changing the owner clears the field. Only a validated key without its comment is saved. **Forget** removes the local preference without changing existing guests.
5. Set disk, maximum memory and minimum memory in MiB, and choose the core count. Leave room for cloud-init and storage overhead. Check **Your budget** in Overview for the signed-in account’s usage. Stopped VMs still count. Adopted VMs with fixed allocations have separate budgets.
6. Choose **Create VM** and follow the request in **Activity**. Once the VM is stopped, review **Actions → Start…**. Select its row or terminal icon for **Copy SSH Command** when the controller supplies access details.

The SSH command uses the assigned username and address for that VM on that controller. No address is guessed from a VM ID. Hearth does not test SSH reachability, install routes or run the copied command. Use the matching private key with your SSH client. A private address may require a VPN or a jump host configured by the administrator. Verify the guest host key before accepting it.

Lab and simulated controllers create **blank root disks**. A **Physical trial** badge indicates real hardware restricted to a disposable resource scope. Imported metadata is shown separately and remains read-only.

## Control and monitor VMs

- **Overview** shows one card per controller, your budget, VM counts, activity and the last refresh. Open a card’s VM or activity link to filter by that server. Administrators can expand **Hardware and storage** to inspect physical disks, pool capacity, datasets, reservations and VM usage.
- **Virtual Machines** lists VMs across servers. Filter by server, search by name, owner or ID, sort columns and enable **Show Deleted** to include deleted records. Every power action opens a review for the original server and VM. Delete permanently removes the VM and its disks and requires its exact name. Force Stop interrupts running work and requires the VM name on an existing allocation.
- **Restart…** begins with a reviewed graceful shutdown. After the controller verifies that shutdown and reports the same VM stopped, **Review Start…** opens a separate Start review. Closing the review never sends Start. If shutdown fails or needs investigation, check Activity. Restart never issues Force Stop.
- **Start** checks every other configured controller for a same-named VM. A missing, failed, refreshing or older-than-60-second peer dashboard blocks Start, as does a same-named VM in any state other than stopped or deleted. Refresh the servers and check the other copy. This is a client-side observation across independent controllers, with no distributed lock.
- **Activity → Operations** shows server work, status, progress, timestamps, errors, owner and identifiers. Use **Show Completed** to include verified operations. A blocked operation appears as **Needs investigation**. The dashboard can limit older terminal history.
- **Activity → Pending Requests** lists local submissions awaiting a reply, unknown outcomes and rejections. Use **All servers** to include removed servers and older requests. Acknowledgement means the controller accepted a request. Wait for completion in Operations before relying on its result.

Use **⌘R** or the toolbar refresh button for an explicit read. A second click cancels a refresh. Overview reads new trusted connections as they appear, and only administrators request hardware inventory. A completed submission refreshes its original controller. Queued and running operations trigger read-only follow-up checks until they finish or a read fails. Optional periodic polling starts off each launch. Enable it per server in **Management → Auto-refresh**. A failed background read pauses that server until a successful manual refresh. Settings accepts a request timeout of 5–600 seconds and an interval of 5–3600 seconds.

## Administration

The sidebar shows **Administration** only for loaded administrator accounts. Each tab lists just the servers available to it. Check the selected server before submitting a change.

- In **Users**, create an account, edit its positive budgets or delete a verified empty member. Budgets must cover existing allocations. An edit retains the reviewed policy revision, and lowering a budget never resizes a disk. See [quota editing](../docs/quota-editing.md) and [account deletion](../docs/user-deletion.md).
- In **Devices**, choose an active account, enter the owner’s verified public endpoint ID and a device label, then choose **Review Invitation…**. Review the account role and IDs and choose **Approve and Export**. Send the invitation to that device’s owner and verify the Server ID separately. **Export Invitation…** on an active row lets you issue a new file, including for an unnamed device. Review a device’s row before revocation. A revoked endpoint needs a fresh identity to rejoin.
- **Transfers** appears on servers supporting migration. You can inspect existing transfers after a relaunch. Source and destination independently authorize the same plan using separately pinned administrator profiles. A pre-commit renewal keeps the plan and offsets. A source abort precedes destination cleanup. Committed or unknown states have no pre-commit abort. Removing source recovery data requires verified destination acceptance and separate guest and deletion acknowledgements.

Managed controllers must advertise `manage_devices` for the Devices tab, enrollment and revocation. Managed member creation, start, graceful shutdown and deletion require `member_vm_actions` plus the relevant action capabilities. Members can act only for their own account. The managed member interface excludes Force Stop, storage retirement and administrator tools. Older managed controllers retain administrator-only changes.

### Maintenance

Capabilities and role determine which advanced actions appear. A managed controller’s supported set is intentionally limited. Legacy lab defaults never enable a physical or managed action.

- **Enroll VM…** checks the observed VM, owner, budget and root/cloud-init storage identities against an eligible enrollment plan. Only the reviewed plan ID is accepted.
- **Actions → Expand Disk…** and **Shrink Disk…** bind a capacity plan to the current disk size. An optional GPT root partition UUID distinguishes multiple ext4 partitions. The controller checks filesystem fit during preparation. **Finish Shrink…** handles retained recovery disks.
- **Actions → Move VM…** initiates a reviewed transfer of a stopped VM. See [stopped migration](../docs/stopped-migration.md).
- On a supported adopted VM, review **Also release its storage allocation** carefully. It starts enabled when offered. Once deletion is verified the controller can queue a separate retirement. For a remaining reservation after deletion, use **Overview → Hardware and storage → User allocations and VM usage → Retire Storage…**.
- **Activity → Operations → Inspect and Recover…** requests fresh evidence for a blocked operation. Only recognized actions in that inspection are offered. The pending request retains the inspection ID. A verified abort is shown as **Cancelled**.

## Handling a missing reply

A timeout or a cancelled client process cannot prove that server work stopped. Check the VM and Operations first. **Retry with Same Request ID** sends the exact original request to its original server. After relaunch, a pending managed creation may require **Validate Images** to reload the approved catalog. Never recreate the same intent with a new ID to resolve an uncertain outcome.

- A request is durably recorded before launch. A duplicate intent refers back to the pending entry. Failed ledger reads and writes block new sends.
- The ledger retains the local server record, canonical profile path, public controller ID, environment and public device ID. A changed or removed connection cannot silently retarget a retry. Legacy unbound entries can only be reviewed and discarded.
- A server rejection such as forbidden, invalid or an initial conflict is final. Conflict on a retry stays uncertain. A queued attempt that never launched is marked **Not sent** when there is no earlier uncertain attempt. **Discard** removes the local entry only.
- Enrollment and revocation use idempotent requests without wire request IDs. A pending invitation retry only replays enrollment. To export another file, review the active device in Administration. No filesystem approval is retained.
- The packaged app stores the pending ledger at `~/Library/Application Support/Hearth/pending-mutations.json` with mode `0600`. The development executable defaults to `PveDevApp` in Application Support. Pending creates include the approved digest and public key. Nothing retries automatically at launch.

## Build and test

From the repository root on macOS, run the project checks for debug, release and Swift Testing. The script supplies the Testing framework search paths when only Command Line Tools are installed.

```sh
bash scripts/check-swift.sh
```

To build and run the unbundled development executable, use the following commands and select the built CLI under **Settings → Command line tools**.

```sh
cargo build --locked --bin hearth --bin hearth-inventory
swift run --package-path macos Hearth
```

To create a local archive with bundled command line tools and an app icon, run the release build and assembler.

```sh
cargo build --release --locked --bin hearth --bin hearth-inventory
python3 scripts/package-release.py macos
```

The assembler writes a ZIP and SHA-256 receipt under `target/dist`. The default signature is ad hoc. A local archive does not establish Developer ID signing or notarization. **Use Bundled Tools** restores the packaged executables after a path override.

## Implementation notes

- `Sources/Hearth` contains the SwiftUI app, server registry, captured routes, refresh and mutation coordinators, and server-scoped notices. `Sources/HearthCore` contains the wire models, validation, CLI transport and pending ledger. Tests use isolated preferences, temporary ledgers, test runners and the Rust-generated [managed dashboard fixture](../tests/fixtures/managed-member.json).
- Controller RPCs invoke the trusted executable directly with `--profile`, `--expected-server-id`, `--expected-environment`, `--expected-device-id` and `rpc`. The app writes one JSON request to standard input. Identity creation, invitation export, joining and observation have dedicated CLI entry points. Only Rust opens profile contents and device private keys.
- The runner uses an argument array, a restricted environment and a fixed working directory. It drains both streams, bounds RPC output to 8 MiB and standard error to 64 KiB, and limits displayed diagnostic text. On timeout or cancellation it signals only the child process, with a two-second grace period. The runner does not track grandchildren.
- An RPC success requires a valid success envelope and zero exit status. A usable server error envelope carries the server classification. Process failures, timeouts, cancellations, unreadable output and overflow have distinct outcomes. Diagnostics remove unsafe controls and redact long token-like strings.
- Dashboards decode optional `devices` and `guest_access` arrays with empty defaults. A guest’s SSH command requires an unambiguous matching visible VM, a valid username and an IP literal. Invalid or missing metadata produces no command. Unknown capabilities never unlock managed mutations.
