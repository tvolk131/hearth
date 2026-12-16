# Disposable real Proxmox integration lab

This is an **experimental integration adapter**, not permission to apply the production specification. It accepts no remote host, production SSH configuration, host block devices, or production credentials.

## Run

From the repository root:

```sh
nix develop ./nix --command bash scripts/check.sh
nix develop ./nix --command python3 lab/lab.py build
nix develop ./nix --command bash scripts/build-lab-binaries.sh
nix develop ./nix --command python3 lab/lab.py control-test \
  --linux-bin-dir target/x86_64-unknown-linux-musl/release --timeout 1800
nix develop ./nix --command python3 lab/lab.py guest-test \
  --linux-bin-dir target/x86_64-unknown-linux-musl/release --timeout 2400
```

`lab.py` accepts `build`, `control-test`, `guest-test`, [`managed-test`](#managed-backend-qualification) and [`install-test`](#packaged-installation). The other scripts in
this directory are separate qualifiers and their unit tests, documented with
their features: [disk shrink](../docs/disk-shrink.md),
[migration spike](../docs/migration-spike.md) and
[handoff model](../docs/migration-handoff.md),
[physical-trial backend](../docs/physical-trial-backend.md) and
[bootable guests](../docs/bootable-guests.md).

The dedicated `nix/` flake keeps large images and sockets out of Nix's source snapshot. Its lockfile pins Nixpkgs, including QEMU. No Homebrew or permanent user-profile installation is needed.

### Locked base image

The first build verifies a fixed Debian 13 amd64 cloud image with SHA-512 and the Proxmox repository key with SHA-256. It uses dated Debian and Debian security snapshots. Only the dated snapshots disable apt's metadata expiration check. Repository signatures are always required. The Proxmox package index remains live. [The lock](packages.lock) fixes every installed package version, including dependencies. A cold build fails if a version disappears or the final inventory differs. A warm build verifies the package report, sealed disk digest and backing image again.

To refresh the lock, choose a past UTC snapshot timestamp. The discovery VM uses an isolated overlay and is never sealed or cached. For example, to repeat discovery against the initial Debian snapshot, run

```sh
nix develop ./nix --command python3 lab/refresh_packages.py --snapshot 20261214T070000Z
```

Adding `--from-inventory PATH` imports an independently trusted `base/packages.txt` report without booting a VM. Review [inputs.json](inputs.json) and the entire package diff together. Verify a cold build with the new files in a clean checkout before merging. A refresh is a deliberate dependency change. Repeating a cold build does not promise byte-identical VM disks.

An interrupted base build can resume after a corrected bootstrap script. An unchanged failed bootstrap is reported, not retried speculatively. A successful build is shut down and reused as a read-only backing image. Changed bootstrap/image inputs refuse reuse of a sealed base; preserve or explicitly remove `.lab/base` before rebuilding. Do not change a base while retained run overlays depend on it.

Before shutdown, `seal.sh` shreds every SSH host private key, root's SSH key pair and cloud-init's cached copies of the build seed, disables cloud-init, and installs a boot hook that installs each run's SSH identity from that run's own seed CD. A sealed base therefore holds no private lab SSH keys and can be cached (CI caches `root.qcow2`, `build.json`, `packages.txt` and the Debian image, never `seed.iso`, `user-data` or `.lab/identity`). Proxmox's own internal cluster keys (API ticket key, self-signed CA) stay in the image; they protect only the loopback-only guest. Bases built before sealing still hold this machine's keys: they remain usable locally but must not be shared.

Each run gets a fresh root overlay, two new virtual data disks (4 GiB for `control-test`, 8 GiB for `guest-test`, 12 GiB for `managed-test`, 16 GiB for `install-test`) and a fresh environment nonce. The data disks form a real ZFS mirror. The outer VM uses four x86 CPUs and 4 GiB RAM. It runs under KVM (`-cpu host`) when `/dev/kvm` is usable and, except for `managed-test` and `install-test`, falls back to TCG (`-cpu max`) otherwise; `--accel tcg` or `PVE_LAB_ACCEL=tcg` forces TCG, and `PVE_LAB_ACCEL=kvm` refuses the fallback (CI uses this). The chosen accelerator is recorded in `.lab/base/build.json`, each run's `emulation.json` and the controller evidence summary. Under TCG, base-image builds use single-threaded TCG because a multithreaded run once panicked during a reboot. Controller/guest runs use multithreaded TCG to reduce nested boot delays and do not claim host reboot reliability. The two-node migration spike always uses TCG. All modes fail promptly on a kernel panic instead of waiting for SSH or resetting automatically. The outer root is ext4, **not boot-from-ZFS**; this does not test production boot parity or mirror replacement.

After initial host provisioning, the harness disables cloud-init on the outer host before creating guest volumes. Otherwise, a later host boot can discover a guest's NoCloud seed on a ZFS zvol and mistakenly apply guest settings to the hypervisor. Guest cloud-init generation remains enabled; only the already-provisioned host's cloud-init service is disabled.

## Safety and storage

- Images, throwaway private lab keys, and state live under Git-ignored `.lab/`. Only a short-lived QMP socket uses a private temporary directory under `/tmp`.
- One randomly selected SSH port binds **127.0.0.1 only**. There is no public management listener, physical bridge, host-disk passthrough, or agent forwarding. Outbound NAT permits package downloads; this is not a hostile-code sandbox.
- SSH ignores user/global configuration, uses only the lab key, and pins a pre-generated host key. Mutations require the nonce and lab hostname. The lab backend accepts only VM IDs 9001–9099. The managed fixture pins VM 9201. The packaged installation pins 9201 and 9202.
- The default free-space floor is 10 GiB, checked at startup and during outer boot. CI explicitly uses 3 GiB. Sparse images are not physical reservations on the Mac. The initial image download needs another ~420 MiB after preflight.
- Normal completion/errors shut QEMU down, with fallback termination of only the child process started by that invocation. Ctrl-C unwinds cleanup. SIGKILL/power loss cannot guarantee cleanup. No broad process killing or automatic disk deletion is used.
- Runs retain disks for debugging and share a local lab lock. After QEMU exits, remove old `.lab/run-*` directories explicitly when no longer needed. Never publicly upload private keys, seed ISOs, journals, or virtual disks.

## Removed legacy matrix

The first lab adapter was a Python-worker crash/reboot matrix (`lab.py test`,
with a five-allocation `--smoke` mode). It has been removed from the repository,
along with the legacy simulator. Its coverage and its November 9, 2026 smoke run
are summarized in [CHANGELOG.md](../CHANGELOG.md#2026-11-09). The Rust
daemon/helper suites below replace it.

## Evidence and CI

Runs write `.lab/run-controller-*/evidence/summary.json` and diagnostics. Successful evidence is copied to `evidence/real-controller-*/`. Both `.lab/` and `evidence/` are Git-ignored and are not part of the repository. Only `complete: true` means the entire selected suite passed.

[Checks](../.github/workflows/checks.yml) runs `real-proxmox` on PR creation, reopening and updates, nightly and on manual dispatch. New commits cancel obsolete runs for the same PR. Rust and macOS integration also run on PRs and pushes to main. Each lab job uses a fresh GitHub-hosted Ubuntu x86-64 runner with read-only repository permissions, pinned actions, no production secrets and no persistent connection to an existing host. PR jobs can restore the sealed cache. Only non-PR jobs save one.

Every lab job boots a disposable overlay and attempts to create a VM and vCPU through KVM **inside** Proxmox. The [probe](probe_kvm.py) writes `.lab/nested-kvm.json`. Hosted hardware can vary. SSH failures, broken KVM calls and missing outer acceleration fail the job. Manual dispatch has three modes.

| Mode | Coverage |
| --- | --- |
| `auto` (also PRs and nightly) | Run `guest-test` and packaged maintenance every time. If nested KVM is available, also run `managed-test` and the full installer lifecycle. Otherwise issue a warning and record the missing coverage. |
| `probe` | Build or verify the base and report the nested KVM result only. |
| `require-managed` | Fail without nested KVM. Require every suite for the candidate. |

The `proxmox-lab-evidence` artifact includes the probe, base metadata, package list, guest image build records and test summaries. A successful full job also binds counts and archive digests to the tested checkout in `qualification.json`. On a PR this is GitHub's test merge commit. Check `managed_guest_qualified` before claiming managed coverage. Never supply fleet data, host devices, credentials or a long-lived runner to a pull request.

The dated history of lab runs, including the first five-case smoke run, is in [CHANGELOG.md](../CHANGELOG.md).

## Multi-user Rust daemon/helper integration

The separate `control-test` command exercises the new Rust daemon, redb catalog, iroh client and privileged Rust host helper inside the same disposable real-Proxmox environment. See [`../docs/control-plane.md`](../docs/control-plane.md) for commands, architecture and remaining production gates. The suite covers three owner reservations, queued-budget admission, tenant isolation, actual VM lifecycle/deletion, daemon SIGKILL recovery, physical ZFS quota enforcement, live revocation, and exact orphan-free inventories.

The guest binaries are static musl builds so they do not require the CI runner's Nix dynamic loader inside the Proxmox guest.

## Pinned-image guest extension

`guest-test` extends the eight-check controller suite with real pinned-image import/comparison, nested OS boot and clean cloud-init, owner SSH plus wrong-key refusal, and verified guest deletion with no remaining disks. It uses two 8 GiB mirrored lab disks, limits outer ZFS ARC to 512 MiB, and provisions an isolated `vmbr77` bridge without NAT. It freezes copies of both the native CLI and Linux binaries into each private run directory, so a concurrent rebuild cannot change the code exercised by an active run.

The guest checks run after authenticated bootstrap and before the remaining baseline checks, retaining all eleven assertions and ending with exact inventories. The nested guest receives four virtual CPUs and 1 GiB RAM, and successful boot additionally requires healthy systemd. Passive, bounded serial evidence detects kernel/initramfs failures early without typing into or automatically rebooting the guest.

```sh
nix develop ./nix --command bash scripts/build-lab-binaries.sh
nix develop ./nix --command python3 lab/lab.py guest-test \
  --linux-bin-dir target/x86_64-unknown-linux-musl/release --timeout 2400
```

The nested guest uses an explicitly labeled lab-only derivative of the checksum-pinned Debian parent. `prepare_guest_image.py` edits an unmounted private copy to extend systemd start/device deadlines to 600 seconds and set cloud-init's supported default-user mapping to `dev`, verifies the parent stayed unchanged, and publishes a separate SHA-256 pin. The helper omits Proxmox's deprecated `ciuser` override. No services or warning reports are disabled, and degraded cloud-init/systemd still fails. `guest-image-build.json` records the recipe, both image identities and both drop-in hashes; filesystem metadata means independently prepared images need not be byte-identical.

See `../docs/bootable-guests.md` for the CLI, image trust policy, recovery rules and exact readiness assertions. A partial or timed-out run does not count as a boot success. The real-Proxmox PR and nightly checks run this extension.

## Managed backend qualification

Use Python 3.11 or newer for the offline harness tests. They fake the host,
guest SSH and controller RPCs and need no root access, network or emulator.

```sh
python3 -m unittest discover -s lab -p 'test_managed_suite.py' -v
```

The **real run requires nested KVM** on an idle, disposable x86-64 Linux
runner. The managed helper sets `kvm=1`. The runner must expose virtualization
extensions to the outer Proxmox VM, where the harness checks VMX or SVM and
creates a KVM VM and vCPU before provisioning the mirror. A hosted runner that can boot the
ordinary `guest-test` may still lack this extra level of virtualization.
The managed run fails if either layer lacks KVM.

Run one qualification at a time. Allow four CPUs, 4 GiB of RAM for the outer
VM, and additional memory and disk space for the runner and build. The two
12 GiB sparse data disks, root overlay and retained runs can grow beyond
the free-space floor. Check free space before starting and keep the shared
lab lock in place. The timeout applies separately to boot and operations.
Use a separate job deadline with time for shutdown. The first run can also
build and seal a missing base.

After preparing the Linux Rust target as described in the
[control plane guide](../docs/control-plane.md), run from the repository root.

```sh
nix develop ./nix --command bash scripts/build-lab-binaries.sh
nix develop ./nix --command python3 lab/lab.py managed-test --accel kvm \
  --linux-bin-dir target/x86_64-unknown-linux-musl/release --timeout 1800
```

The fixture builds a private root-owned configuration for `hearth-host` and
`hearthd` with `admin_only_mutations=false`. It pins the machine, pool and
an 8 GiB reservation at `labpool/pve-dev-managed-<nonce>`. Only the three
fixture accounts and VM 9201 on isolated `vmbr77` are allowed. The managed
guest gets two vCPUs and 1 GiB RAM, matching each packaged installation guest
and leaving CPU headroom for Proxmox during startup. The harness checks the
actual CPU configuration and the member's resource accounting. The existing
pinned Debian derivative provides the `dev` account. Its 3 GiB virtual image
fits the 4 GiB root volume, which meets the managed catalog minimum.

The administrator enrolls two members. One creates and boots the guest,
checks SSH and cloud-init, shuts down, starts, stops and deletes it. The
suite verifies wrong-key refusal, isolation from the other member, live
device revocation, exact helper provenance, resource accounting and a real
ZFS quota and reservation reduction after deletion. An earlier attempt to
make that reduction with the guest still allocated must fail.

Look for `complete: true`, `backend: managed` and
`nested_guest_boot_verified: true` in `.lab/run-managed-*/evidence/summary.json`.
Successful runs copy evidence to `evidence/real-managed-*/`. Share only
reviewed evidence files. Keep disks, credentials, seeds and journals private.
On an operation timeout, `operation_timeout` records the last controller read,
the helper's pending job state and, for VM 9201, the observed Proxmox power
state when available. These diagnostics never trigger a second power action.
The separate `guest-test` exercises the lab backend.

## Packaged installation

On a disposable x86-64 Linux runner, use the same Rust target as for the managed suite. The default run requires both levels of KVM. Run these commands from a clean checkout.

```sh
nix develop ./nix --command python3 lab/probe_kvm.py --require
nix develop ./nix --command bash scripts/build-lab-binaries.sh --with-install-bundles
nix develop ./nix --command python3 lab/lab.py install-test --accel kvm --timeout 1800 \
  --archive target/dist/hearth-0.1.0-linux-x86_64.tar.gz \
  --previous-archive target/lab-baseline/hearth-0.1.0-linux-x86_64.tar.gz
```

The rehearsal verifies both package manifests, runs the candidate installer and systemd units with the baseline binaries, upgrades to the candidate, reboots the disposable host, checks device revocation and exercises paired backup, quarantine and rollback. The full run also requires concurrent starts by separate owners, exclusive storage work, cloud-init and SSH checks, deletion and resource reclamation. Inspect `.lab/run-install-*/evidence/summary.json`. Raw diagnostics under `private/` must stay private.

After rollback, the lab repeats the upgrade and interrupts the operator between the release symlink change and the metadata rename. A Python audit hook runs only in this disposable process. The test verifies both services stopped, checks the original receipt, runs the installed `resume` command and verifies the fresh backup, release, identities, journal history and resources. The lab then stops the services for a separately reviewed offline rollback. The evidence must include `interrupted_upgrade_resumed_with_verified_backups` and `reviewed_offline_rollback_preserved_current_journals`.

There is no earlier managed release for 0.1. The baseline uses the same source with stripped symbols. This tests a real switch between distinct releases with a common schema. A future cross-version test can supply a separately trusted, compatible Linux release with `--previous-archive`.

When nested KVM is absent, run the probe without `--require` and add `--maintenance-only` to `install-test`. That mode needs outer KVM and uses only a sealed, empty `pve-lab`, matching identity markers and `labpool`. The reviewed policy permits only loopback and administrator mutations and caps budgets below the cost of the smallest guest. Its evidence must report `maintenance_only: true`, `managed_vm_lifecycle_verified: false` and `nested_guest_boot_verified: false`.
