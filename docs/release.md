# Hearth 0.1.0 release checklist

**Candidate scope.** A small group can use independent managed Proxmox hosts from macOS or the CLI. Fresh installation, opt-in member guest management and offline control-plane backups are in scope. Existing installations require a separate state and service migration review. Managed disk resizing, migration between hosts and physical activation of a restored backup are excluded.

## Build from one revision

Use a clean checkout. Record `git rev-parse HEAD`, the toolchain versions, target architecture and independent checksums alongside the test evidence. Keep local profiles, identities, journals, VM images and backups outside the release. The packager reads the version from Cargo metadata and copies only the selected artifacts.

### Local checks

Use Rust and Python 3.11+ from the checks shell. The process tests require local sockets and loopback UDP. They create temporary identities. No Proxmox server is involved.

```sh
nix develop ./nix#checks --command bash scripts/check.sh
nix develop ./nix#checks --command cargo build --locked --bins
nix develop ./nix#checks --command python3 scripts/test-control-local.py --quota --user-deletion
nix develop ./nix#checks --command python3 scripts/test-maintenance-local.py
```

The first command runs formatting, Clippy, Rust tests, Python lab and installer tests, syntax checks and workflow lint. The drills cover enrollment, quotas, lost replies, process crashes, durable retries, revocation, locked cold-copy recovery and quarantine. The Rust tests check the Python-generated managed bindings and the dashboard fixture consumed by Swift.

### Linux x86-64

Build all five statically linked tools with the musl target. The Linux archive contains the installer, example, managed units, operator guides, license and internal checksum manifest.

```sh
rustup toolchain install 1.99.1 --profile minimal --target x86_64-unknown-linux-musl
nix develop ./nix --command bash scripts/build-lab-binaries.sh
python3 scripts/package-release.py linux
(cd target/dist && shasum -a 256 -c hearth-0.1.0-linux-x86_64.tar.gz.sha256)
```

On disposable Linux, extract the archive into a fresh directory. Verify the archive digest against an independent trusted value first. From the source checkout, use the absolute extracted directory for `RELEASE`.

```sh
(cd "$RELEASE" && sha256sum -c SHA256SUMS)
for tool in "$RELEASE"/bin/*; do "$tool" --version; done
python3 scripts/test-control-local.py --bin-dir "$RELEASE/bin" --quota --user-deletion
python3 scripts/test-maintenance-local.py --bin-dir "$RELEASE/bin"
```

### macOS 14 and later

Build on the architecture being distributed. The live CLI integration test needs the debug binaries built above and a Swift toolchain with Swift Testing.

```sh
python3 scripts/test-control-local.py --quota --user-deletion --swift
cargo build --locked --release --bin hearth --bin hearth-inventory
python3 scripts/package-release.py macos
(cd target/dist && shasum -a 256 -c "Hearth-0.1.0-macos-$(uname -m).zip.sha256")
```

The resulting ZIP contains Hearth.app, the app icon and both client tools. The default signature is ad hoc for local testing. For external distribution, set `HEARTH_SIGN_IDENTITY` to the approved Developer ID Application identity before packaging. Notarization, stapling, re-archiving, verification and generating a new receipt for the final bytes are separate distribution steps. Test the extracted app on a clean Mac with a temporary profile and no development tools on PATH. Exercise onboarding, invitation verification, guest creation, key reuse, Activity and revocation.

## Proxmox qualification still required

Use an isolated disposable x86-64 runner with KVM and enough free space for [the lab](../lab/README.md). The managed suite requires hardware acceleration **inside the Proxmox VM**. The runner itself having KVM is insufficient. Do not supply live credentials or host devices. Run the two suites sequentially.

```sh
nix develop ./nix --command python3 lab/lab.py build --timeout 1800
nix develop ./nix --command python3 lab/lab.py guest-test --accel kvm \
  --linux-bin-dir target/x86_64-unknown-linux-musl/release --timeout 1800
nix develop ./nix --command python3 lab/lab.py managed-test --accel kvm \
  --linux-bin-dir target/x86_64-unknown-linux-musl/release --timeout 1800
```

1. Check both evidence summaries for the candidate revision. The managed run must report `complete`, `backend: managed` and `nested_guest_boot_verified`. Review SSH readiness, wrong-key denial, tenant isolation, exact final inventory, quota reclamation and revocation. Keep secrets, disks, unreviewed logs and seed data private.
2. Separately use [the packaged installer](install.md) on a fresh disposable PVE system. The lab uses its own units. Verify service and socket ownership, startup after reboot, a member guest lifecycle and two simultaneous power transitions by different owners. Check that storage changes stay exclusive.
3. Exercise manual backup, optional timer behavior, pinned verification, quarantine, and a compatible binary upgrade and rollback. Retain the original journals and independent receipts. Check revocation after restart. Confirm no guest data or server keys appear in evidence intended for sharing.
4. Record failures and investigate any unknown effect before retrying. Keep live installations unchanged until there is a separate authorized rollout and recovery plan. An archive receipt alone cannot establish that a historical backup is current or safe to activate.

The [workflow](../.github/workflows/checks.yml) runs the ordinary guest suite nightly. Manual dispatch also builds candidate archives. Select `managed_lab` explicitly to request nested qualification. A dispatch without that selection leaves the managed gate outstanding. Workflow artifacts are for evaluation. No job publishes a release or updates a host.

## Engineering follow-up

The open issue numbers below identify workstreams. Each has a smaller remaining scope after this candidate.

| Issue | Included in 0.1 | Remaining work |
| --- | --- | --- |
| #2 | Managed physical inventory runs in Rust with bounded command reads. | Review the privileged Python workers for growth, shrink and migration individually against their crash tests. |
| #3 | Separate history tables, paging, retention, bounded recent reads and indexed operation lookup. | Reduce full-history write validation costs and make invalid job payload combinations unrepresentable. |
| #4 | Split helper modules, managed socket credentials, bounded connections and two independent power transitions. | Measure on hardware, review privileges independently and isolate blocking database work. |
| #5 | Profiles, human and JSON output, retry IDs, wait, invitations and completions. | Check packaged CLI usability with new operators and real routed connections. |
| #6 | Mac onboarding, role-specific navigation, self-service, durable pending work and a shared wire fixture. | Test the distributed app and evaluate connection reuse across separate Mac RPCs. |
| #7 | Current operating guides, release checklist and separate historical fleet notes. | Continue separating historical evidence from feature-specific reference material. |
| #8 | Dedicated managed lab, deployment tests and Python version checks. | Consolidate duplicated test fixtures and establish a Python lint baseline. |
