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

## Proxmox qualification

Run [Checks](../.github/workflows/checks.yml) on the exact candidate revision. Select **require-managed** for release qualification. This mode fails if Proxmox cannot create a nested KVM vCPU. The workflow also builds the candidate archives on manual dispatch. No job publishes a release or updates an existing installation.

PRs and nightly runs use `auto`. They always exercise a real Proxmox guest and the packaged installer. When the runner lacks nested KVM, the installer checks maintenance with empty guest inventory. A passing maintenance-only job leaves managed qualification outstanding. If hosted runners cannot provide nested KVM, run the same [lab commands](../lab/README.md#packaged-installation) on a fresh isolated x86-64 Linux machine without production credentials or host devices.

1. Check the tested commit and archive digests in `proxmox-lab-evidence/qualification.json` and require `managed_guest_qualified: true`. Check the separate controller, managed and installer summaries for `complete: true` and `nested_guest_boot_verified: true`. Inspect the PVE version, locked package inventory and failed attempts.
2. Require managed member enrollment and revocation, wrong-key denial, tenant isolation, concurrent power transitions and exclusive storage changes, verified deletion and physical quota reclamation.
3. Require the packaged services to start on reboot, retain the correct socket ownership and reject revoked devices. Review manual backup, independent verification, quarantined recovery, upgrade and rollback. The 0.1 rehearsal switches between two builds of this revision. It does not prove compatibility with older state.
4. Verify the optional daily backup window separately before enabling it. Retain independent receipts and keep secrets, disks, unreviewed logs and seeds private. A disposable virtual lab cannot qualify physical disk replacement, production network behavior or a live fleet upgrade. Leave existing installations unchanged pending a separate rollout and recovery plan.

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
