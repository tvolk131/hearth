# Hearth

Hearth lets a small group share one or more [Proxmox VE](https://www.proxmox.com/en/proxmox-virtual-environment) hosts. Administrators assign disk, memory and CPU budgets. Members can create a VM from an approved image, start it, connect over SSH and delete it when they finish. The native macOS app and the CLI use the same controller.

**0.1.0 release candidate.** Try the simulator first. The fresh installer and managed guest lifecycle still need qualification on a disposable x86-64 Proxmox node. Existing deployments require a separate migration review. See the [release checklist](docs/release.md).

## Try it locally

With Rust, Python 3.11+ and a free loopback port, run these commands from the checkout. The demo creates temporary keys and state and starts the real controller and helper with simulated infrastructure.

```sh
cargo build --locked --bins
python3 scripts/test-control-local.py --serve
```

Leave that terminal open. In another terminal, use the administrator profile path printed by the demo.

```sh
export PATH="$PWD/target/debug:$PATH"
export HEARTH_PROFILE=/path/printed/by/the/demo.json
hearth whoami
hearth budget
hearth vm list
hearth operations --limit 10
```

On macOS 14 or later with Xcode or Command Line Tools, run `swift run --package-path macos Hearth`. In Settings, select the built CLI and add the demo controller profile. Stop the demo with Ctrl-C to remove the temporary environment. A simulated VM has no bootable OS or SSH service.

## Use a managed controller

- **Members** can start in [Settings → Set Up This Mac](macos/README.md#connect-this-mac) or use [the CLI](docs/cli.md#join-a-controller). Generate a device identity locally, share only its public ID, then verify the invitation against the server ID received separately. Guest creation takes an Ed25519 **public** SSH key.
- **Administrators** can follow the [fresh installation guide](docs/install.md) and [managed operations guide](docs/persistent-management.md). The defaults allow only loopback connections and administrator mutations. Choose network access and member self-service explicitly during setup. Inviting a device enrolls it immediately.
- **Operators** should keep [paired backups and independent receipts](docs/deployment-recovery.md) as well as separate VM backups. Physical restores stay quarantined. Disk resizing and cross-host migration are outside the managed backend's supported operations.

## How it works

Each host has an independent controller and helper. There is no shared database between hosts. The app can show several controllers together while keeping each action bound to its original server and device.

| Component | Responsibility |
| --- | --- |
| `hearthd` | Unprivileged account, quota and operation controller. Authenticates devices over [iroh](https://iroh.computer) and persists accepted work in [redb](https://www.redb.org). |
| `hearth-host` | Root helper. Validates jobs against the pinned host scope and journals Proxmox and ZFS effects. |
| `hearth` | CLI with profiles, operation tracking, terminal summaries and JSON for scripts. |
| `Hearth.app` | SwiftUI client with bundled command line tools and a private pending-request ledger. |
| `hearth-ops` | Offline backup, verification, recovery review, retention and scoped administrative preparation. |
| `hearth-inventory` | Separate read-only SSH discovery store. Observations grant no control over a guest. |

The controller commits an operation and its resource claims before acknowledging it. The helper records intent before external effects and checks the result. If evidence is ambiguous, the operation can block with its claims intact. After a missing reply, check status or retry with the same request ID and identical parameters.

## Engineering and verification

- [Control plane](docs/control-plane.md), [helper execution](docs/host.md) and [storage and retention](docs/storage-retention.md)
- [Quota changes](docs/quota-editing.md), [empty-account deletion](docs/user-deletion.md) and [read-only discovery](docs/discovery.md)
- [Release builds and tests](docs/release.md) and [disposable Proxmox lab](lab/README.md)
- [Changelog](CHANGELOG.md), [historical deployment notes](docs/history/managed-fleet.md) and [recovery audit](docs/state-machine-audit.md)

Hearth is released under the [MIT License](LICENSE). Copyright (c) 2026 Tommy Volk.
