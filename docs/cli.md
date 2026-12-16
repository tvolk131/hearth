# Hearth CLI

Run `hearth --help` to see the commands, `hearth vm create --help` for the options on a command, and `hearth --version` for the installed version.

The Linux archive includes `bin/hearth`. On macOS, if Hearth.app is in Applications, you can run its bundled client from the current shell.

```sh
export PATH="/Applications/Hearth.app/Contents/Resources/bin:$PATH"
hearth --version
```

## Join a controller

**On the new device**, generate a private identity in a directory you control.

```sh
mkdir -p ~/.config/hearth
hearth identity new --path ~/.config/hearth/device.key
```

Give the administrator **only the public endpoint ID** printed by the command. Recover that ID later with `hearth identity show --path ~/.config/hearth/device.key`. Keep the key on this device and restrict its permissions to mode 0600.

**As an administrator**, confirm the endpoint ID with the recipient through a trusted channel. For an existing account named `alice`, run the following commands using your own profile.

```sh
hearth --profile admin profile-info
hearth --profile admin invite --user-id alice --endpoint-id "$DEVICE_ID" \
  --label 'Alice laptop' --output alice-invite.json
hearth --profile admin devices
```

Invitation creation **immediately enrolls** the device. The file contains a format version, the public server descriptor (including connection addresses and environment), the intended user and that device's public ID. The recipient needs the corresponding private key. Share the file directly with the recipient and provide the full `server_id` from `profile-info` over a separate trusted channel. Treat addresses and account names as private operational information. Deleting the invitation has no effect on access. Revoke an enrollment with `hearth --profile admin revoke-device --endpoint-id "$DEVICE_ID" --confirm-revoke`.

**Back on the new device**, set `SERVER_ID` to the independently verified server ID. Check that the invitation comes from the intended administrator before connecting. Its route and network mode determine where the client connects.

```sh
hearth join --identity ~/.config/hearth/device.key --invitation alice-invite.json \
  --expected-server "$SERVER_ID" --name home
hearth --profile home whoami
hearth --profile home dashboard
```

For a direct connection, the administrator can add `--direct-address 192.0.2.10:4433` to `invite` to put a recipient-specific address in the invitation while keeping the administrator's own route. The recipient can also pass `--direct-address IP:PORT` to `join` to replace the supplied addresses for verification and the saved profile. Confirm the address with the administrator first. Neither option changes the server ID, environment, network mode or device binding.

The CLI checks the device and server IDs, the profile name or parent directory and whether the destination exists before connecting. It then authenticates with the pinned controller and checks the environment and user assignment with `whoami`. A revoked key, altered username, unreachable server or rejected connection prevents profile creation. An invitation cannot grant access by itself. A device with a revoked key needs a fresh identity and enrollment.

## Profiles

Use `--name home` to create a named profile or `--output ./home.json` to choose an explicit file. Both `join` and `profile` create private files without overwriting existing ones. Profiles reference the absolute path of the device key. Moving the key will break that reference.

If the device is already enrolled and you have a trusted descriptor, create a profile offline.

```sh
hearth profile --identity ~/.config/hearth/device.key --server server.json \
  --expected-server "$SERVER_ID" --output ./home.json
hearth --profile ./home.json profile-info
```

`hearth profiles` lists names in `$XDG_CONFIG_HOME/hearth/profiles` or, by default, `~/.config/hearth/profiles`. A name starts with an ASCII letter or digit and contains at most 64 letters, digits, hyphens or underscores. `home` selects `home.json` in this directory. Use `./home` to reference a local file named `home`. A working-directory file cannot shadow a named profile.

```sh
export HEARTH_PROFILE=home
hearth budget
hearth vm list
hearth --profile office vm list
```

`-p` or `--profile` takes precedence over `HEARTH_PROFILE`. Select the controller explicitly before making a change. To pin an existing profile in automation, pass all three of `--expected-server-id`, `--expected-environment` and `--expected-device-id` with independently saved values from `profile-info`. The client checks them against the actual profile and key used to connect.

## Create a managed guest

Check the selected server and your available budget. Managed members need a ready account and `member_vm_actions` on the dashboard. Use the SHA-256 from the approved image catalog. The example assumes an image with a minimum disk size of 4096 MiB and a budget that covers the 4305 MiB charge.

```sh
hearth --profile home dashboard
hearth --profile home image-catalog
read -r IMAGE_SHA256
hearth --profile home vm create --name dev-box --disk-mib 4096 \
  --memory-mib 1024 --min-memory-mib 512 --cores 1 \
  --guest-image-sha256 "$IMAGE_SHA256" \
  --ssh-public-key-file "$HOME/.ssh/id_ed25519.pub" --wait
hearth --profile home vm list
```

Keep the printed request and operation IDs. After creation verifies, copy the VM ID for the stopped guest from the selected controller. Start it separately.

```sh
read -r VM_ID
hearth --profile home vm start --vm-id "$VM_ID" --wait
hearth --profile home dashboard
```

On managed controllers, both `vm list` and `dashboard` request live power states from the bound helper. They keep the catalog state for VMs with unfinished work. An unavailable helper can prevent either read.

Find the matching VM under **Guest access** on the dashboard. Use its login and address with your SSH client, verifying the host key separately. A guest may still be booting when Start verifies. The pinned address must be reachable from your network. The private SSH key stays with your SSH client.

For a graceful restart, run `hearth --profile home vm shutdown --vm-id "$VM_ID" --wait` and check the result before starting it again. See [managed operations](persistent-management.md) for storage accounting, single-use VM IDs and deletion.

## Operations and safe retries

```sh
hearth vm start --vm-id 9001 --wait --timeout-seconds 120
hearth operations --limit 20
hearth operations wait --operation-id "$OPERATION_ID"
```

Commands that queue operations generate a fresh random request ID unless you provide `--request-id`. Migration planning and renewal also accept these IDs. After validating the selected profile, key and any expected IDs, the CLI prints `request_id: ID` on stderr **before sending**. For automation, consider recording an explicit ID before invoking the command. Use 1–96 ASCII letters, digits, hyphens or underscores.

If the connection drops or the outcome is unclear, retry with the same profile, ID and identical arguments and file contents. For example, if the first command above printed `request_id: cli-0123456789abcdef0123456789abcdef`, retry it with that exact ID.

```sh
hearth vm start --vm-id 9001 --wait --timeout-seconds 120 \
  --request-id cli-0123456789abcdef0123456789abcdef
```

Omitting the ID on a retry requests a new operation. Device enrollment and revocation are immediate requests without operation IDs. After an interrupted invitation export, check `devices` before retrying enrollment for the same user and endpoint with a fresh output path.

By default, an accepted operation returns immediately. `--wait` prints the operation ID on stderr and polls that operation until it is verified, blocked, cancelled or failed. Only verification counts as success. The default timeout is 300 seconds after submission, configurable from 1 to 86400 seconds. A timeout or Ctrl-C stops local observation. Accepted work continues. Resume with `operations wait` or `operations --operation-id "$OPERATION_ID" --wait`. Investigate blocked operations with `operations inspect --operation-id "$OPERATION_ID"` before deciding on recovery. Migration transfers use `migration status` for tracking.

## Destructive commands

| Command | Explicit acknowledgement |
| --- | --- |
| `vm stop` | `--confirm-stop` forces power off and can lose data. Prefer `vm shutdown` for a graceful shutdown. |
| `vm delete` | `--confirm-delete` deletes the VM and its disks. `--retire-storage` also requests retirement of an adopted allocation after verified deletion. |
| `delete-user` | `--confirm-delete` retires an empty member account at `--expected-revision` and revokes its devices. |
| `revoke-device` | `--confirm-revoke` permanently disables the specified endpoint ID. |

The CLI refuses these commands without the acknowledgement, including in scripts. Disk operations, enrollment of existing VMs, recovery and migration cleanup have their own confirmations. See each command's help before submitting a change.

## Output and scripts

Terminal output defaults to human-readable summaries. Piped and redirected stdout defaults to JSON. Use `--json` or `--human` to choose either explicitly. Save reviewed plans, grants and inspections as JSON. For example, `hearth --json operations inspect --operation-id "$OPERATION_ID" > inspection.json` saves a response accepted by `operations recover --inspection`.

Controller commands return a JSON envelope with `ok` and either `result` or `error`. Progress and retry IDs go to stderr. `--wait` emits a single final envelope. An operation that failed or blocked can still have `ok: true` because the status query succeeded. Check the command exit status and `result.status`.

In JSON mode, `invite` and `join` print a plain receipt object on success. A controller refusal prints an envelope such as `{"ok":false,"error":{"code":"forbidden","message":"access denied"}}` and exits with status 2. Local validation, file and transport errors go to stderr and exit with status 1. Check the exit status before parsing stdout.

Local identity and profile commands return plain JSON values. `profile-info` always returns only `server_id`, `environment` and `device_id`. `rpc` always accepts one typed JSON request on stdin and returns the controller's JSON envelope. Both stay machine-readable even with `--human`. Raw `rpc` callers supply their own request IDs, confirmations and retry policy.

| Exit | Meaning |
| --- | --- |
| 0 | Local success, accepted request, or verified operation when waiting |
| 1 | Local validation, file, transport or wait timeout error. Check for accepted work before resubmitting. |
| 2 | Controller rejection, unsuccessful operation when waiting, or command-line syntax error |

## Shell completions

```sh
hearth completions bash > ~/.local/share/bash-completion/completions/hearth
hearth completions zsh > ~/.zfunc/_hearth
hearth completions fish > ~/.config/fish/completions/hearth.fish
```

Choose your shell and create the destination directory if needed. For Zsh, add `~/.zfunc` to `fpath` before running `compinit`. PowerShell and Elvish scripts are available from `hearth completions powershell` and `hearth completions elvish`.
