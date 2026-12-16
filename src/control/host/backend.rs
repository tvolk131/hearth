//! Host observations and effects via fixed Proxmox and ZFS commands or simulation.

use super::*;

pub struct Facts {
    pub lab_id: String,
    pub hostname: String,
    pub boot_id: String,
    pub machine_id_sha256: Option<String>,
}

pub struct LabBackend {
    pub(super) command_timeout: Duration,
    pub(super) images: Vec<LabImage>,
    pub(super) scope: Option<Namespace>,
}

impl LabBackend {
    async fn image(&self, vm: &Vm) -> Result<PathBuf> {
        let guest = vm
            .guest
            .as_ref()
            .ok_or_else(|| anyhow!("guest specification missing"))?;
        let image = self
            .images
            .iter()
            .find(|image| image.sha256 == guest.image_sha256)
            .ok_or_else(|| anyhow!("image digest is not in the root-owned lab allowlist"))?;
        let path = image.path.clone();
        let expected = image.sha256.clone();
        let checked = tokio::task::spawn_blocking(move || -> Result<PathBuf> {
            ensure!(
                path == Path::new(&format!("/var/lib/pve-dev-images/{expected}.qcow2")),
                "image must use the fixed content-addressed lab image directory"
            );
            ensure!(
                path.canonicalize()? == path,
                "image path may not contain symlinks"
            );
            for ancestor in path.ancestors() {
                let metadata = fs::metadata(ancestor)?;
                ensure!(
                    metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                    "image ancestry must be root-owned and not group/world writable"
                );
            }
            let metadata = fs::metadata(&path)?;
            ensure!(
                metadata.is_file()
                    && metadata.nlink() == 1
                    && metadata.mode() & 0o222 == 0
                    && metadata.len() <= 1024 * MIB,
                "image must be a single-link read-only regular file of at most 1 GiB"
            );
            let mut source = fs::File::open(&path)?;
            let mut hash = Sha256::new();
            let mut buffer = vec![0_u8; 1024 * 1024];
            loop {
                let count = source.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
            }
            ensure!(
                format!("{:x}", hash.finalize()) == expected,
                "pinned guest image checksum mismatch"
            );
            Ok(path)
        })
        .await??;
        let info: Value = serde_json::from_str(
            &self
                .run(
                    "qemu-img",
                    vec![
                        "info".into(),
                        "--output=json".into(),
                        checked.display().to_string(),
                    ],
                )
                .await?,
        )?;
        crate::control::guest::image_metadata(&info, vm.disk_mib)?;
        Ok(checked)
    }

    pub(super) async fn run(&self, program: &str, arguments: Vec<String>) -> Result<String> {
        self.run_bounded(program, arguments, self.command_timeout)
            .await
    }

    async fn run_bounded(
        &self,
        program: &str,
        arguments: Vec<String>,
        limit: Duration,
    ) -> Result<String> {
        let mut command = tokio::process::Command::new(program);
        command
            .args(&arguments)
            .gid(0)
            .env_clear()
            .env("PATH", SAFE_PATH)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = command
            .spawn()
            .with_context(|| format!("spawning {program}"))?;
        let output = timeout(limit, child.wait_with_output())
            .await
            .map_err(|_| {
                anyhow!(
                    "{program} {} timed out; its effect is uncertain",
                    arguments.first().cloned().unwrap_or_default()
                )
            })??;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail: String = stderr.trim().chars().take(2000).collect();
            bail!(
                "{program} {} failed ({}): {detail}",
                arguments
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" "),
                output.status
            );
        }
        String::from_utf8(output.stdout).context("command output is not UTF-8")
    }

    async fn pvesh(
        &self,
        method: &str,
        path: &str,
        arguments: &[(&str, String)],
    ) -> Result<String> {
        self.pvesh_bounded(method, path, arguments, self.command_timeout)
            .await
    }

    async fn pvesh_bounded(
        &self,
        method: &str,
        path: &str,
        arguments: &[(&str, String)],
        limit: Duration,
    ) -> Result<String> {
        ensure!(safe_path(path), "refusing unsafe API path {path:?}");
        let mut argv = vec![method.to_string(), path.to_string()];
        for (key, value) in arguments {
            ensure!(
                key.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
                "refusing unsafe API key"
            );
            ensure!(
                safe_value(value)
                    || (*key == "sshkeys"
                        && value.len() <= 200
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"%-_.~".contains(&byte))),
                "refusing unsafe API value for {key}"
            );
            argv.push(format!("--{key}"));
            argv.push(value.clone());
        }
        argv.push("--output-format".into());
        argv.push("json".into());
        self.run_bounded("pvesh", argv, limit).await
    }

    async fn zfs(&self, arguments: &[&str]) -> Result<String> {
        self.run(
            "zfs",
            arguments.iter().map(|value| value.to_string()).collect(),
        )
        .await
    }
}

pub fn parse_task(output: &str) -> Result<String> {
    parse_task_on(output, NODE)
}

pub(super) fn parse_task_on(output: &str, node: &str) -> Result<String> {
    let line = output
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| anyhow!("missing Proxmox task receipt"))?;
    let upid: String = serde_json::from_str(line.trim())
        .context("final output line is not a JSON task receipt")?;
    ensure!(
        valid_upid_on(&upid, node),
        "invalid Proxmox task receipt {upid:?}"
    );
    Ok(upid)
}

pub enum Backend {
    Lab(Box<LabBackend>),
    Simulated(SimulatedWorld),
}

pub(super) fn allocation_space(
    pool: u64,
    reserved_parent: Option<u64>,
    allocating: bool,
) -> Result<u64> {
    if let Some(available) = reserved_parent {
        // The parent has already reserved its full immutable cap. Descendant
        // reservations consume that grant; do not charge it again against
        // globally unreserved pool space. Keep the global safety floor too.
        ensure!(
            !allocating || pool >= SAFETY_FLOOR_MIB * MIB,
            "pool is below the physical trial's global safety floor"
        );
        Ok(available)
    } else {
        Ok(pool)
    }
}

impl Backend {
    pub(super) fn scope(&self) -> Option<&Namespace> {
        match self {
            Self::Lab(lab) => lab.scope.as_ref(),
            Self::Simulated(_) => None,
        }
    }
    pub(super) fn pool(&self) -> &str {
        self.scope().map_or(POOL, |scope| scope.pool.as_str())
    }
    pub(super) fn node(&self) -> &str {
        self.scope().map_or(NODE, |scope| scope.node.as_str())
    }
    pub(super) fn control_dataset(&self) -> String {
        self.scope()
            .map_or_else(|| CONTROL_DATASET.into(), Namespace::control_dataset)
    }
    pub(super) async fn available(&self, allocating: bool) -> Result<String> {
        let pool = self.zfs_get(self.pool(), &["available"]).await?["available"].parse::<u64>()?;
        let parent = if let Some(scope) = self.scope() {
            Some(self.zfs_get(&scope.root_dataset, &["available"]).await?["available"].parse()?)
        } else {
            None
        };
        Ok(allocation_space(pool, parent, allocating)?.to_string())
    }
    pub(super) async fn check_image(&self, vm: &Vm) -> Result<()> {
        if let Backend::Lab(lab) = self {
            lab.image(vm).await?;
        }
        Ok(())
    }

    pub(super) async fn import_image(&self, context: &Context) -> Result<()> {
        let vm = context.vm()?;
        let guest = vm
            .guest
            .as_ref()
            .ok_or_else(|| anyhow!("guest specification missing"))?;
        let name = context.root_volume();
        match self {
            Backend::Lab(lab) => {
                let image = lab.image(vm).await?;
                let target = format!("/dev/zvol/{name}");
                lab.run("udevadm", vec!["settle".into(), "--timeout=30".into()])
                    .await?;
                let deadline = Instant::now() + Duration::from_secs(30);
                loop {
                    if fs::metadata(&target)
                        .is_ok_and(|metadata| metadata.file_type().is_block_device())
                    {
                        break;
                    }
                    ensure!(
                        Instant::now() < deadline,
                        "owned root zvol device did not appear; import has not started"
                    );
                    sleep(Duration::from_millis(200)).await;
                }
                lab.run(
                    "qemu-img",
                    vec![
                        "convert".into(),
                        "-n".into(),
                        "-f".into(),
                        "qcow2".into(),
                        "-O".into(),
                        "raw".into(),
                        image.display().to_string(),
                        target.clone(),
                    ],
                )
                .await?;
                lab.run("blockdev", vec!["--flushbufs".into(), target])
                    .await?;
                lab.run(
                    "qemu-img",
                    vec![
                        "compare".into(),
                        "-f".into(),
                        "qcow2".into(),
                        "-F".into(),
                        "raw".into(),
                        image.display().to_string(),
                        format!("/dev/zvol/{name}"),
                    ],
                )
                .await?;
                lab.zfs(&[
                    "set",
                    &format!("org.pve-dev:image={}", guest.image_sha256),
                    &name,
                ])
                .await?;
                lab.run("zpool", vec!["sync".into(), self.pool().into()])
                    .await?;
            }
            Backend::Simulated(world) => world.edit(|world| {
                let volume = world
                    .datasets
                    .get_mut(&name)
                    .ok_or_else(|| anyhow!("root volume missing"))?;
                volume.insert("org.pve-dev:image".into(), guest.image_sha256.clone());
                Ok(())
            })?,
        }
        Ok(())
    }

    pub(super) async fn facts(&self) -> Result<Facts> {
        self.read_facts().await.map_err(retryable)
    }

    async fn read_facts(&self) -> Result<Facts> {
        match self {
            Backend::Lab(lab) => {
                let read = |path: &'static str| async move {
                    tokio::fs::read_to_string(path)
                        .await
                        .map(|value| value.trim().to_string())
                        .with_context(|| format!("reading {path}"))
                };
                Ok(Facts {
                    lab_id: if lab.scope.is_some() {
                        String::new()
                    } else {
                        read(LAB_ID_FILE).await?
                    },
                    hostname: read("/proc/sys/kernel/hostname").await?,
                    boot_id: read("/proc/sys/kernel/random/boot_id").await?,
                    machine_id_sha256: if lab.scope.is_some() {
                        Some(format!(
                            "{:x}",
                            Sha256::digest(tokio::fs::read("/etc/machine-id").await?)
                        ))
                    } else {
                        None
                    },
                })
            }
            Backend::Simulated(world) => {
                let world = world.load()?;
                Ok(Facts {
                    lab_id: world.lab_id,
                    hostname: world.hostname,
                    boot_id: world.boot_id,
                    machine_id_sha256: None,
                })
            }
        }
    }

    pub(super) async fn pool_guid(&self) -> Result<String> {
        self.read_pool_guid().await.map_err(retryable)
    }

    async fn read_pool_guid(&self) -> Result<String> {
        match self {
            Backend::Lab(lab) => Ok(lab
                .run(
                    "zpool",
                    ["get", "-H", "-p", "-o", "value", "guid", self.pool()]
                        .map(String::from)
                        .to_vec(),
                )
                .await?
                .trim()
                .to_string()),
            Backend::Simulated(world) => Ok(world.load()?.pool_guid),
        }
    }

    pub(super) async fn zfs_names(&self) -> Result<BTreeSet<String>> {
        self.read_zfs_names().await.map_err(retryable)
    }

    async fn read_zfs_names(&self) -> Result<BTreeSet<String>> {
        match self {
            Backend::Lab(lab) => Ok(lab
                .zfs(&[
                    "list",
                    "-H",
                    "-o",
                    "name",
                    "-t",
                    "filesystem,volume",
                    "-r",
                    self.pool(),
                ])
                .await?
                .lines()
                .map(str::to_string)
                .collect()),
            Backend::Simulated(world) => Ok(world.load()?.datasets.keys().cloned().collect()),
        }
    }

    pub(super) async fn zfs_get(
        &self,
        name: &str,
        keys: &[&str],
    ) -> Result<BTreeMap<String, String>> {
        let values = match self {
            Backend::Lab(lab) => {
                let output = lab
                    .zfs(&[
                        "get",
                        "-H",
                        "-p",
                        "-o",
                        "property,value",
                        &keys.join(","),
                        name,
                    ])
                    .await
                    .map_err(retryable)?;
                output
                    .lines()
                    .filter_map(|line| line.split_once('\t'))
                    .map(|(key, value)| (key.to_string(), value.to_string()))
                    .collect()
            }
            Backend::Simulated(world) => world.load().map_err(retryable)?.zfs_get(name, keys)?,
        };
        for key in keys {
            ensure!(
                values.contains_key(*key),
                "ZFS property {key} missing for {name}"
            );
        }
        Ok(values)
    }

    pub(super) async fn zfs_create(
        &self,
        name: &str,
        volume_mib: Option<u64>,
        properties: &[(&str, String)],
    ) -> Result<()> {
        match self {
            Backend::Lab(lab) => {
                let mut argv = vec!["create".to_string()];
                if let Some(size) = volume_mib {
                    argv.push("-V".into());
                    argv.push(format!("{size}M"));
                }
                for (key, value) in properties {
                    ensure!(safe_value(value), "refusing unsafe ZFS property value");
                    argv.push("-o".into());
                    argv.push(format!("{key}={value}"));
                }
                argv.push(name.to_string());
                lab.run("zfs", argv).await.map(|_| ())
            }
            Backend::Simulated(world) => {
                world.edit(|world| world.zfs_create(name, volume_mib, properties))
            }
        }
    }

    pub(super) async fn set_policy_property(
        &self,
        dataset: &str,
        key: &str,
        bytes: u64,
    ) -> Result<()> {
        ensure!(
            matches!(key, "quota" | "reservation") && bytes > 0,
            "refusing unlimited/unknown policy property"
        );
        match self {
            Backend::Lab(lab) => lab
                .run(
                    "zfs",
                    vec!["set".into(), format!("{key}={bytes}"), dataset.into()],
                )
                .await
                .map(|_| ()),
            Backend::Simulated(world) => world.edit(|world| {
                let old = world
                    .datasets
                    .get(dataset)
                    .ok_or_else(|| anyhow!("dataset missing"))?
                    .get(key)
                    .cloned();
                let usage = world.used(dataset)
                    + world.datasets[dataset]
                        .get("extra_used")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(0);
                let quota: u64 = world.datasets[dataset]
                    .get("quota")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let reservation: u64 = world.datasets[dataset]
                    .get("reservation")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                ensure!(
                    key != "quota" || (bytes >= usage && bytes >= reservation),
                    "quota below used/reservation"
                );
                ensure!(
                    key != "reservation" || bytes <= quota,
                    "reservation exceeds quota"
                );
                world
                    .datasets
                    .get_mut(dataset)
                    .unwrap()
                    .insert(key.into(), bytes.to_string());
                if world.used(POOL) > world.pool_size_mib * MIB {
                    if let Some(old) = old {
                        world
                            .datasets
                            .get_mut(dataset)
                            .unwrap()
                            .insert(key.into(), old);
                    }
                    bail!("insufficient pool space for reservation");
                }
                Ok(())
            }),
        }
    }

    pub(super) async fn owner_snapshots(&self, dataset: &str) -> Result<Vec<String>> {
        self.read_owner_snapshots(dataset).await.map_err(retryable)
    }

    async fn read_owner_snapshots(&self, dataset: &str) -> Result<Vec<String>> {
        match self {
            Backend::Lab(lab) => Ok(lab
                .run(
                    "zfs",
                    vec![
                        "list".into(),
                        "-H".into(),
                        "-o".into(),
                        "name".into(),
                        "-t".into(),
                        "snapshot,bookmark".into(),
                        "-r".into(),
                        dataset.into(),
                    ],
                )
                .await?
                .lines()
                .filter(|line| !line.is_empty())
                .map(str::to_string)
                .collect()),
            Backend::Simulated(world) => Ok(world
                .load()?
                .datasets
                .keys()
                .filter(|name| {
                    (name.starts_with(&format!("{dataset}@"))
                        || name.starts_with(&format!("{dataset}#")))
                        || (name.starts_with(&format!("{dataset}/")) && name.contains('@'))
                })
                .cloned()
                .collect()),
        }
    }

    pub(super) async fn inspect_empty_owner(&self, dataset: &str, probe: &Path) -> Result<()> {
        match self {
            Backend::Simulated(world) => {
                let world = world.load()?;
                let properties = &world.datasets[dataset];
                ensure!(
                    properties
                        .get("file_count")
                        .is_none_or(|value| value == "0"),
                    "owner filesystem contains files; refusing account deletion"
                );
                ensure!(
                    !properties.contains_key("probe_failure"),
                    "read-only filesystem inspection unavailable; retaining allocation"
                );
                Ok(())
            }
            Backend::Lab(lab) => {
                // A crash can leave an inspection mount. Never guess that an
                // existing path/mount is ours or unmount it speculatively.
                fs::DirBuilder::new().mode(0o700).create(probe).context("fresh private empty-owner inspection path required; preserve any leftover mount for investigation")?;
                let probe_text = probe
                    .to_str()
                    .ok_or_else(|| anyhow!("inspection path must be UTF-8"))?
                    .to_string();
                lab.run(
                    "mount",
                    vec![
                        "-t".into(),
                        "zfs".into(),
                        "-o".into(),
                        "ro,zfsutil".into(),
                        dataset.into(),
                        probe_text.clone(),
                    ],
                )
                .await
                .context(
                    "cannot establish read-only owner filesystem inspection; allocation retained",
                )?;
                let info: Value = serde_json::from_str(
                    &lab.run(
                        "findmnt",
                        vec![
                            "--json".into(),
                            "--target".into(),
                            probe_text.clone(),
                            "--output".into(),
                            "SOURCE,FSTYPE,OPTIONS,TARGET".into(),
                        ],
                    )
                    .await?,
                )?;
                let mounts = info["filesystems"]
                    .as_array()
                    .ok_or_else(|| anyhow!("mount inspection missing"))?;
                ensure!(
                    mounts.len() == 1
                        && mounts[0]["source"] == dataset
                        && mounts[0]["fstype"] == "zfs"
                        && mounts[0]["target"] == probe_text
                        && text(&mounts[0]["options"])
                            .split(',')
                            .any(|option| option == "ro")
                        && !text(&mounts[0]["options"])
                            .split(',')
                            .any(|option| option == "rw"),
                    "owner inspection mount identity/read-only proof failed; preserve for investigation"
                );
                let mut empty = true;
                for entry in fs::read_dir(probe)? {
                    if entry?.file_name() != ".zfs" {
                        empty = false;
                        break;
                    }
                }
                lab.run("umount", vec![probe_text])
                    .await
                    .context("inspection unmount failed; preserve mount and allocation")?;
                fs::remove_dir(probe)?;
                ensure!(
                    empty,
                    "owner filesystem contains files or directories; refusing account deletion"
                );
                Ok(())
            }
        }
    }

    pub(super) async fn remove_owner_storage(&self, storage: &str) -> Result<()> {
        match self {
            Backend::Lab(lab) => lab
                .pvesh("delete", &format!("/storage/{storage}"), &[])
                .await
                .map(|_| ()),
            Backend::Simulated(world) => world.edit(|world| {
                ensure!(
                    world.storages.remove(storage).is_some(),
                    "owner storage absent before effect"
                );
                Ok(())
            }),
        }
    }

    pub(super) async fn remove_empty_owner_dataset(&self, dataset: &str) -> Result<()> {
        match self {
            Backend::Lab(lab) => lab
                .run("zfs", vec!["destroy".into(), dataset.into()])
                .await
                .map(|_| ()),
            Backend::Simulated(world) => world.edit(|world| {
                ensure!(
                    !world
                        .datasets
                        .keys()
                        .any(|name| name.starts_with(&format!("{dataset}/"))
                            || name.starts_with(&format!("{dataset}@"))),
                    "owner has children or snapshots"
                );
                ensure!(
                    world.datasets[dataset]
                        .get("file_count")
                        .is_none_or(|value| value == "0"),
                    "owner filesystem is not empty"
                );
                ensure!(
                    world.datasets.remove(dataset).is_some(),
                    "owner dataset absent before effect"
                );
                Ok(())
            }),
        }
    }

    /// A read. Command and transport failures are retryable; a response that
    /// arrives but cannot be decoded is not.
    pub(super) async fn api_get(&self, path: &str, query: &[(&str, String)]) -> Result<Value> {
        match self {
            Backend::Lab(lab) => serde_json::from_str(
                lab.pvesh("get", path, query)
                    .await
                    .map_err(retryable)?
                    .trim(),
            )
            .with_context(|| format!("decoding {path}")),
            Backend::Simulated(world) => {
                let loaded = world.load().map_err(retryable)?;
                if loaded.api_read_failures > 0 {
                    world.edit(|world| {
                        world.api_read_failures = world.api_read_failures.saturating_sub(1);
                        Ok(())
                    })?;
                    return Err(retryable(anyhow!(
                        "simulated transient API read failure for GET {path}"
                    )));
                }
                loaded.api_get(path, query)
            }
        }
    }

    pub(super) async fn api_set(&self, path: &str, arguments: &[(&str, String)]) -> Result<()> {
        match self {
            Backend::Lab(lab) => lab.pvesh("set", path, arguments).await.map(|_| ()),
            Backend::Simulated(world) => world.edit(|world| world.api_set(path, arguments)),
        }
    }

    pub(super) async fn api_create(&self, path: &str, arguments: &[(&str, String)]) -> Result<()> {
        match self {
            Backend::Lab(lab) => lab.pvesh("create", path, arguments).await.map(|_| ()),
            Backend::Simulated(world) => world.edit(|world| world.api_create(path, arguments)),
        }
    }

    pub(super) async fn api_task(
        &self,
        method: &str,
        path: &str,
        arguments: &[(&str, String)],
    ) -> Result<String> {
        match self {
            Backend::Lab(lab) => {
                parse_task_on(&lab.pvesh(method, path, arguments).await?, self.node())
            }
            Backend::Simulated(world) => {
                world.edit(|world| world.api_task(method, path, arguments))
            }
        }
    }

    /// Like `api_task`, but never kills the foreground `pvesh` before
    /// `minimum` elapses. Use it when the task carries its own Proxmox-side
    /// timeout: killing `pvesh` first turns a clean outcome into an
    /// uncertain one.
    pub(super) async fn api_task_at_least(
        &self,
        method: &str,
        path: &str,
        arguments: &[(&str, String)],
        minimum: Duration,
    ) -> Result<String> {
        match self {
            Backend::Lab(lab) => parse_task_on(
                &lab.pvesh_bounded(method, path, arguments, lab.command_timeout.max(minimum))
                    .await?,
                self.node(),
            ),
            Backend::Simulated(_) => self.api_task(method, path, arguments).await,
        }
    }

    /// Test hook: take a registered simulated effect failure for `step`.
    pub(super) fn effect_fault(&self, step: Step) -> Result<Option<EffectFault>> {
        match self {
            Backend::Lab(_) => Ok(None),
            Backend::Simulated(world) => world.edit(|world| {
                Ok(world
                    .effect_faults
                    .iter()
                    .position(|fault| fault.step == step)
                    .map(|index| world.effect_faults.remove(index)))
            }),
        }
    }

    pub(super) fn trip(&self, step: Step, point: FaultPoint) -> Result<()> {
        match self {
            Backend::Lab(_) => Ok(()),
            Backend::Simulated(world) => {
                let tripped = world.edit(|world| {
                    Ok(
                        match world
                            .faults
                            .iter()
                            .position(|fault| fault.step == step && fault.point == point)
                        {
                            Some(index) => {
                                world.faults.remove(index);
                                true
                            }
                            None => false,
                        },
                    )
                })?;
                if tripped { Err(Crash.into()) } else { Ok(()) }
            }
        }
    }
}
