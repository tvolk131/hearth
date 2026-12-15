//! Privileged helper, backend initialization, and scoped resource names.
//!
//! The public types stay under `control::host`. RPC dispatch lives in
//! `transport`, durable admission in `jobs`, and execution ordering in
//! `scheduler`. All effects go through the step protocol or the exclusive
//! migration handler.

use crate::control::JobKind;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use redb::Database;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::Notify,
    time::{Instant, sleep, timeout},
};

mod adoption;
mod backend;
mod config;
mod enrollment;
mod error_policy;
mod grow;
mod jobs;
mod managed;
mod migration;
mod model;
mod observation;
mod owners;
mod recovery;
mod scheduler;
mod shrink;
mod simulated;
mod steps;
mod transport;
mod worker;

pub use backend::{Backend, Facts, LabBackend, parse_task};
#[cfg(test)]
use backend::{allocation_space, parse_task_on};
pub(crate) use config::valid_operation_id;
pub use config::{
    BackendConfig, HostConfig, LabConfig, LabImage, fingerprint, legacy_fingerprint,
    valid_environment, valid_label, valid_upid, validate,
};
use config::{disk_maintenance_timeout, profile, valid_guid, valid_upid_on, validate_with_limits};
pub use model::{
    HostBinding, HostJob, Journal, MachineRecord, MachineState, OwnerRecord, Phase, Profile,
    Retirement, Step, StepRecord, plan, validate_scope,
};
pub use simulated::{EffectFault, Fault, FaultPoint, SimulatedVm, SimulatedWorld, World};
#[cfg(test)]
use transport::helper_exchange_timeout;
use transport::response;
pub use transport::{
    HelperError, HelperErrorCode, HostRequest, HostResponse, OwnedOwnerResources, OwnedResources,
    bind, rpc, serve, serve_until, serve_until_with_controller,
};

use worker::{DEFAULT_GRACE, Worker};

pub use error_policy::{
    ClassifiedError, ErrorClass, RETRY_BUDGET, RETRY_INITIAL_DELAY, RETRY_MAX_DELAY, RetryPolicy,
    RetryState, SHUTDOWN_GRACE, ShuttingDown, ambiguous, class_of, permanent, retryable,
};

use super::{
    managed::{ManagedBinding, ManagedConfig, Namespace},
    physical_trial::{TrialBinding, TrialConfig},
    protocol::{AccountState, Guest, OperationStatus, Role, Vm},
    store::{Job, PolicyChange},
};

pub const NODE: &str = "pve-lab";
pub const POOL: &str = "labpool";
pub const CONTROL_DATASET: &str = "labpool/control";
pub const LAB_ID_FILE: &str = "/etc/pve-dev-lab-id";
pub const MAX_HOST_MESSAGE: usize = 256 * 1024;
pub const SAFETY_FLOOR_MIB: u64 = 512;
pub const MIB: u64 = 1024 * 1024;

const JOURNAL_FILE: &str = "host-journal.redb";
const SENTINEL_FILE: &str = "initialized";
/// Proxmox-side limit for a graceful guest shutdown task.
const GUEST_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(600);
/// Extra time the foreground `pvesh` gets beyond the guest limit, so the task
/// reports its own outcome instead of being killed mid-flight.
const GUEST_SHUTDOWN_MARGIN: Duration = Duration::from_secs(120);
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const MANAGED_DEVICES: [&str; 2] = ["ide2", "scsi0"];
const DEVICE_PREFIXES: [&str; 16] = [
    "ide", "sata", "scsi", "virtio", "efidisk", "tpmstate", "unused", "net", "usb", "hostpci",
    "serial", "parallel", "rng", "virtiofs", "audio", "mp",
];
const FORBIDDEN_KEYS: [&str; 10] = [
    "args",
    "hookscript",
    "cicustom",
    "lock",
    "watchdog",
    "ivshmem",
    "vmstate",
    "parent",
    "template",
    "snaptime",
];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub struct Crash;

impl std::fmt::Display for Crash {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "simulated helper process crash")
    }
}

impl std::error::Error for Crash {}

fn text(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        Value::Bool(value) => {
            if *value {
                "1".into()
            } else {
                "0".into()
            }
        }
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn is_device(key: &str) -> bool {
    DEVICE_PREFIXES.iter().any(|prefix| {
        key.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

fn devices(config: &Value) -> BTreeSet<String> {
    config
        .as_object()
        .map(|map| map.keys().filter(|key| is_device(key)).cloned().collect())
        .unwrap_or_default()
}

fn attachment_bytes(attachment: &str) -> Result<u64> {
    let sizes: Vec<_> = attachment
        .split(',')
        .filter_map(|p| p.strip_prefix("size="))
        .collect();
    ensure!(
        sizes.len() == 1 && sizes[0].len() <= 32,
        "disk attachment must have one bounded size"
    );
    let value = sizes[0];
    let (number, power) = match value.as_bytes().last().copied() {
        Some(b'K') => (&value[..value.len() - 1], 1),
        Some(b'M') => (&value[..value.len() - 1], 2),
        Some(b'G') => (&value[..value.len() - 1], 3),
        Some(b'T') => (&value[..value.len() - 1], 4),
        Some(c) if c.is_ascii_digit() => (value, 0),
        _ => bail!("unsupported attachment size"),
    };
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    ensure!(
        !whole.is_empty()
            && whole.len() <= 20
            && fraction.len() <= 12
            && whole.bytes().all(|c| c.is_ascii_digit())
            && fraction.bytes().all(|c| c.is_ascii_digit()),
        "invalid attachment size number"
    );
    let scale = 10u128.pow(fraction.len() as u32);
    let numerator = whole
        .parse::<u128>()?
        .checked_mul(scale)
        .and_then(|n| {
            n.checked_add(if fraction.is_empty() {
                0
            } else {
                fraction.parse().unwrap_or(u128::MAX)
            })
        })
        .context("attachment size overflow")?;
    let bytes = numerator
        .checked_mul(1024u128.pow(power))
        .context("attachment size overflow")?;
    ensure!(
        bytes % scale == 0,
        "attachment size is not a whole number of bytes"
    );
    u64::try_from(bytes / scale).context("attachment size overflow")
}

fn normalized_pinned_config(config: &Value) -> Result<Value> {
    let map = config
        .as_object()
        .context("pinned VM configuration must be an object")?;
    let mut normalized = serde_json::Map::new();
    for (key, value) in map {
        if matches!(key.as_str(), "digest" | "protection" | "lock") {
            continue;
        }
        let mut value = text(value);
        if matches!(key.as_str(), "scsi0" | "ide2") {
            value = value
                .split(',')
                .filter(|p| !p.starts_with("size="))
                .collect::<Vec<_>>()
                .join(",");
        }
        normalized.insert(key.clone(), Value::String(value));
    }
    Ok(Value::Object(normalized))
}

fn safe_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("..")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/:@._-!".contains(&byte))
}

fn safe_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/:@._-=,".contains(&byte))
}

#[derive(Clone)]
struct Context {
    environment: String,
    operation_id: String,
    kind: JobKind,
    owner: String,
    budget_mib: u64,
    vm: Option<Vm>,
    boot_id: String,
    policy_revision: u64,
    owner_policy: super::protocol::ResourcePolicy,
    policy_change: Option<Box<PolicyChange>>,
    scope: Option<Namespace>,
    managed: Option<ManagedBinding>,
    disk_shrink: Option<Box<super::shrink::ShrinkSpec>>,
    extension: Option<Box<super::vm_change::JobExtension>>,
}

impl Context {
    fn node(&self) -> &str {
        self.scope
            .as_ref()
            .map_or(NODE, |scope| scope.node.as_str())
    }
    fn control_dataset(&self) -> String {
        self.scope
            .as_ref()
            .map_or_else(|| CONTROL_DATASET.into(), Namespace::control_dataset)
    }
    fn vm(&self) -> Result<&Vm> {
        self.vm
            .as_ref()
            .ok_or_else(|| anyhow!("operation has no VM"))
    }
    fn vm_id(&self) -> u16 {
        self.vm.as_ref().map(|vm| vm.vm_id).unwrap_or_default()
    }
    fn control_marker(&self) -> String {
        format!("pve-dev-control:{}", self.environment)
    }
    fn owner_marker(&self) -> String {
        format!("pve-dev-control:{}:{}", self.environment, self.owner)
    }
    fn vm_marker(&self) -> String {
        format!(
            "pve-dev-control:{}:{}:{}",
            self.environment,
            self.owner,
            self.vm_id()
        )
    }
    fn adopted(&self) -> Option<&super::adoption::AdoptedVm> {
        self.managed.as_ref().and_then(|m| m.adopted(self.vm_id()))
    }
    fn dataset(&self) -> String {
        if let Some(a) = self.adopted() {
            return a.dataset.clone();
        }
        format!("{}/{}", self.control_dataset(), self.owner)
    }
    fn storage(&self) -> String {
        if let Some(a) = self.adopted() {
            return a.storage.clone();
        }
        format!(
            "{}{}",
            self.scope
                .as_ref()
                .map_or("ctl-", |scope| scope.storage_prefix.as_str()),
            self.owner
        )
    }
    fn root_name(&self) -> String {
        format!("vm-{}-disk-0", self.vm_id())
    }
    fn cloud_init_name(&self) -> String {
        format!("vm-{}-cloudinit", self.vm_id())
    }
    fn root_volume(&self) -> String {
        format!("{}/{}", self.dataset(), self.root_name())
    }
    fn cloud_init_volume(&self) -> String {
        format!("{}/{}", self.dataset(), self.cloud_init_name())
    }
    fn vm_path(&self) -> String {
        format!("/nodes/{}/qemu/{}", self.node(), self.vm_id())
    }
    fn delete_arguments(&self) -> [(&'static str, String); 2] {
        [
            ("purge", if self.scope.is_some() { "0" } else { "1" }.into()),
            ("destroy-unreferenced-disks", "0".into()),
        ]
    }
    fn expected_config(&self) -> Result<Vec<(&'static str, String)>> {
        let vm = self.vm()?;
        let mut config = vec![
            ("name", vm.name.clone()),
            ("description", self.vm_marker()),
            ("cores", vm.cores.to_string()),
            ("memory", vm.memory_mib.to_string()),
            ("balloon", vm.min_memory_mib.to_string()),
            (
                "cpu",
                self.managed
                    .as_ref()
                    .map_or("qemu64", |m| m.cpu.as_str())
                    .into(),
            ),
            ("kvm", if self.managed.is_some() { "1" } else { "0" }.into()),
            ("scsihw", "virtio-scsi-pci".into()),
            ("cpuunits", "100".into()),
        ];
        if let Some(guest) = &vm.guest {
            config.extend([
                (
                    "net0",
                    if let Some(m) = &self.managed {
                        format!(
                            "virtio=02:{}:{}:{}:{:02X}:{:02X},bridge={}",
                            self.environment[0..2].to_ascii_uppercase(),
                            self.environment[2..4].to_ascii_uppercase(),
                            self.environment[4..6].to_ascii_uppercase(),
                            vm.vm_id >> 8,
                            vm.vm_id & 255,
                            m.guest_network.bridge
                        )
                    } else {
                        format!(
                            "virtio=02:50:00:00:00:{:02X},bridge=vmbr77",
                            vm.vm_id - 9000
                        )
                    },
                ),
                (
                    "ipconfig0",
                    if let Some(m) = &self.managed {
                        m.guest_network.ipconfig(vm.vm_id)?
                    } else {
                        format!("ip={}/24,gw=10.77.0.1", super::guest::address(vm.vm_id)?)
                    },
                ),
                ("citype", "nocloud".into()),
                ("ciupgrade", "0".into()),
                (
                    "nameserver",
                    self.managed
                        .as_ref()
                        .map_or_else(|| "10.77.0.1".into(), |m| m.guest_network.dns.to_string()),
                ),
                (
                    "searchdomain",
                    if self.managed.is_some() {
                        "guest.invalid"
                    } else {
                        "lab.invalid"
                    }
                    .into(),
                ),
                ("sshkeys", super::guest::encode_key(&guest.ssh_public_key)),
                ("serial0", "socket".into()),
                ("vga", "serial0".into()),
            ]);
        }
        Ok(config)
    }

    fn managed_devices(&self) -> BTreeSet<String> {
        let mut devices: BTreeSet<String> = MANAGED_DEVICES
            .iter()
            .map(|device| device.to_string())
            .collect();
        if self.vm.as_ref().is_some_and(|vm| vm.guest.is_some()) {
            devices.extend(["net0".into(), "serial0".into()]);
        }
        devices
    }
}

fn sync_parent(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn prepare_private_dir(path: &Path, mode: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_dir(),
                "{} must be a real directory, not a symlink or file",
                path.display()
            );
            ensure!(
                metadata.mode() & 0o027 == 0,
                "{} must not be group-writable or accessible by others",
                path.display()
            );
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(mode)
                .create(path)
                .with_context(|| format!("creating {}", path.display()))?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
            sync_parent(path)
        }
        Err(error) => Err(error.into()),
    }
}

pub struct Host {
    database: Database,
    state_dir: PathBuf,
    binding: HostBinding,
    backend: Backend,
    task_timeout: Duration,
    poll_interval: Duration,
    notify: Notify,
    // One dispatcher owns all job reservations, including across awaits.
    dispatcher: tokio::sync::Mutex<()>,
    // Shared only by independently reserved lifecycle jobs. All other
    // executors (including migrations and inspection RPCs) take it for writing.
    execution: tokio::sync::RwLock<()>,
    retry: RetryPolicy,
    /// Set once on SIGTERM/SIGINT: no new job or step starts afterward.
    stopping: AtomicBool,
}

async fn check_identity(backend: &Backend, binding: &HostBinding) -> Result<String> {
    binding.validate()?;
    let facts = backend.facts().await?;
    ensure!(
        backend.pool_guid().await? == binding.pool_guid,
        "pool GUID does not match the configured binding; refusing"
    );
    if let Some(m) = &binding.managed {
        ensure!(
            backend.scope() == Some(&Namespace::from(&m.scope)),
            "managed backend namespace differs"
        );
        let root = backend
            .zfs_get(
                &m.scope.root_dataset,
                &[
                    "type",
                    "guid",
                    "quota",
                    "reservation",
                    "org.pve-dev:managed",
                    "mountpoint",
                ],
            )
            .await?;
        m.verify_identity(
            &binding.environment,
            &facts.hostname,
            facts
                .machine_id_sha256
                .as_deref()
                .context("managed machine digest missing")?,
            &binding.pool_guid,
            &root,
        )?;
    } else if let Some(trial) = &binding.physical_trial {
        let scope = &trial.scope;
        ensure!(
            backend.scope() == Some(&Namespace::from(scope)),
            "physical backend scope differs from its immutable binding"
        );
        let root = backend
            .zfs_get(
                &scope.root_dataset,
                &[
                    "type",
                    "guid",
                    "quota",
                    "reservation",
                    "org.pve-dev:trial",
                    "mountpoint",
                ],
            )
            .await?;
        trial.verify_identity(
            &binding.environment,
            &facts.hostname,
            facts
                .machine_id_sha256
                .as_deref()
                .context("physical machine digest missing")?,
            &binding.pool_guid,
            &root,
        )?;
    } else {
        ensure!(
            backend.scope().is_none(),
            "unexpected physical trial backend scope"
        );
        ensure!(
            facts.lab_id == binding.environment,
            "{LAB_ID_FILE} does not match the configured lab environment; refusing non-lab host"
        );
        ensure!(
            facts.hostname == NODE,
            "hostname is not {NODE}; refusing non-lab host"
        );
        let marker = backend.zfs_get(POOL, &["org.pve-dev:lab"]).await?;
        ensure!(
            marker["org.pve-dev:lab"] == binding.environment,
            "{POOL} org.pve-dev:lab marker does not match the environment; refusing"
        );
    }
    ensure!(
        !facts.boot_id.is_empty() && facts.boot_id.len() <= 64,
        "invalid boot identity"
    );
    Ok(facts.boot_id)
}

impl Host {
    pub async fn open(config: HostConfig) -> Result<Self> {
        super::maintenance::ensure_not_quarantined(&config.state_dir)?;
        ensure!(
            valid_environment(&config.environment),
            "environment must be 32 lowercase hexadecimal characters"
        );
        prepare_private_dir(&config.state_dir, 0o700)?;
        let backend = match &config.backend {
            BackendConfig::Managed { binding } => {
                binding.validate(&config.environment)?;
                Backend::Lab(Box::new(LabBackend {
                    command_timeout: config.command_timeout,
                    images: binding.images.iter().map(|i| i.lab_image()).collect(),
                    scope: Some(Namespace::from(&binding.scope)),
                }))
            }
            BackendConfig::Lab { images, .. } => Backend::Lab(Box::new(LabBackend {
                command_timeout: config.command_timeout,
                images: images.clone(),
                scope: None,
            })),
            BackendConfig::PhysicalTrial { binding, images } => {
                binding.validate(&config.environment)?;
                Backend::Lab(Box::new(LabBackend {
                    command_timeout: config.command_timeout,
                    images: images.clone(),
                    scope: Some(Namespace::from(&binding.scope)),
                }))
            }
            BackendConfig::Simulated { world } => {
                Backend::Simulated(SimulatedWorld::new(world.clone()))
            }
        };
        let kind = match &config.backend {
            BackendConfig::Managed { .. } => "managed",
            BackendConfig::Lab { .. } => "lab",
            BackendConfig::Simulated { .. } => "simulated",
            BackendConfig::PhysicalTrial { .. } => "physical_trial",
        };
        let journal_path = config.state_dir.join(JOURNAL_FILE);
        let sentinel = config.state_dir.join(SENTINEL_FILE);
        if journal_path.exists() {
            ensure!(
                sentinel.exists(),
                "helper journal exists without its initialization sentinel; investigate rather than reset"
            );
            if let Backend::Simulated(world) = &backend {
                ensure!(
                    world.exists(),
                    "simulated world is missing for an initialized helper; refusing to recreate it"
                );
            }
            let database = Database::open(&journal_path)
                .context("opening helper journal (is another helper running?)")?;
            let journal = read_journal(&database)?;
            validate_scope(&journal)?;
            ensure!(
                matches!(journal.schema, 1..=7),
                "unsupported helper journal schema"
            );
            ensure!(
                journal.binding.environment == config.environment
                    && journal.binding.backend == kind
                    && journal.binding.physical_trial.as_ref() == config.backend.physical_trial()
                    && journal.binding.managed.as_ref() == config.backend.managed(),
                "helper journal is bound to a different environment or backend; refusing"
            );
            if let BackendConfig::Lab { pool_guid, .. } = &config.backend {
                ensure!(
                    &journal.binding.pool_guid == pool_guid,
                    "helper journal is bound to a different pool GUID; refusing"
                );
            }
            super::persist::verify_journal(&database)?;
            let host = Self {
                state_dir: config.state_dir.clone(),
                database,
                binding: journal.binding,
                backend,
                task_timeout: config.task_timeout,
                poll_interval: config.poll_interval,
                notify: Notify::new(),
                dispatcher: tokio::sync::Mutex::new(()),
                execution: tokio::sync::RwLock::new(()),
                retry: config.retry,
                stopping: AtomicBool::new(false),
            };
            check_identity(&host.backend, &host.binding).await?;
            return Ok(host);
        }
        ensure!(
            !sentinel.exists(),
            "helper journal is missing although this state directory was initialized; refusing to reinitialize"
        );
        ensure!(
            config
                .backend
                .managed()
                .is_none_or(|m| m.adopted_vms.is_empty()),
            "existing-resource adoption requires the explicit paired-state preparation path"
        );
        if let BackendConfig::Simulated { world } = &config.backend
            && !world.exists()
        {
            SimulatedWorld::create(world, &config.environment)?;
        }
        let pool_guid = match &config.backend {
            BackendConfig::Managed { binding } => binding.pool_guid.clone(),
            BackendConfig::Lab { pool_guid, .. } => pool_guid.clone(),
            BackendConfig::Simulated { .. } => backend.pool_guid().await?,
            BackendConfig::PhysicalTrial { binding, .. } => binding.pool_guid.clone(),
        };
        let binding = HostBinding {
            environment: config.environment.clone(),
            backend: kind.into(),
            pool_guid,
            physical_trial: config.backend.physical_trial().cloned(),
            managed: config.backend.managed().cloned(),
        };
        check_identity(&backend, &binding).await?;
        managed::verify_initial_imports(&backend, &binding).await?;
        ensure!(
            !backend
                .zfs_names()
                .await?
                .contains(&backend.control_dataset()),
            "{CONTROL_DATASET} already exists but no helper journal does; refusing to adopt a prior initialization"
        );
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&journal_path)?;
        let database = Database::builder().create_file(file)?;
        let journal = Journal {
            imported_vms: binding
                .managed
                .as_ref()
                .map_or_else(Vec::new, |m| m.imported_vms.clone()),
            schema: if binding.managed.is_some() {
                7
            } else if binding
                .physical_trial
                .as_ref()
                .is_some_and(|b| !b.scope.features.is_empty())
            {
                6
            } else if binding.physical_trial.is_some() {
                4
            } else {
                1
            },
            binding: binding.clone(),
            sequence: 0,
            control: None,
            owners: BTreeMap::new(),
            machines: BTreeMap::new(),
            jobs: BTreeMap::new(),
            disk_shrinks: BTreeMap::new(),
            migrations: BTreeMap::new(),
        };
        write_journal(&database, &journal)?;
        sync_parent(&journal_path)?;
        let mut marker = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&sentinel)?;
        marker.write_all(format!("{}\n", binding.environment).as_bytes())?;
        marker.sync_all()?;
        sync_parent(&sentinel)?;
        Ok(Self {
            state_dir: config.state_dir.clone(),
            database,
            binding,
            backend,
            task_timeout: config.task_timeout,
            poll_interval: config.poll_interval,
            notify: Notify::new(),
            dispatcher: tokio::sync::Mutex::new(()),
            execution: tokio::sync::RwLock::new(()),
            retry: config.retry,
            stopping: AtomicBool::new(false),
        })
    }

    pub fn environment(&self) -> &str {
        &self.binding.environment
    }

    pub fn journal(&self) -> Result<Journal> {
        let journal = read_journal(&self.database)?;
        validate_scope(&journal)?;
        Ok(journal)
    }

    fn change<T>(&self, action: impl FnOnce(&mut Journal) -> Result<T>) -> Result<T> {
        // One durable write transaction; only changed rows are rewritten.
        let (transaction, mut journal) = super::persist::JournalWrite::begin(&self.database)?;
        let result = action(&mut journal)?;
        // `journal()` refuses an out-of-scope journal, so committing one
        // would wedge every later read. Refuse the write instead.
        validate_scope(&journal).context("refusing to commit an invalid helper journal")?;
        transaction.finish(&mut journal)?;
        Ok(result)
    }

    pub async fn check_host(&self) -> Result<String> {
        check_identity(&self.backend, &self.binding).await
    }
}

fn read_journal(database: &Database) -> Result<Journal> {
    super::persist::read_journal(database)
}

fn write_journal(database: &Database, journal: &Journal) -> Result<()> {
    super::persist::write_journal(database, journal)
}

#[cfg(test)]
mod physical_scope_tests {
    use super::*;

    #[test]
    fn reserved_parent_is_not_double_charged_to_global_pool_and_reductions_keep_working() {
        assert_eq!(
            allocation_space(1024 * MIB, Some(8192 * MIB), true).unwrap(),
            8192 * MIB
        );
        assert!(allocation_space(256 * MIB, Some(8192 * MIB), true).is_err());
        assert_eq!(
            allocation_space(256 * MIB, Some(8192 * MIB), false).unwrap(),
            8192 * MIB
        );
        assert_eq!(
            allocation_space(1024 * MIB, None, true).unwrap(),
            1024 * MIB
        );
    }

    fn scope() -> super::super::physical_trial::TrialScope {
        super::super::physical_trial::TrialScope {
            node: "pve2".into(),
            pool: "rpool".into(),
            root_dataset: "rpool/pve-dev-trial-0123456789abcdef0123456789abcdef".into(),
            root_guid: "222".into(),
            machine_id_sha256: "a".repeat(64),
            storage_prefix: "trial-01234567-".into(),
            owners: BTreeSet::from(["trial-admin".into(), "trial-user".into()]),
            vm_ids: BTreeSet::from([9051]),
            capacity_mib: 12288,
            features: Default::default(),
            limits: None,
        }
    }

    fn context(scope: Option<super::super::physical_trial::TrialScope>) -> Context {
        Context {
            environment: "0123456789abcdef0123456789abcdef".into(),
            operation_id: "test".into(),
            kind: JobKind::Create,
            owner: "trial-user".into(),
            budget_mib: 128,
            vm: Some(
                serde_json::from_value(json!({"vm_id":9051,"owner":"trial-user","name":"trial",
                "disk_mib":32,"memory_mib":128,"min_memory_mib":128,"cores":1,"state":"creating"}))
                .unwrap(),
            ),
            boot_id: "test-boot".into(),
            policy_revision: 0,
            owner_policy: super::super::protocol::ResourcePolicy {
                budget_mib: 128,
                min_memory_budget_mib: 256,
                max_memory_budget_mib: 1024,
                max_cores: 8,
                max_vms: 4,
            },
            policy_change: None,
            disk_shrink: None,
            extension: None,
            scope: scope.as_ref().map(Namespace::from),
            managed: None,
        }
    }

    #[test]
    fn physical_paths_and_task_receipts_use_the_exact_pinned_scope() {
        let scope = scope();
        let context = context(Some(scope.clone()));
        assert_eq!(context.vm_path(), "/nodes/pve2/qemu/9051");
        assert_eq!(
            context.dataset(),
            format!("{}/control/trial-user", scope.root_dataset)
        );
        assert_eq!(context.storage(), "trial-01234567-trial-user");
        assert_eq!(
            context.delete_arguments(),
            [
                ("purge", "0".into()),
                ("destroy-unreferenced-disks", "0".into())
            ]
        );
        assert_eq!(
            context.root_volume(),
            format!("{}/control/trial-user/vm-9051-disk-0", scope.root_dataset)
        );
        let backend = Backend::Lab(Box::new(LabBackend {
            command_timeout: Duration::from_secs(1),
            images: vec![],
            scope: Some(Namespace::from(&scope)),
        }));
        assert_eq!(backend.node(), "pve2");
        assert_eq!(backend.pool(), "rpool");
        assert_eq!(backend.control_dataset(), context.control_dataset());
        let receipt = "\"UPID:pve2:00000001:00000001:00000001:qmcreate:9051:root@pam:\"";
        assert!(parse_task_on(receipt, "pve2").is_ok());
        assert!(parse_task_on(receipt, NODE).is_err());
    }

    #[test]
    fn absent_scope_keeps_original_lab_paths_and_task_parser() {
        let context = context(None);
        assert_eq!(context.vm_path(), "/nodes/pve-lab/qemu/9051");
        assert_eq!(context.dataset(), "labpool/control/trial-user");
        assert_eq!(context.storage(), "ctl-trial-user");
        assert_eq!(
            context.delete_arguments(),
            [
                ("purge", "1".into()),
                ("destroy-unreferenced-disks", "0".into())
            ]
        );
        let receipt = "\"UPID:pve-lab:00000001:00000001:00000001:qmcreate:9051:root@pam:\"";
        assert!(parse_task(receipt).is_ok());
    }

    #[test]
    fn disk_maintenance_timeout_scales_from_admitted_size_and_is_bounded() {
        assert_eq!(disk_maintenance_timeout(8192).as_secs(), 3600);
        assert_eq!(disk_maintenance_timeout(750 * 1024).as_secs(), 97800);
        assert_eq!(disk_maintenance_timeout(0).as_secs(), 3600);
        assert_eq!(disk_maintenance_timeout(u64::MAX).as_secs(), 72 * 3600);
    }
}
