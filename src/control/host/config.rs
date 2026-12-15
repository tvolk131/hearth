//! Backend configuration and validation of immutable job payloads.

use super::*;

#[derive(Clone, Debug)]
pub enum BackendConfig {
    Managed {
        binding: Box<ManagedBinding>,
    },
    Lab {
        pool_guid: String,
        images: Vec<LabImage>,
    },
    Simulated {
        world: PathBuf,
    },
    PhysicalTrial {
        binding: Box<TrialBinding>,
        images: Vec<LabImage>,
    },
}

impl BackendConfig {
    pub(super) fn managed(&self) -> Option<&ManagedBinding> {
        match self {
            Self::Managed { binding } => Some(binding),
            _ => None,
        }
    }
    pub(super) fn physical_trial(&self) -> Option<&TrialBinding> {
        match self {
            Self::PhysicalTrial { binding, .. } => Some(binding),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HostConfig {
    pub state_dir: PathBuf,
    pub environment: String,
    pub backend: BackendConfig,
    pub task_timeout: Duration,
    pub poll_interval: Duration,
    pub command_timeout: Duration,
    pub retry: RetryPolicy,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabConfig {
    pub environment: String,
    pub pool_guid: String,
    #[serde(default)]
    pub images: Vec<LabImage>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabImage {
    pub path: PathBuf,
    pub sha256: String,
}

impl HostConfig {
    pub fn managed(state_dir: PathBuf, config_file: &Path) -> Result<Self> {
        let c = ManagedConfig::read(config_file)?;
        Ok(Self {
            state_dir,
            environment: c.environment,
            backend: BackendConfig::Managed {
                binding: Box::new(c.binding),
            },
            task_timeout: Duration::from_secs(900),
            poll_interval: Duration::from_secs(1),
            command_timeout: Duration::from_secs(600),
            retry: RetryPolicy::default(),
        })
    }
    pub fn physical_trial(state_dir: PathBuf, config_file: &Path) -> Result<Self> {
        let config = TrialConfig::read(config_file)?;
        Ok(Self {
            state_dir,
            environment: config.environment.clone(),
            backend: BackendConfig::PhysicalTrial {
                binding: Box::new(config.binding()),
                images: config.images,
            },
            task_timeout: Duration::from_secs(900),
            poll_interval: Duration::from_secs(1),
            command_timeout: Duration::from_secs(600),
            retry: RetryPolicy::default(),
        })
    }
    pub fn lab(state_dir: PathBuf, config_file: &Path) -> Result<Self> {
        let metadata = fs::metadata(config_file)
            .with_context(|| format!("reading lab config {}", config_file.display()))?;
        ensure!(
            metadata.is_file() && metadata.len() <= 4096,
            "lab config must be a small regular file"
        );
        let config: LabConfig =
            serde_json::from_slice(&fs::read(config_file)?).context("invalid lab config JSON")?;
        ensure!(
            valid_environment(&config.environment),
            "lab environment must be 32 lowercase hexadecimal characters"
        );
        ensure!(
            valid_guid(&config.pool_guid),
            "pool_guid must be the decimal ZFS pool GUID"
        );
        ensure!(
            config.images.len() <= 8
                && config
                    .images
                    .iter()
                    .all(
                        |image| crate::control::protocol::valid_image_digest(&image.sha256)
                            && image.path
                                == Path::new(&format!(
                                    "/var/lib/pve-dev-images/{}.qcow2",
                                    image.sha256
                                ))
                    ),
            "invalid content-addressed lab image allowlist"
        );
        ensure!(
            config
                .images
                .iter()
                .map(|image| &image.sha256)
                .collect::<BTreeSet<_>>()
                .len()
                == config.images.len(),
            "duplicate lab image digest"
        );
        Ok(Self {
            state_dir,
            environment: config.environment,
            backend: BackendConfig::Lab {
                pool_guid: config.pool_guid,
                images: config.images,
            },
            task_timeout: Duration::from_secs(900),
            poll_interval: Duration::from_secs(1),
            command_timeout: Duration::from_secs(600),
            retry: RetryPolicy::default(),
        })
    }

    pub fn simulated(state_dir: PathBuf, environment: &str, world: PathBuf) -> Self {
        Self {
            state_dir,
            environment: environment.into(),
            backend: BackendConfig::Simulated { world },
            task_timeout: Duration::from_millis(500),
            poll_interval: Duration::from_millis(5),
            command_timeout: Duration::from_secs(10),
            retry: RetryPolicy::default(),
        }
    }
}

pub fn valid_environment(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) fn valid_guid(value: &str) -> bool {
    !value.is_empty() && value.len() <= 20 && value.bytes().all(|byte| byte.is_ascii_digit())
}

pub fn valid_label(value: &str, max: usize) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max
        && bytes[0].is_ascii_lowercase()
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

pub(crate) fn valid_operation_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

pub fn valid_upid(value: &str) -> bool {
    valid_upid_on(value, NODE)
}

pub(super) fn valid_upid_on(value: &str, node: &str) -> bool {
    value.len() <= 256
        && value.starts_with(&format!("UPID:{node}:"))
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":@._-!".contains(&byte))
}

// A full resize can scan/copy a disk several times. This is derived only
// from an admitted profile; network clients cannot request arbitrary timeouts.
pub(super) fn disk_maintenance_timeout(disk_mib: u64) -> Duration {
    Duration::from_secs(
        disk_mib
            .saturating_mul(8)
            .div_ceil(64)
            .saturating_add(1800)
            .clamp(3600, 72 * 3600),
    )
}

/// Domain tag for [`fingerprint`]. Bump the version when the meaning of a job
/// changes, so a stored fingerprint can never match a differently-read job.
const JOB_FINGERPRINT_DOMAIN: &[u8] = b"hearth-job-v1\n";

/// Identity of a job for request de-duplication and journal integrity.
///
/// Hashes canonical JSON (object keys sorted, via `serde_json::Value`'s
/// ordered map) behind a versioned domain tag, so the result does not depend
/// on struct field order.
pub fn fingerprint(job: &Job) -> Result<String> {
    let canonical = serde_json::to_vec(&serde_json::to_value(job)?)?;
    let mut digest = Sha256::new();
    digest.update(JOB_FINGERPRINT_DOMAIN);
    digest.update(&canonical);
    Ok(format!("{:x}", digest.finalize()))
}

/// The fingerprint written by builds before [`fingerprint`] was versioned:
/// SHA-256 of the job's JSON in struct field order, with no domain tag.
///
/// Deployed managed configs pin settled history (`settled_job_pins`) in this
/// form. Those pins are root-approved and must keep matching, so they are the
/// only place this is still accepted; nothing new is pinned this way.
pub fn legacy_fingerprint(job: &Job) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(job)?)))
}

pub(super) fn profile(vm: &Vm) -> Profile {
    Profile {
        name: vm.name.clone(),
        disk_mib: vm.disk_mib,
        memory_mib: vm.memory_mib,
        min_memory_mib: vm.min_memory_mib,
        cores: vm.cores,
        guest: vm.guest.clone(),
    }
}

pub fn validate(job: &Job) -> Result<&'static [Step]> {
    validate_with_limits(
        job,
        crate::control::protocol::ResourceLimits::default(),
        false,
        None,
    )
}

pub(super) fn validate_with_limits(
    job: &Job,
    limits: crate::control::protocol::ResourceLimits,
    expanded: bool,
    managed_ids: Option<&BTreeSet<u16>>,
) -> Result<&'static [Step]> {
    let incoming = matches!(
        job.extension.as_deref(),
        Some(crate::control::vm_change::JobExtension::IncomingMigration(
            _
        ))
    );
    let expanded = expanded || incoming;
    let steps = plan(job.kind)
        .ok_or_else(|| anyhow!("unsupported helper operation kind {:?}", job.kind))?;
    ensure!(
        job.kind != JobKind::RetireAllocation,
        "storage retirement applies only to a root-adopted managed allocation"
    );
    let owner = &job.owner;
    if let Some(crate::control::vm_change::JobExtension::IncomingMigration(plan)) =
        job.extension.as_deref()
    {
        plan.validate()?;
        let mut expected = plan.vm(crate::control::migration::Role::Destination);
        expected.guest = None;
        ensure!(
            job.kind == JobKind::Create
                && job.operation_id
                    == crate::control::migration_transport::target_create_id(&plan.migration_id)
                && job
                    .vm
                    .as_ref()
                    .is_some_and(|vm| profile(vm) == profile(&expected)
                        && vm.vm_id == expected.vm_id
                        && vm.owner == expected.owner)
                && job.disk_shrink.is_none()
                && job.policy_change.is_none(),
            "incoming staging differs from authorized destination plan"
        );
    } else if job.kind == JobKind::RecoverOperation {
        let Some(crate::control::vm_change::JobExtension::Recover(spec)) = job.extension.as_deref()
        else {
            bail!("recovery specification missing")
        };
        ensure!(
            valid_operation_id(&spec.operation_id)
                && valid_operation_id(&spec.inspection_id)
                && owner.ready
                && job.policy_change.is_none()
                && job.disk_shrink.is_none(),
            "invalid recovery payload"
        );
    } else if job.kind == JobKind::GrowVm {
        let Some(crate::control::vm_change::JobExtension::Grow(spec)) = job.extension.as_deref()
        else {
            bail!("growth specification missing")
        };
        let vm = job.vm.as_ref().context("growth VM missing")?;
        ensure!(
            spec.valid()
                && vm.disk_mib == spec.previous_disk_mib
                && spec.target_disk_mib <= limits.disk_mib
                && vm.state == crate::control::protocol::VmState::Stopped
                && owner.ready
                && job.policy_change.is_none()
                && job.disk_shrink.is_none(),
            "growth requires an exact stopped source profile and admitted target"
        );
    } else if job.kind == JobKind::EnrollVm {
        let Some(crate::control::vm_change::JobExtension::Enroll(spec)) = job.extension.as_deref()
        else {
            bail!("enrollment specification missing")
        };
        ensure!(
            spec.plan.eligible
                && job
                    .vm
                    .as_ref()
                    .is_some_and(|vm| vm.vm_id == spec.plan.vm.vm_id
                        && vm.owner == spec.plan.vm.owner
                        && profile(vm) == profile(&spec.plan.vm))
                && valid_operation_id(&spec.plan.plan_id),
            "enrollment profile differs from reviewed plan"
        );
    } else {
        ensure!(job.extension.is_none(), "unexpected extended job payload");
    }
    if matches!(job.kind, JobKind::ShrinkVm | JobKind::FinishVmShrink) {
        let spec = job
            .disk_shrink
            .as_ref()
            .context("disk shrink specification missing")?;
        let vm = job.vm.as_ref().context("disk shrink VM missing")?;
        ensure!(
            spec.valid() && job.policy_change.is_none() && owner.ready,
            "unsupported shrink profile"
        );
        if job.kind == JobKind::ShrinkVm {
            ensure!(
                spec.preparation_id.is_none()
                    && vm.disk_mib == spec.previous_disk_mib
                    && vm.state == crate::control::protocol::VmState::Stopped,
                "shrink requires the exact stopped source profile"
            );
        } else {
            ensure!(
                spec.preparation_id
                    .as_deref()
                    .is_some_and(valid_operation_id)
                    && vm.disk_mib == spec.target_disk_mib
                    && vm.state == crate::control::protocol::VmState::Stopped,
                "finish requires a prepared stopped target profile"
            );
        }
    } else {
        ensure!(job.disk_shrink.is_none(), "unexpected disk shrink payload");
    }
    ensure!(
        valid_label(&owner.user_id, 24),
        "owner name must be 1..24 lowercase ASCII letters, digits or hyphens"
    );
    ensure!(
        (64..=limits.budget_mib).contains(&owner.budget_mib),
        "owner disk budget must be 64..8192 MiB"
    );
    if job.kind == JobKind::DeleteUser {
        ensure!(
            job.vm.is_none()
                && job.policy_change.is_none()
                && owner.ready
                && owner.state == AccountState::Active
                && owner.role == Role::Member,
            "delete_user requires a frozen active member account without VM payload"
        );
        return Ok(steps);
    }
    ensure!(
        owner.state == AccountState::Active,
        "operation owner is inactive"
    );
    if job.kind == JobKind::UpdateUserPolicy {
        let change = job
            .policy_change
            .as_ref()
            .ok_or_else(|| anyhow!("policy payload missing"))?;
        ensure!(
            job.vm.is_none() && job.owner == change.previous,
            "policy operation owner/payload mismatch"
        );
        ensure!(
            change.previous.ready
                && change.target.ready
                && change.target.policy().valid_with_limits(limits),
            "invalid target policy"
        );
        ensure!(
            change.previous.user_id == change.target.user_id
                && change.previous.role == change.target.role
                && change.previous.policy_revision.checked_add(1)
                    == Some(change.target.policy_revision),
            "invalid policy identity or revision"
        );
        ensure!(
            change.previous.policy() != change.target.policy(),
            "unchanged policy"
        );
        return Ok(steps);
    }
    ensure!(
        job.policy_change.is_none(),
        "unexpected policy payload on VM/ensure operation"
    );
    if job.kind == JobKind::EnsureUser {
        ensure!(job.vm.is_none(), "ensure_user carries no VM");
        return Ok(steps);
    }
    let vm = job
        .vm
        .as_ref()
        .ok_or_else(|| anyhow!("VM operation requires a VM profile"))?;
    ensure!(
        job.kind != JobKind::CreateGuest || vm.guest.is_some(),
        "create_guest requires an immutable guest specification"
    );
    ensure!(
        job.kind != JobKind::Create || vm.guest.is_none(),
        "blank create cannot carry a guest specification"
    );
    if let Some(guest) = &vm.guest {
        guest.validate()?;
    }
    ensure!(
        vm.owner == owner.user_id,
        "VM owner does not match the operation owner"
    );
    ensure!(
        managed_ids.map_or_else(
            || (9001..=9099).contains(&vm.vm_id),
            |ids| ids.contains(&vm.vm_id)
        ),
        "VMID must be within the lab range 9001..9099"
    );
    ensure!(
        valid_label(&vm.name, 48),
        "VM name must be 1..48 lowercase ASCII letters, digits or hyphens"
    );
    ensure!(
        (16..=if vm.guest.is_some() || expanded {
            limits.disk_mib
        } else {
            512
        })
            .contains(&vm.disk_mib),
        "VM disk exceeds its lab profile limit"
    );
    ensure!(
        (128..=if vm.guest.is_some() || expanded {
            limits.memory_mib
        } else {
            512
        })
            .contains(&vm.memory_mib),
        "VM memory exceeds its lab profile limit"
    );
    ensure!(
        vm.min_memory_mib >= 128 && vm.min_memory_mib <= vm.memory_mib,
        "VM minimum memory must be 128 MiB..memory"
    );
    ensure!(
        (1..=if expanded { limits.cores } else { 4 }).contains(&vm.cores),
        "VM cores exceed explicit profile limit"
    );
    Ok(steps)
}
