//! Durable host identity, job plans, step receipts, and journal invariants.

use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Recover,
    Enroll,
    GrowPrepare,
    GrowVolume,
    GrowPartition,
    GrowFilesystem,
    GrowUnlock,
    ShrinkStage,
    ShrinkSwap,
    ShrinkUnlock,
    ShrinkFinish,
    Control,
    Dataset,
    Storage,
    Preflight,
    Vm,
    Volume,
    Image,
    Attach,
    CloudInit,
    Verify,
    Start,
    Shutdown,
    Stop,
    Unprotect,
    Destroy,
    Release,
    PolicyPreflight,
    PolicyFirst,
    PolicySecond,
    PolicyCommit,
    OwnerPreflight,
    OwnerStorage,
    OwnerDataset,
    OwnerRelease,
    RetireVerify,
    RemoveStorage,
    DestroyDataset,
    RetireRelease,
}

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Step::Recover => "recover",
            Step::Enroll => "enroll",
            Step::GrowPrepare => "grow_prepare",
            Step::GrowVolume => "grow_volume",
            Step::GrowPartition => "grow_partition",
            Step::GrowFilesystem => "grow_filesystem",
            Step::GrowUnlock => "grow_unlock",
            Step::ShrinkStage => "shrink_stage",
            Step::ShrinkSwap => "shrink_swap",
            Step::ShrinkUnlock => "shrink_unlock",
            Step::ShrinkFinish => "shrink_finish",
            Step::Control => "control",
            Step::Dataset => "dataset",
            Step::Storage => "storage",
            Step::Preflight => "preflight",
            Step::Vm => "vm",
            Step::Volume => "volume",
            Step::Image => "image",
            Step::Attach => "attach",
            Step::CloudInit => "cloud_init",
            Step::Verify => "verify",
            Step::Start => "start",
            Step::Shutdown => "shutdown",
            Step::Stop => "stop",
            Step::Unprotect => "unprotect",
            Step::Destroy => "destroy",
            Step::Release => "release",
            Step::PolicyPreflight => "policy_preflight",
            Step::PolicyFirst => "policy_first",
            Step::PolicySecond => "policy_second",
            Step::PolicyCommit => "policy_commit",
            Step::OwnerPreflight => "owner_preflight",
            Step::OwnerStorage => "owner_storage",
            Step::OwnerDataset => "owner_dataset",
            Step::OwnerRelease => "owner_release",
            Step::RetireVerify => "retire_verify",
            Step::RemoveStorage => "remove_storage",
            Step::DestroyDataset => "destroy_dataset",
            Step::RetireRelease => "retire_release",
        }
    }

    pub(super) fn persistent(self) -> bool {
        matches!(
            self,
            Step::Control
                | Step::Dataset
                | Step::Storage
                | Step::Vm
                | Step::Volume
                | Step::Image
                | Step::Attach
                | Step::CloudInit
        )
    }

    pub(super) fn runtime(self) -> bool {
        matches!(
            self,
            Step::Start | Step::Shutdown | Step::Stop | Step::Unprotect
        )
    }
}

pub fn plan(kind: JobKind) -> Option<&'static [Step]> {
    match kind {
        JobKind::RecoverOperation => Some(&[Step::Recover]),
        JobKind::EnrollVm => Some(&[Step::Enroll, Step::Verify]),
        JobKind::GrowVm => Some(&[
            Step::GrowPrepare,
            Step::GrowVolume,
            Step::GrowPartition,
            Step::GrowFilesystem,
            Step::GrowUnlock,
        ]),
        JobKind::ShrinkVm => Some(&[Step::ShrinkStage, Step::ShrinkSwap, Step::ShrinkUnlock]),
        JobKind::FinishVmShrink => Some(&[Step::ShrinkFinish]),
        JobKind::EnsureUser => Some(&[Step::Control, Step::Dataset, Step::Storage]),
        JobKind::DeleteUser => Some(&[
            Step::OwnerPreflight,
            Step::OwnerStorage,
            Step::OwnerDataset,
            Step::OwnerRelease,
        ]),
        JobKind::UpdateUserPolicy => Some(&[
            Step::PolicyPreflight,
            Step::PolicyFirst,
            Step::PolicySecond,
            Step::PolicyCommit,
        ]),
        JobKind::Create => Some(&[
            Step::Preflight,
            Step::Vm,
            Step::Volume,
            Step::Attach,
            Step::CloudInit,
            Step::Verify,
        ]),
        JobKind::CreateGuest => Some(&[
            Step::Preflight,
            Step::Vm,
            Step::Volume,
            Step::Image,
            Step::Attach,
            Step::CloudInit,
            Step::Verify,
        ]),
        JobKind::Start => Some(&[Step::Verify, Step::Start]),
        JobKind::Shutdown => Some(&[Step::Verify, Step::Shutdown]),
        JobKind::Stop => Some(&[Step::Verify, Step::Stop]),
        JobKind::Delete => Some(&[
            Step::Verify,
            Step::Stop,
            Step::Unprotect,
            Step::Destroy,
            Step::Release,
        ]),
        JobKind::RetireAllocation => Some(&[
            Step::RetireVerify,
            Step::RemoveStorage,
            Step::DestroyDataset,
            Step::RetireRelease,
        ]),
        JobKind::Migration | JobKind::Inspect => None,
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Planned,
    Intent,
    Verified,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostBinding {
    pub environment: String,
    pub backend: String,
    pub pool_guid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_trial: Option<TrialBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed: Option<ManagedBinding>,
}

impl HostBinding {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_environment(&self.environment) && valid_guid(&self.pool_guid),
            "invalid helper binding"
        );
        ensure!(
            self.managed.is_none() || self.physical_trial.is_none(),
            "mixed managed/trial bindings"
        );
        if let Some(m) = &self.managed {
            m.validate(&self.environment)?;
            ensure!(
                self.backend == "managed" && self.pool_guid == m.pool_guid,
                "managed backend/pool binding differs"
            );
            return Ok(());
        }
        match (&self.physical_trial, self.backend.as_str()) {
            (Some(trial), "physical_trial") => {
                trial.validate(&self.environment)?;
                ensure!(
                    trial.pool_guid == self.pool_guid,
                    "physical trial pool binding mismatch"
                );
            }
            (None, "lab" | "simulated") => {}
            _ => bail!("unsupported helper backend or mismatched physical scope"),
        }
        Ok(())
    }

    pub(super) fn namespace(&self) -> Option<Namespace> {
        self.managed
            .as_ref()
            .map(|m| Namespace::from(&m.scope))
            .or_else(|| {
                self.physical_trial
                    .as_ref()
                    .map(|t| Namespace::from(&t.scope))
            })
    }
    pub(super) fn limits(&self) -> crate::control::protocol::ResourceLimits {
        self.managed
            .as_ref()
            .map(|m| m.scope.limits)
            .or_else(|| self.physical_trial.as_ref().and_then(|t| t.scope.limits))
            .unwrap_or_default()
    }
    pub(super) fn expanded(&self) -> bool {
        self.managed.is_some()
            || self
                .physical_trial
                .as_ref()
                .is_some_and(|t| t.scope.limits.is_some())
    }
    pub(super) fn job_plan(&self, job: &Job) -> Result<&'static [Step]> {
        if self.managed.as_ref().is_some_and(|m| {
            job.vm
                .as_ref()
                .is_some_and(|v| m.adopted(v.vm_id).is_some())
        }) {
            self.validate_job(job)?;
            return plan(job.kind).context("unsupported adopted operation");
        }
        validate_with_limits(
            job,
            self.limits(),
            self.expanded(),
            self.managed.as_ref().map(|m| &m.scope.vm_ids),
        )
    }
    pub fn validate_job(&self, job: &Job) -> Result<()> {
        if let Some(m) = &self.managed {
            return m.validate_job(job);
        }
        ensure!(
            !matches!(job.extension.as_deref(), Some(crate::control::vm_change::JobExtension::Recover(spec))
            if matches!(spec.kind, crate::control::vm_change::RecoveryKind::AcknowledgeFailedStart | crate::control::vm_change::RecoveryKind::AcknowledgeRefusal)),
            "failed-start and refusal acknowledgments require a managed binding"
        );
        ensure!(
            self.physical_trial
                .as_ref()
                .is_none_or(|b| job.disk_shrink.is_none() || b.scope.features.contains("resize")),
            "disk shrink is not qualified for physical-host backends"
        );
        ensure!(
            self.physical_trial
                .as_ref()
                .is_none_or(|b| job.kind != JobKind::Shutdown
                    || b.scope.features.contains("resize")
                    || b.scope.features.contains("migration")),
            "graceful shutdown is currently lab-qualified only"
        );
        if let Some(trial) = &self.physical_trial {
            if let Some(crate::control::vm_change::JobExtension::IncomingMigration(plan)) =
                job.extension.as_deref()
            {
                ensure!(
                    plan.destination.environment == self.environment,
                    "incoming staging environment differs"
                );
            }
            if let Some(extension) = job.extension.as_deref() {
                let feature = match extension {
                    crate::control::vm_change::JobExtension::Grow(_) => "resize",
                    crate::control::vm_change::JobExtension::Enroll(_) => "enrollment",
                    crate::control::vm_change::JobExtension::Recover(_) => "recovery",
                    crate::control::vm_change::JobExtension::IncomingMigration(_) => "migration",
                };
                ensure!(
                    trial.scope.features.contains(feature),
                    "job feature is outside the immutable physical scope"
                );
            }
            ensure!(
                trial
                    .scope
                    .permits(&job.owner.user_id, job.vm.as_ref().map(|vm| vm.vm_id)),
                "helper job escapes explicit physical trial scope"
            );
            ensure!(
                (job.owner.user_id == "trial-admin") == (job.owner.role == Role::Admin),
                "physical trial role differs from owner scope"
            );
        }
        Ok(())
    }
}

pub fn validate_scope(journal: &Journal) -> Result<()> {
    journal.binding.validate()?;
    crate::control::shrink::validate_journal(journal)?;
    crate::control::vm_change::validate_journal(journal)?;
    ensure!(
        matches!(journal.schema, 1..=7)
            && if let Some(scope) = &journal.binding.physical_trial {
                journal.schema
                    >= if scope.scope.features.is_empty() {
                        4
                    } else {
                        6
                    }
            } else {
                journal.schema != 4
            },
        "helper schema/scope binding mismatch"
    );
    if let Some(trial) = &journal.binding.physical_trial {
        for (id, owner) in &journal.owners {
            ensure!(
                id == &owner.user_id && trial.scope.permits(id, None),
                "helper owner history escapes physical trial scope"
            );
        }
        for (id, machine) in &journal.machines {
            ensure!(
                *id == machine.vm_id && trial.scope.permits(&machine.owner, Some(*id)),
                "helper VM history escapes physical trial scope"
            );
        }
        // Only unfinished work still needs to fit the scope. Historical jobs
        // were validated when accepted; re-validating them on every read
        // would let one old record make the whole journal unreadable.
        for job in journal
            .jobs
            .values()
            .filter(|job| !job.status.is_terminal())
        {
            journal.binding.validate_job(&job.job)?;
        }
    }
    if let Some(m) = &journal.binding.managed {
        for adopted in &m.adopted_vms {
            let machine = journal
                .machines
                .get(&adopted.vm.vm_id)
                .context("adopted VM is missing from helper history")?;
            ensure!(
                machine.owner == adopted.vm.owner
                    && machine.profile == profile(&adopted.vm)
                    && machine.pinned_config.as_ref() == Some(&adopted.configuration),
                "adopted helper profile/configuration differs from root binding"
            );
        }
        ensure!(
            journal.schema == 7 && journal.imported_vms == m.imported_vms,
            "managed helper imports/schema differ from root pin"
        );
        for (id, o) in &journal.owners {
            ensure!(
                id == &o.user_id && m.scope.permits(id, None),
                "managed helper owner escapes scope"
            );
        }
        for (id, v) in &journal.machines {
            ensure!(
                v.retirement
                    .as_ref()
                    .is_none_or(|r| m.adopted(*id).is_some()
                        && v.state == MachineState::Deleted
                        && valid_operation_id(&r.operation_id)),
                "allocation retirement recorded for a machine that is not a deleted adoption"
            );
            ensure!(
                *id == v.vm_id
                    && m.permits_vm(&v.owner, *id)
                    && (!journal.imported_vms.iter().any(|r| r.vm.vm_id == *id)
                        || m.adopted(*id).is_some()),
                "managed helper VM escapes scope"
            );
        }
        for r in journal.jobs.values() {
            m.validate_retained_job(&r.job, r.status.is_terminal())?;
        }
        ensure!(
            journal.disk_shrinks.is_empty() && journal.migrations.is_empty(),
            "unqualified managed helper feature history"
        );
    } else {
        ensure!(
            journal.imported_vms.is_empty(),
            "imports require root managed binding"
        );
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StepRecord {
    pub step: Step,
    pub phase: Phase,
    pub boot_id: Option<String>,
    pub upid: Option<String>,
    pub identity: Option<Value>,
    pub witness: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostJob {
    pub sequence: u64,
    pub fingerprint: String,
    pub job: Job,
    pub status: OperationStatus,
    pub step: String,
    pub error: Option<String>,
    pub attempts: u64,
    pub steps: Vec<StepRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
    /// Backoff state while the current step fails retryably.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RetryState>,
    /// Why a blocked job blocked. Absent for jobs blocked by older builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<ErrorClass>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OwnerRecord {
    pub user_id: String,
    pub budget_mib: u64,
    pub operation_id: String,
    pub ready: bool,
    pub identities: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "zero_revision")]
    pub policy_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::control::protocol::ResourcePolicy>,
    #[serde(default, skip_serializing_if = "AccountState::is_active")]
    pub state: AccountState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_operation: Option<String>,
}

fn zero_revision(value: &u64) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub disk_mib: u64,
    pub memory_mib: u64,
    pub min_memory_mib: u64,
    pub cores: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<Box<Guest>>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MachineState {
    Creating,
    Present,
    Deleting,
    Deleted,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct MachineRecord {
    pub vm_id: u16,
    pub owner: String,
    pub profile: Profile,
    pub create_operation: String,
    pub delete_operation: Option<String>,
    pub state: MachineState,
    pub identities: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_config: Option<Value>,
    /// Retirement of a deleted adopted VM's allocation (its dataset and
    /// Proxmox storage entry). Absent until a retirement passes verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement: Option<Retirement>,
}

/// Progress of [`JobKind::RetireAllocation`] for one adopted machine.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    /// The retirement operation that owns the allocation's removal.
    pub operation_id: String,
    /// Both the storage entry and the dataset were verified absent.
    pub retired: bool,
}

impl MachineRecord {
    /// The adopted allocation was removed; its dataset and storage are
    /// expected to be absent.
    pub fn allocation_retired(&self) -> bool {
        self.retirement.as_ref().is_some_and(|r| r.retired)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Journal {
    pub schema: u32,
    pub binding: HostBinding,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imported_vms: Vec<crate::control::protocol::ImportedVm>,
    pub sequence: u64,
    pub control: Option<Value>,
    pub owners: BTreeMap<String, OwnerRecord>,
    pub machines: BTreeMap<u16, MachineRecord>,
    pub jobs: BTreeMap<String, HostJob>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub disk_shrinks: BTreeMap<u16, crate::control::shrink::PendingShrink>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub migrations: BTreeMap<String, crate::control::migration::HostTransferRecord>,
}
