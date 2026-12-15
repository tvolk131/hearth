mod admission;
mod queries;

use crate::control::JobKind;
use queries::View;
use std::sync::RwLock;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use redb::Database;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::protocol::*;
use super::shrink::{PendingShrink, ShrinkPlan, ShrinkSpec};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Binding {
    pub environment: String,
    pub backend: String,
    pub disk_capacity_mib: u64,
    pub min_memory_capacity_mib: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guest_images: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_trial: Option<super::physical_trial::TrialBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed: Option<super::managed::ManagedBinding>,
}

impl Binding {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.managed.is_none() || self.physical_trial.is_none(),
            "managed and trial bindings cannot be combined"
        );
        if let Some(managed) = &self.managed {
            managed.validate(&self.environment)?;
            ensure!(
                self.backend == "managed"
                    && self.disk_capacity_mib == managed.scope.capacity_mib
                    && self.min_memory_capacity_mib == managed.scope.min_memory_capacity_mib
                    && self.guest_images
                        == managed
                            .images
                            .iter()
                            .map(|i| i.image_sha256.clone())
                            .collect::<Vec<_>>(),
                "controller differs from root managed policy"
            );
            return Ok(());
        }
        match (&self.physical_trial, self.backend.as_str()) {
            (Some(trial), "physical_trial") => {
                trial.validate(&self.environment)?;
                ensure!(
                    self.disk_capacity_mib == trial.scope.capacity_mib,
                    "controller capacity differs from the immutable physical trial cap"
                );
            }
            (None, "lab" | "simulated") => {}
            _ => anyhow::bail!("unsupported backend or mismatched physical trial binding"),
        }
        Ok(())
    }

    pub fn limits(&self) -> ResourceLimits {
        if let Some(m) = &self.managed {
            return m.scope.limits;
        }
        self.physical_trial
            .as_ref()
            .and_then(|b| b.scope.limits)
            .unwrap_or_default()
    }
    pub fn feature(&self, name: &str) -> bool {
        if self.managed.is_some() {
            return name == "recovery";
        }
        self.physical_trial
            .as_ref()
            .is_none_or(|b| b.scope.features.contains(name))
    }

    pub fn attested_by(&self, host: &super::host::HostBinding) -> bool {
        self.environment == host.environment
            && self.backend == host.backend
            && self.physical_trial == host.physical_trial
            && self.managed == host.managed
            && self
                .managed
                .as_ref()
                .is_none_or(|m| m.pool_guid == host.pool_guid)
            && self
                .physical_trial
                .as_ref()
                .is_none_or(|trial| trial.pool_guid == host.pool_guid)
    }
}

pub fn validate_scope(catalog: &Catalog) -> Result<()> {
    catalog.binding.validate()?;
    super::shrink::validate_catalog(catalog)?;
    super::vm_change::validate_catalog(catalog)?;
    ensure!(
        matches!(catalog.schema, 1..=7)
            && if let Some(scope) = &catalog.binding.physical_trial {
                catalog.schema
                    >= if scope.scope.features.is_empty() {
                        4
                    } else {
                        6
                    }
            } else {
                catalog.schema != 4
            },
        "catalog schema/scope binding mismatch"
    );
    if let Some(trial) = &catalog.binding.physical_trial {
        for (id, user) in &catalog.users {
            ensure!(
                id == &user.user_id && trial.scope.permits(id, None),
                "catalog owner escapes physical trial scope"
            );
            ensure!(
                (id == "trial-admin") == (user.role == Role::Admin),
                "physical trial role binding changed"
            );
        }
        for (id, vm) in &catalog.vms {
            ensure!(
                *id == vm.vm_id && trial.scope.permits(&vm.owner, Some(*id)),
                "catalog VM escapes physical trial scope"
            );
        }
        for record in catalog.operations.values() {
            ensure!(
                trial.scope.permits(
                    &record.job.owner.user_id,
                    record.job.vm.as_ref().map(|vm| vm.vm_id)
                ),
                "catalog operation escapes physical trial scope"
            );
        }
    }
    if let Some(m) = &catalog.binding.managed {
        for adopted in &m.adopted_vms {
            let vm = catalog
                .vms
                .get(&adopted.vm.vm_id)
                .context("adopted VM is missing from the catalog")?;
            let mut expected = adopted.vm.clone();
            expected.state = vm.state.clone();
            ensure!(
                *vm == expected,
                "adopted catalog profile differs from root binding"
            );
        }
        ensure!(
            catalog.schema == 7 && catalog.imported_vms == m.imported_vms,
            "managed imported records or schema differ from root pin"
        );
        for (id, u) in &catalog.users {
            ensure!(
                id == &u.user_id
                    && m.scope.permits(id, None)
                    && ((id == &m.admin_user) == (u.role == Role::Admin)),
                "managed catalog owner/role escapes scope"
            );
        }
        for (id, v) in &catalog.vms {
            ensure!(
                *id == v.vm_id
                    && m.permits_vm(&v.owner, *id)
                    && (!catalog.imported_vms.iter().any(|r| r.vm.vm_id == *id)
                        || m.adopted(*id).is_some()),
                "managed catalog VM escapes scope"
            );
        }
        for r in catalog.operations.values() {
            m.validate_retained_job(&r.job, r.public.status.is_terminal())?;
        }
        for id in &catalog.retired_allocations {
            ensure!(
                m.adopted(*id).is_some()
                    && catalog
                        .vms
                        .get(id)
                        .is_some_and(|vm| vm.state == VmState::Deleted),
                "retired allocation does not belong to a deleted adopted VM"
            );
        }
        for (operation_id, pending) in &catalog.pending_retirements {
            let delete = catalog
                .operations
                .get(operation_id)
                .context("pending storage retirement names no operation")?;
            ensure!(
                delete.public.kind == JobKind::Delete
                    && delete.public.vm_id == Some(pending.vm_id)
                    && !delete.public.status.is_terminal()
                    && m.adopted(pending.vm_id)
                        .is_some_and(|row| row.dataset == pending.dataset)
                    && !catalog.retired_allocations.contains(&pending.vm_id),
                "pending storage retirement does not follow an unfinished delete of an unretired adopted VM"
            );
        }
        ensure!(
            catalog.disk_shrinks.is_empty()
                && catalog.disk_growths.is_empty()
                && catalog.enrollments.is_empty()
                && catalog.enrollment_plans.is_empty()
                && catalog.migrations.is_empty(),
            "unqualified managed feature state"
        );
    } else {
        ensure!(
            catalog.imported_vms.is_empty()
                && catalog.retired_allocations.is_empty()
                && catalog.pending_retirements.is_empty(),
            "imported records and storage retirements require managed root binding"
        );
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Device {
    pub user_id: String,
    pub label: String,
    pub revoked: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Job {
    pub operation_id: String,
    pub kind: JobKind,
    pub owner: User,
    pub vm: Option<Vm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_change: Option<Box<PolicyChange>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_shrink: Option<Box<ShrinkSpec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<Box<super::vm_change::JobExtension>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyChange {
    pub previous: User,
    pub target: User,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Record {
    pub public: Operation,
    pub actor: String,
    pub fingerprint: String,
    pub job: Job,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Catalog {
    pub schema: u32,
    pub binding: Binding,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imported_vms: Vec<ImportedVm>,
    pub revision: u64,
    pub users: BTreeMap<String, User>,
    pub devices: BTreeMap<String, Device>,
    pub vms: BTreeMap<u16, Vm>,
    pub operations: BTreeMap<String, Record>,
    pub requests: BTreeMap<String, String>,
    pub audit: Vec<Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub disk_shrinks: BTreeMap<u16, PendingShrink>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub enrollment_plans: BTreeMap<String, super::vm_change::EnrollmentPlan>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub disk_growths: BTreeMap<u16, super::vm_change::PendingGrowth>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub enrollments: BTreeMap<u16, super::vm_change::EnrollmentSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub migrations: BTreeMap<String, super::migration::TransferRecord>,
    /// Deleted adopted VMs whose leftover dataset and storage entry were
    /// verified removed by a retirement operation.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retired_allocations: BTreeSet<u16>,
    /// Storage retirements requested together with an adopted VM's delete,
    /// keyed by the delete's operation ID. An entry is consumed when that
    /// delete is verified, by queuing the retirement, and dropped if the
    /// delete ends any other way.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_retirements: BTreeMap<String, PendingRetirement>,
}

/// The allocation an adopted VM's delete should retire once it is verified.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingRetirement {
    pub vm_id: u16,
    /// The adopted allocation's dataset, as `retire_storage` names it.
    pub dataset: String,
}

pub struct Store {
    database: Database,
    view: RwLock<View>,
}

/// Encoded size budget for one page of a list response, well under
/// `MAX_RESPONSE` so that a page always fits in one reply.
pub const PAGE_BYTES: usize = 1024 * 1024;
/// Page size when a paged request names no limit.
pub const DEFAULT_PAGE: usize = 100;
/// Largest page a client may ask for.
pub const MAX_PAGE: usize = 1000;
/// Most terminal operations a dashboard includes, newest first. Every
/// non-terminal operation is always included; older history is paged with
/// `ListOperations`.
pub const DASHBOARD_TERMINAL_OPERATIONS: usize = 200;

fn page_limit(limit: Option<u32>) -> Result<usize, ApiError> {
    match limit {
        None => Ok(DEFAULT_PAGE),
        Some(limit) if (1..=MAX_PAGE as u32).contains(&limit) => Ok(limit as usize),
        Some(_) => Err(failure("invalid", "page limit must be between 1 and 1000")),
    }
}

fn encoded_len(value: &impl Serialize) -> usize {
    serde_json::to_vec(value).map_or(0, |bytes| bytes.len())
}

pub fn failure(code: &str, message: &str) -> ApiError {
    ApiError {
        code: code.into(),
        message: message.into(),
    }
}

fn internal(error: impl std::fmt::Display) -> ApiError {
    eprintln!("controller storage error: {error}");
    failure("internal", "controller storage unavailable")
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn digest(value: &impl Serialize) -> String {
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(value).expect("serializable control value"))
    )
}

pub fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub fn disk_charge(vm: &Vm) -> u64 {
    vm.disk_mib + 4 + 8.max(vm.disk_mib.div_ceil(20))
}

fn uses_namespace_budget(catalog: &Catalog, vm: &Vm) -> bool {
    catalog
        .binding
        .managed
        .as_ref()
        .is_none_or(|m| m.adopted(vm.vm_id).is_none())
}

fn budget(catalog: &Catalog, user: &User) -> Budget {
    let machines: Vec<_> = catalog
        .vms
        .values()
        .filter(|vm| {
            vm.owner == user.user_id
                && vm.state != VmState::Deleted
                && uses_namespace_budget(catalog, vm)
        })
        .collect();
    let allocated_mib = machines.iter().map(|vm| disk_charge(vm)).sum::<u64>()
        + catalog
            .disk_growths
            .values()
            .filter(|g| g.owner == user.user_id)
            .map(|g| {
                let vm = &catalog.vms[&g.vm_id];
                let mut target = vm.clone();
                target.disk_mib = g.spec.target_disk_mib;
                disk_charge(&target).saturating_sub(disk_charge(vm))
            })
            .sum::<u64>();
    Budget {
        budget_mib: user.budget_mib,
        allocated_mib,
        remaining_mib: user.budget_mib.saturating_sub(allocated_mib),
        min_memory_allocated_mib: machines.iter().map(|vm| vm.min_memory_mib).sum(),
        memory_allocated_mib: machines.iter().map(|vm| vm.memory_mib).sum(),
        cores_allocated: machines.iter().map(|vm| u64::from(vm.cores)).sum(),
    }
}

fn owner_busy(catalog: &Catalog, owner: &str) -> bool {
    if catalog.migrations.values().any(|r| {
        !r.phase.terminal()
            && if r.role == super::migration::Role::Source {
                r.plan.source_owner == owner
            } else {
                r.plan.target_owner == owner
            }
    }) {
        return true;
    }
    catalog
        .operations
        .values()
        .any(|r| r.public.owner == owner && !r.public.status.is_terminal())
}

fn policy_busy(catalog: &Catalog, owner: &str) -> bool {
    if catalog.migrations.values().any(|r| {
        !r.phase.terminal()
            && if r.role == super::migration::Role::Source {
                r.plan.source_owner == owner
            } else {
                r.plan.target_owner == owner
            }
    }) {
        return true;
    }
    catalog.disk_growths.values().any(|s| s.owner == owner)
        || catalog.disk_shrinks.values().any(|s| s.owner == owner)
        || catalog.operations.values().any(|r| {
            r.public.owner == owner
                && r.job.policy_change.is_some()
                && !r.public.status.is_terminal()
        })
}

fn committed_capacity(catalog: &Catalog) -> (u64, u64) {
    catalog
        .users
        .values()
        .filter(|user| user.state != AccountState::Deleted)
        .map(|user| {
            let mut disk = user.budget_mib;
            let mut memory = user.min_memory_budget_mib;
            for record in catalog
                .operations
                .values()
                .filter(|r| r.public.owner == user.user_id && !r.public.status.is_terminal())
            {
                if let Some(change) = &record.job.policy_change {
                    disk = disk
                        .max(change.previous.budget_mib)
                        .max(change.target.budget_mib);
                    memory = memory
                        .max(change.previous.min_memory_budget_mib)
                        .max(change.target.min_memory_budget_mib);
                }
            }
            (disk, memory)
        })
        .fold(
            (
                catalog
                    .disk_shrinks
                    .values()
                    .map(|s| s.spec.workspace_mib())
                    .sum(),
                0,
            ),
            |(d, m), (next_d, next_m)| (d + next_d, m + next_m),
        )
}

fn authenticate(catalog: &Catalog, peer: &str) -> Result<User, ApiError> {
    let device = catalog
        .devices
        .get(peer)
        .filter(|device| !device.revoked)
        .ok_or_else(|| failure("forbidden", "device is not enrolled or has been revoked"))?;
    catalog
        .users
        .get(&device.user_id)
        .filter(|user| user.state == AccountState::Active)
        .cloned()
        .ok_or_else(|| failure("forbidden", "account unavailable"))
}

fn admin(user: &User) -> Result<(), ApiError> {
    if user.role != Role::Admin {
        return Err(failure("forbidden", "administrator permission required"));
    }
    Ok(())
}

fn visible(user: &User, owner: &str) -> bool {
    user.role == Role::Admin || user.user_id == owner
}

fn growth_plan(
    catalog: &Catalog,
    actor: &User,
    vm_id: u16,
    target_disk_mib: u64,
    root_partition_uuid: Option<String>,
) -> Result<super::vm_change::GrowthPlan, ApiError> {
    admin(actor)?;
    if !catalog.binding.feature("resize") {
        return Err(failure("forbidden", "scope does not authorize disk growth"));
    }
    let vm = catalog
        .vms
        .get(&vm_id)
        .ok_or_else(|| failure("invalid", "VM not found"))?;
    let owner = &catalog.users[&vm.owner];
    if vm.state != VmState::Stopped
        || !owner.ready
        || owner.state != AccountState::Active
        || owner_busy(catalog, &vm.owner)
        || policy_busy(catalog, &vm.owner)
    {
        return Err(failure(
            "conflict",
            "growth requires a stopped VM and a settled owner",
        ));
    }
    let spec = super::vm_change::GrowthSpec {
        previous_disk_mib: vm.disk_mib,
        target_disk_mib,
        root_partition_uuid: root_partition_uuid.clone(),
    };
    if !spec.valid() || target_disk_mib > catalog.binding.limits().disk_mib {
        return Err(failure(
            "invalid",
            "target must grow the root within the explicit scope limits",
        ));
    }
    let mut target = vm.clone();
    target.disk_mib = target_disk_mib;
    let additional_charge_mib = disk_charge(&target) - disk_charge(vm);
    if budget(catalog, owner).remaining_mib < additional_charge_mib {
        return Err(failure(
            "conflict",
            "owner budget cannot cover the larger disk and backing overhead",
        ));
    }
    Ok(super::vm_change::GrowthPlan {
        vm_id,
        expected_disk_mib: vm.disk_mib,
        target_disk_mib,
        additional_charge_mib,
        requires_stopped_vm: true,
        filesystem_checked_during_preparation: true,
    })
}

fn shrink_plan(
    catalog: &Catalog,
    actor: &User,
    vm_id: u16,
    target_disk_mib: u64,
    root_partition_uuid: Option<String>,
) -> Result<ShrinkPlan, ApiError> {
    admin(actor)?;
    if !catalog.binding.feature("resize") {
        return Err(failure(
            "forbidden",
            "disk shrink is restricted to controller-created disposable lab guests",
        ));
    }
    let vm = catalog
        .vms
        .get(&vm_id)
        .ok_or_else(|| failure("invalid", "VM not found"))?;
    let owner = &catalog.users[&vm.owner];
    if vm.state != VmState::Stopped
        || !owner.ready
        || owner.state != AccountState::Active
        || owner_busy(catalog, &vm.owner)
        || policy_busy(catalog, &vm.owner)
    {
        return Err(failure(
            "conflict",
            "shrink requires a stopped image guest and a settled owner without retained shrink recovery",
        ));
    }
    let spec = ShrinkSpec {
        previous_disk_mib: vm.disk_mib,
        target_disk_mib,
        preparation_id: None,
        root_partition_uuid,
    };
    if !spec.valid() || spec.previous_disk_mib > catalog.binding.limits().disk_mib {
        return Err(failure(
            "invalid",
            "target must be at least 2048 MiB and smaller than the current lab disk",
        ));
    }
    if committed_capacity(catalog).0 + spec.workspace_mib() > catalog.binding.disk_capacity_mib {
        return Err(failure(
            "conflict",
            "host admission budget cannot cover the retained source and full shrink workspace",
        ));
    }
    Ok(ShrinkPlan {
        vm_id,
        expected_disk_mib: vm.disk_mib,
        target_disk_mib,
        workspace_mib: spec.workspace_mib(),
        requires_stopped_vm: true,
        recovery_copy_retained: true,
        filesystem_checked_during_preparation: true,
    })
}

fn retry(
    catalog: &Catalog,
    actor: &User,
    request_id: &str,
    fingerprint: &str,
) -> Result<Option<Value>, ApiError> {
    if request_id.is_empty()
        || request_id.len() > 96
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return Err(failure(
            "invalid",
            "request_id must be 1..96 ASCII letters, digits, hyphens or underscores",
        ));
    }
    if let Some(operation_id) = catalog
        .requests
        .get(&format!("{}/{request_id}", actor.user_id))
    {
        // Request IDs outlive the operations they created: retention prunes
        // old terminal operations but keeps this mapping, so a reused ID can
        // never mint the same operation ID again (the helper deduplicates by
        // operation ID). Without the record the payload cannot be compared,
        // so any reuse is refused.
        let Some(record) = catalog.operations.get(operation_id) else {
            return Err(failure(
                "conflict",
                "request_id belongs to an operation that has been archived; use a new request_id",
            ));
        };
        if record.fingerprint != fingerprint {
            return Err(failure(
                "conflict",
                "request_id already belongs to a different request",
            ));
        }
        return Ok(Some(json!(record.public)));
    }
    Ok(None)
}

fn queue(
    catalog: &mut Catalog,
    actor: &User,
    request_id: &str,
    fingerprint: &str,
    kind: JobKind,
    owner: User,
    vm: Option<Vm>,
) -> Value {
    let operation_id = digest(&(actor.user_id.as_str(), request_id));
    let public = Operation {
        operation_id: operation_id.clone(),
        owner: owner.user_id.clone(),
        request_id: request_id.into(),
        kind,
        vm_id: vm.as_ref().map(|vm| vm.vm_id),
        status: OperationStatus::Queued,
        step: "intent_committed".into(),
        error: None,
        created_at: now(),
        progress: Some(OperationProgress {
            started_at: None,
            updated_at: now(),
            finished_at: None,
            completed_steps: 0,
            total_steps: super::host::plan(kind).map_or(0, |steps| steps.len() as u32),
            detail: Some("Waiting for helper admission".into()),
        }),
    };
    let job = Job {
        operation_id: operation_id.clone(),
        kind,
        owner,
        vm,
        policy_change: None,
        disk_shrink: None,
        extension: None,
    };
    catalog.operations.insert(
        operation_id.clone(),
        Record {
            public: public.clone(),
            actor: actor.user_id.clone(),
            fingerprint: fingerprint.into(),
            job,
        },
    );
    catalog.requests.insert(
        format!("{}/{request_id}", actor.user_id),
        operation_id.clone(),
    );
    catalog.audit.push(json!({"at":now(),"actor":actor.user_id,"event":"intent_committed","operation_id":operation_id}));
    json!(public)
}

/// Queue the retirement of adopted VM `vm_id`'s allocation `dataset`. This is
/// `retire_storage` after its administrator, retry and confirmation checks,
/// shared with the retirement that follows a verified delete.
fn accept_retirement(
    catalog: &mut Catalog,
    actor: &User,
    request_id: &str,
    fingerprint: &str,
    vm_id: u16,
    dataset: &str,
) -> Result<Value, ApiError> {
    let row = catalog
        .binding
        .managed
        .as_ref()
        .and_then(|m| m.adopted(vm_id))
        .ok_or_else(|| {
            failure(
                "forbidden",
                "storage retirement applies only to an adopted VM's allocation",
            )
        })?;
    if row.dataset != dataset {
        return Err(failure(
            "invalid",
            "dataset does not match the adopted VM's allocation",
        ));
    }
    let vm = catalog
        .vms
        .get(&vm_id)
        .cloned()
        .ok_or_else(|| failure("internal", "adopted VM missing"))?;
    if catalog.retired_allocations.contains(&vm_id) {
        return Err(failure("conflict", "allocation was already retired"));
    }
    if vm.state != VmState::Deleted {
        return Err(failure(
            "conflict",
            "delete the adopted VM before retiring its storage",
        ));
    }
    if catalog
        .operations
        .values()
        .any(|record| record.public.vm_id == Some(vm_id) && !record.public.status.is_terminal())
    {
        return Err(failure("conflict", "VM has unfinished or blocked work"));
    }
    let owner = catalog
        .users
        .get(&vm.owner)
        .filter(|u| u.state == AccountState::Active && u.ready)
        .cloned()
        .ok_or_else(|| failure("conflict", "owner is inactive or being deleted"))?;
    if policy_busy(catalog, &vm.owner) {
        return Err(failure(
            "conflict",
            "owner policy change is pending or blocked",
        ));
    }
    Ok(queue(
        catalog,
        actor,
        request_id,
        fingerprint,
        JobKind::RetireAllocation,
        owner,
        Some(vm),
    ))
}

/// Check a `retire_storage` flag on a VM action and name the allocation it
/// would retire. Nothing is queued when this refuses.
fn retirement_with_delete(
    catalog: &Catalog,
    actor: &User,
    kind: &VmAction,
    vm_id: u16,
) -> Result<PendingRetirement, ApiError> {
    if !matches!(kind, VmAction::Delete) {
        return Err(failure("invalid", "retire_storage applies only to delete"));
    }
    admin(actor)?;
    let row = catalog
        .binding
        .managed
        .as_ref()
        .and_then(|m| m.adopted(vm_id))
        .ok_or_else(|| {
            failure(
                "forbidden",
                "retire_storage applies only to an adopted VM's allocation",
            )
        })?;
    if catalog.retired_allocations.contains(&vm_id) {
        return Err(failure("conflict", "allocation was already retired"));
    }
    Ok(PendingRetirement {
        vm_id,
        dataset: row.dataset.clone(),
    })
}

/// The request ID of the retirement that follows verified delete
/// `delete_id`. Operation IDs are 64 hex digits, so this is a valid request
/// ID, and one delete can only ever name one retirement.
pub fn retirement_request_id(delete_id: &str) -> String {
    format!("retire-after-{delete_id}")
}

/// Queue the retirement a verified delete carried, exactly as the delete's
/// requester sending `retire_storage` would. A refusal leaves the delete
/// verified and the allocation for a manual retirement; both outcomes are
/// audited.
fn queue_retirement_after_delete(
    catalog: &mut Catalog,
    delete_id: &str,
    pending: PendingRetirement,
) {
    let request_id = retirement_request_id(delete_id);
    let requester = catalog
        .operations
        .get(delete_id)
        .map(|record| record.actor.clone())
        .unwrap_or_default();
    let outcome = (|| {
        let actor = catalog
            .users
            .get(&requester)
            .filter(|user| user.state == AccountState::Active)
            .cloned()
            .ok_or_else(|| failure("conflict", "the delete's requester is no longer active"))?;
        admin(&actor)?;
        let fingerprint = digest(&Request::RetireStorage {
            request_id: request_id.clone(),
            vm_id: pending.vm_id,
            dataset: pending.dataset.clone(),
            confirm_retire_storage: true,
        });
        if let Some(existing) = retry(catalog, &actor, &request_id, &fingerprint)? {
            return Ok(existing);
        }
        let accepted = accept_retirement(
            catalog,
            &actor,
            &request_id,
            &fingerprint,
            pending.vm_id,
            &pending.dataset,
        )?;
        // The delete's verification must commit whatever happens here, and
        // the catalog is revalidated before it does. Withdraw a follow-on the
        // root binding would not retain rather than refuse the delete.
        let id = accepted["operation_id"].as_str().unwrap_or_default();
        let retained = match (&catalog.binding.managed, catalog.operations.get(id)) {
            (Some(m), Some(record)) => m.validate_retained_job(&record.job, false),
            _ => Err(anyhow::anyhow!("queued retirement is missing")),
        };
        if let Err(error) = retained {
            catalog.operations.remove(id);
            catalog
                .requests
                .remove(&format!("{}/{request_id}", actor.user_id));
            if catalog
                .audit
                .last()
                .is_some_and(|entry| entry["operation_id"] == id)
            {
                catalog.audit.pop();
            }
            return Err(failure(
                "internal",
                &format!("retirement job is outside the root binding: {error:#}"),
            ));
        }
        Ok(accepted)
    })();
    match outcome {
        Ok(accepted) => catalog.audit.push(json!({
            "at": now(),
            "actor": requester,
            "event": "storage_retirement_queued_after_delete",
            "delete_operation_id": delete_id,
            "operation_id": accepted["operation_id"],
            "request_id": request_id,
            "vm_id": pending.vm_id,
            "dataset": pending.dataset,
        })),
        Err(refused) => catalog.audit.push(json!({
            "at": now(),
            "actor": requester,
            "event": "storage_retirement_not_queued_after_delete",
            "delete_operation_id": delete_id,
            "vm_id": pending.vm_id,
            "dataset": pending.dataset,
            "reason": format!("{}: {}", refused.code, refused.message),
        })),
    }
}

/// Drop the storage retirements whose delete ended other than verified
/// (cancelled, failed, or gone). A blocked delete keeps its entry until it is
/// resolved.
pub(super) fn drop_unfollowed_retirements(catalog: &mut Catalog) {
    let ended: Vec<_> = catalog
        .pending_retirements
        .keys()
        .filter(|id| {
            catalog
                .operations
                .get(*id)
                .is_none_or(|record| record.public.status.is_terminal())
        })
        .cloned()
        .collect();
    for delete_id in ended {
        let pending = catalog
            .pending_retirements
            .remove(&delete_id)
            .expect("listed pending retirement");
        let status = catalog
            .operations
            .get(&delete_id)
            .map(|record| record.public.status.clone());
        catalog.audit.push(json!({
            "at": now(),
            "event": "storage_retirement_dropped_with_delete",
            "delete_operation_id": delete_id,
            "vm_id": pending.vm_id,
            "dataset": pending.dataset,
            "delete_status": status,
        }));
    }
}

impl Store {
    pub fn create(path: &Path, binding: Binding, admin_peer: &str) -> Result<Self> {
        ensure!(
            !path.exists(),
            "refusing to overwrite an existing controller database"
        );
        let admin_peer = admin_peer
            .parse::<iroh::EndpointId>()
            .context("invalid administrator endpoint identity")?
            .to_string();
        binding.validate()?;
        ensure!(
            binding
                .managed
                .as_ref()
                .is_none_or(|m| m.adopted_vms.is_empty()),
            "existing-resource adoption requires the explicit paired-state preparation path"
        );
        let capacity_ceiling = binding
            .physical_trial
            .as_ref()
            .filter(|trial| !trial.scope.features.is_empty())
            .map_or_else(
                || {
                    binding
                        .managed
                        .as_ref()
                        .map_or(16384, |m| m.scope.capacity_mib)
                },
                |trial| trial.scope.capacity_mib,
            );
        ensure!(
            (128..=capacity_ceiling).contains(&binding.disk_capacity_mib),
            "controller capacity exceeds its validated backend scope"
        );
        ensure!(
            binding.min_memory_capacity_mib >= 256
                && binding.min_memory_capacity_mib
                    <= binding
                        .managed
                        .as_ref()
                        .map_or(binding.limits().memory_mib, |m| m.scope.memory_capacity_mib),
            "invalid lab minimum-memory capacity"
        );
        ensure!(
            binding.guest_images.len() <= 8
                && binding
                    .guest_images
                    .iter()
                    .all(|image| super::protocol::valid_image_digest(image)),
            "invalid lab image allowlist"
        );
        ensure!(
            binding
                .guest_images
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == binding.guest_images.len(),
            "duplicate image digests in lab allowlist"
        );
        let administrator = User {
            user_id: if let Some(m) = &binding.managed {
                m.admin_user.as_str()
            } else if binding.physical_trial.is_some() {
                "trial-admin"
            } else {
                "erin"
            }
            .into(),
            role: Role::Admin,
            budget_mib: 128.min(binding.limits().budget_mib),
            min_memory_budget_mib: 256.min(binding.limits().min_memory_mib),
            max_memory_budget_mib: 1024.min(binding.limits().memory_mib),
            max_cores: 8.min(binding.limits().cores),
            max_vms: 4,
            ready: false,
            policy_revision: 0,
            state: AccountState::Active,
        };
        let mut administrator = administrator;
        if let Some(m) = &binding.managed {
            let p = &m.admin_policy;
            administrator.budget_mib = p.budget_mib;
            administrator.min_memory_budget_mib = p.min_memory_budget_mib;
            administrator.max_memory_budget_mib = p.max_memory_budget_mib;
            administrator.max_cores = p.max_cores;
            administrator.max_vms = p.max_vms;
        }
        let mut catalog = Catalog {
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
            binding,
            revision: 0,
            users: BTreeMap::new(),
            devices: BTreeMap::new(),
            vms: BTreeMap::new(),
            operations: BTreeMap::new(),
            requests: BTreeMap::new(),
            audit: Vec::new(),
            disk_shrinks: BTreeMap::new(),
            enrollment_plans: BTreeMap::new(),
            disk_growths: BTreeMap::new(),
            enrollments: BTreeMap::new(),
            migrations: BTreeMap::new(),
            retired_allocations: BTreeSet::new(),
            pending_retirements: BTreeMap::new(),
        };
        catalog
            .users
            .insert(administrator.user_id.clone(), administrator.clone());
        catalog.devices.insert(
            admin_peer,
            Device {
                user_id: administrator.user_id.clone(),
                label: "bootstrap administrator".into(),
                revoked: false,
            },
        );
        queue(
            &mut catalog,
            &administrator,
            "bootstrap",
            "bootstrap",
            JobKind::EnsureUser,
            administrator.clone(),
            None,
        );
        let database = Database::create(path)?;
        super::persist::write_new_catalog(&database, &catalog)?;
        let store = Self {
            database,
            view: RwLock::new(View::new(catalog)),
        };
        std::fs::File::open(path.parent().context("database has no parent")?)?.sync_all()?;
        Ok(store)
    }

    /// Opens an existing catalog. A database in retired format 1, in a newer
    /// format, or with fields this build would drop, is refused.
    pub fn open(path: &Path, binding: &Binding) -> Result<Self> {
        binding.validate()?;
        let database = Database::open(path)?;
        let catalog = super::persist::read_catalog(&database, false)?;
        validate_scope(&catalog)?;
        ensure!(
            matches!(catalog.schema, 1..=7) && &catalog.binding == binding,
            "database environment identity or policy changed; investigate rather than reset"
        );
        super::persist::verify_catalog(&database)?;
        Ok(Self {
            database,
            view: RwLock::new(View::new(catalog)),
        })
    }

    /// The catalog without its append-only audit log; see [`Self::audit_page`].
    pub fn read(&self) -> Result<Catalog> {
        super::persist::read_catalog(&self.database, false)
    }

    /// The catalog including every retained audit entry.
    pub fn read_with_audit(&self) -> Result<Catalog> {
        super::persist::read_catalog(&self.database, true)
    }

    /// Retained audit entries in sequence order, after the `after` cursor.
    pub fn audit_page(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<super::persist::AuditRows> {
        super::persist::audit_page(&self.database, after, limit, PAGE_BYTES)
    }

    /// Runs `action` against the current catalog inside one serialized,
    /// durable write transaction. Only rows that changed are rewritten, and
    /// nothing is committed (or the revision bumped) when nothing changed.
    /// `catalog.audit` starts empty here: entries pushed onto it are appended
    /// to the retained audit log.
    pub fn change<T>(
        &self,
        action: impl FnOnce(&mut Catalog) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let started = std::time::Instant::now();
        let (transaction, mut catalog) =
            super::persist::CatalogWrite::begin(&self.database).map_err(internal)?;
        let begun = started.elapsed();
        validate_scope(&catalog).map_err(internal)?;
        let result = action(&mut catalog)?;
        validate_scope(&catalog).map_err(internal)?;
        let applied = started.elapsed();
        // Serialize publication with the durable commit. Readers either see
        // the previous state or the complete new one, including revocations.
        let mut view = self.view.write().map_err(internal)?;
        if transaction.finish(&mut catalog).map_err(internal)? {
            *view = View::new(catalog);
        }
        drop(view);
        let total = started.elapsed();
        // Every change runs synchronously on the caller's thread; a slow one
        // stalls whatever async task called it.
        if total >= std::time::Duration::from_secs(1) {
            eprintln!(
                "slow catalog write: {} ms total ({} ms to begin and load, {} ms to apply, {} ms to commit)",
                total.as_millis(),
                begun.as_millis(),
                (applied - begun).as_millis(),
                (total - applied).as_millis()
            );
        }
        Ok(result)
    }

    pub fn remember_enrollment_plan(
        &self,
        peer: &str,
        plan: super::vm_change::EnrollmentPlan,
    ) -> Result<(), ApiError> {
        self.change(|catalog| {
            let actor = authenticate(catalog, peer)?;
            admin(&actor)?;
            if !catalog.binding.feature("enrollment") {
                return Err(failure("forbidden", "scope does not authorize enrollment"));
            }
            if !catalog.users.contains_key(&plan.vm.owner)
                || !super::host::valid_operation_id(&plan.plan_id)
            {
                return Err(failure("invalid", "invalid helper enrollment plan"));
            }
            catalog.enrollment_plans.insert(plan.plan_id.clone(), plan);
            Ok(())
        })
    }

    pub fn queue_reviewed_recovery(
        &self,
        peer: &str,
        request_id: &str,
        operation_id: &str,
        inspection_id: &str,
        kind: super::vm_change::RecoveryKind,
        confirm: bool,
    ) -> Result<Value, ApiError> {
        self.change(|catalog| {
            let actor=authenticate(catalog,peer)?;admin(&actor)?;
            let fingerprint=digest(&("recover_operation",operation_id,inspection_id,&kind,confirm));
            if let Some(result)=retry(catalog,&actor,request_id,&fingerprint)? {return Ok(result);}
            if !confirm || !catalog.binding.feature("recovery") || !super::host::valid_operation_id(inspection_id) {return Err(failure("invalid","an exact reviewed inspection and explicit recovery acknowledgment are required"));}
            let original=catalog.operations.get(operation_id).ok_or_else(||failure("invalid","original operation missing"))?.clone();
            if original.public.status!=OperationStatus::Blocked {return Err(failure("conflict","original operation is no longer blocked"));}
            let managed_kind=match kind {
                super::vm_change::RecoveryKind::AcknowledgeFailedStart=>original.public.kind==JobKind::Start,
                super::vm_change::RecoveryKind::AcknowledgeRefusal=>matches!(original.public.kind,JobKind::Start|JobKind::Shutdown|JobKind::Stop|JobKind::Delete|JobKind::RetireAllocation),
                _=>false,
            };
            let acknowledgment=matches!(kind,super::vm_change::RecoveryKind::AcknowledgeFailedStart|super::vm_change::RecoveryKind::AcknowledgeRefusal);
            if (catalog.binding.managed.is_some() && !managed_kind) || (catalog.binding.managed.is_none() && acknowledgment)
            {return Err(failure("forbidden","managed recovery is limited to failed starts and to starts, stops, shutdowns, deletes and storage retirements refused before any effect"));}
            let accepted=queue(catalog,&actor,request_id,&fingerprint,JobKind::RecoverOperation,original.job.owner.clone(),original.job.vm.clone());
            let id=accepted["operation_id"].as_str().expect("operation ID");
            catalog.operations.get_mut(id).expect("queued recovery").job.extension=Some(Box::new(super::vm_change::JobExtension::Recover(super::vm_change::RecoverySpec{operation_id:operation_id.into(),inspection_id:inspection_id.into(),kind})));
            catalog.schema=catalog.schema.max(6);Ok(accepted)
        })
    }

    pub fn recovery_retry(
        &self,
        peer: &str,
        request_id: &str,
        operation_id: &str,
        inspection_id: &str,
        kind: &super::vm_change::RecoveryKind,
        confirm: bool,
    ) -> Result<Option<Value>, ApiError> {
        let catalog = self.read().map_err(internal)?;
        let actor = authenticate(&catalog, peer)?;
        admin(&actor)?;
        retry(
            &catalog,
            &actor,
            request_id,
            &digest(&(
                "recover_operation",
                operation_id,
                inspection_id,
                kind,
                confirm,
            )),
        )
    }

    pub fn progress(
        &self,
        operation_id: &str,
        status: OperationStatus,
        step: &str,
        error: Option<String>,
    ) -> Result<(), ApiError> {
        self.progress_detailed(operation_id, status, step, error, None)
    }

    pub fn progress_detailed(
        &self,
        operation_id: &str,
        status: OperationStatus,
        step: &str,
        error: Option<String>,
        progress: Option<OperationProgress>,
    ) -> Result<(), ApiError> {
        self.change(|catalog| {
            let record = catalog.operations.get_mut(operation_id).ok_or_else(|| failure("internal", "operation missing"))?;
            if matches!(record.public.status, OperationStatus::Verified | OperationStatus::Blocked | OperationStatus::Cancelled | OperationStatus::Failed) { return Ok(()); }
            record.public.status = status.clone();
            record.public.step = step.into();
            record.public.error = error.clone();
            if let Some(progress) = &progress {
                if progress.completed_steps > progress.total_steps || progress.started_at.is_some_and(|v| v > progress.updated_at)
                    || progress.finished_at.is_some_and(|v| v > progress.updated_at) {
                    return Err(failure("internal", "invalid helper progress milestones"));
                }
                record.public.progress = Some(progress.clone());
            }
            if status==OperationStatus::Verified && record.public.kind==JobKind::RecoverOperation {
                let Some(super::vm_change::JobExtension::Recover(spec))=record.job.extension.as_deref() else {return Err(failure("internal","recovery payload missing"));};
                let spec=spec.clone();
                let original=catalog.operations.get_mut(&spec.operation_id).ok_or_else(||failure("internal","original operation missing"))?;
                if original.public.status!=OperationStatus::Blocked {return Err(failure("internal","original recovery state changed"));}
                let kind=original.public.kind;let vm_id=original.public.vm_id;
                if !matches!(spec.kind,super::vm_change::RecoveryKind::AcknowledgeFailedStart|super::vm_change::RecoveryKind::AcknowledgeRefusal) {original.public.error=None;}
                let prior_state=original.job.vm.as_ref().map(|vm|vm.state.clone());
                match spec.kind {
                    super::vm_change::RecoveryKind::ResumeVerifiedEffect=>{original.public.status=OperationStatus::Queued;original.public.step="reconciled_waiting_for_helper".into();}
                    super::vm_change::RecoveryKind::AbortPreparation=>{original.public.status=OperationStatus::Cancelled;original.public.step="cancelled".into();}
                    super::vm_change::RecoveryKind::AcknowledgeFailedStart=>{original.public.status=OperationStatus::Cancelled;original.public.step="failed_start_acknowledged".into();}
                    super::vm_change::RecoveryKind::AcknowledgeRefusal=>{original.public.status=OperationStatus::Cancelled;original.public.step="refusal_acknowledged".into();}
                }
                if let Some(vm_id)=vm_id {
                    let vm=catalog.vms.get_mut(&vm_id).ok_or_else(||failure("internal","recovered VM missing"))?;
                    // A refused operation changed nothing: restore the state
                    // the VM had when it was requested.
                    vm.state=match spec.kind {
                        super::vm_change::RecoveryKind::AcknowledgeRefusal=>prior_state.ok_or_else(||failure("internal","refused operation lacks its VM"))?,
                        super::vm_change::RecoveryKind::AbortPreparation|super::vm_change::RecoveryKind::AcknowledgeFailedStart=>VmState::Stopped,
                        super::vm_change::RecoveryKind::ResumeVerifiedEffect=>VmState::Creating,
                    };
                    if spec.kind==super::vm_change::RecoveryKind::AbortPreparation {
                        if kind==JobKind::ShrinkVm {catalog.disk_shrinks.remove(&vm_id);}
                        if kind==JobKind::GrowVm {catalog.disk_growths.remove(&vm_id);}
                    }
                }
                for (id,r) in &mut catalog.operations {
                    if id!=operation_id && !r.public.status.is_terminal() && matches!(r.job.extension.as_deref(),Some(super::vm_change::JobExtension::Recover(s)) if s.operation_id==spec.operation_id) {
                        r.public.status=OperationStatus::Cancelled;r.public.step="superseded_by_verified_recovery".into();r.public.error=None;
                    }
                }
                catalog.audit.push(json!({"at":now(),"event":"operation_reconciled","recovery_id":operation_id,"original_id":spec.operation_id,"kind":spec.kind}));
                drop_unfollowed_retirements(catalog);
                return Ok(());
            }
            if let Some(vm_id) = record.public.vm_id {
                let machine = catalog.vms.get_mut(&vm_id).expect("operation VM exists");
                if status == OperationStatus::Blocked { machine.state = VmState::Blocked; }
                if status == OperationStatus::Verified {
                    machine.state = match record.public.kind {
                        JobKind::Create | JobKind::CreateGuest | JobKind::Stop | JobKind::Shutdown | JobKind::ShrinkVm
                        | JobKind::FinishVmShrink | JobKind::GrowVm | JobKind::EnrollVm => VmState::Stopped,
                        JobKind::Start => VmState::Running,
                        JobKind::Delete => VmState::Deleted,
                        JobKind::RetireAllocation => {
                            catalog.retired_allocations.insert(vm_id);
                            VmState::Deleted
                        }
                        JobKind::EnsureUser | JobKind::DeleteUser | JobKind::UpdateUserPolicy | JobKind::RecoverOperation
                        | JobKind::Migration | JobKind::Inspect => return Err(failure("internal", "unknown VM operation")),
                    };
                    if record.public.kind == JobKind::ShrinkVm {
                        let hold = catalog.disk_shrinks.get_mut(&vm_id).ok_or_else(|| failure("internal", "shrink hold missing"))?;
                        machine.disk_mib = hold.spec.target_disk_mib;
                        hold.prepared = true;
                    }
                    if record.public.kind == JobKind::FinishVmShrink { catalog.disk_shrinks.remove(&vm_id); }
                    if record.public.kind == JobKind::EnrollVm {
                        let Some(super::vm_change::JobExtension::Enroll(spec))=record.job.extension.as_deref() else {return Err(failure("internal","enrollment payload missing"));};
                        catalog.enrollments.insert(vm_id,spec.clone());
                    }
                    if record.public.kind == JobKind::GrowVm {
                        let hold=catalog.disk_growths.remove(&vm_id).ok_or_else(||failure("internal","growth hold missing"))?;
                        machine.disk_mib=hold.spec.target_disk_mib;
                    }

                }
            } else if status == OperationStatus::Verified && record.public.kind == JobKind::DeleteUser {
                let owner = catalog.users.get_mut(&record.public.owner).expect("operation account exists");
                if owner.state != AccountState::Deleting || owner.policy_revision != record.job.owner.policy_revision
                    || owner.policy() != record.job.owner.policy() {
                    return Err(failure("internal", "account deletion lost its frozen current identity/policy"));
                }
                owner.state = AccountState::Deleted; owner.ready = false;
            } else if status == OperationStatus::Verified {
                if let Some(change) = &record.job.policy_change {
                    let current = catalog.users.get(&record.public.owner).expect("operation account exists");
                    if current.policy_revision != change.previous.policy_revision || current.policy() != change.previous.policy() {
                        return Err(failure("internal", "policy commit no longer matches its frozen previous revision"));
                    }
                    catalog.users.insert(record.public.owner.clone(), change.target.clone());
                }
                catalog.users.get_mut(&record.public.owner).expect("operation account exists").ready = true;
            }
            if matches!(status, OperationStatus::Verified | OperationStatus::Blocked | OperationStatus::Cancelled) {
                catalog.audit.push(json!({"at":now(),"event":"operation_terminal","operation_id":operation_id,"status":status}));
            }
            // In the transaction that verifies the delete, so the follow-on
            // is queued exactly once or not at all.
            if status == OperationStatus::Verified
                && let Some(pending) = catalog.pending_retirements.remove(operation_id)
            {
                queue_retirement_after_delete(catalog, operation_id, pending);
            }
            drop_unfollowed_retirements(catalog);
            Ok(())
        })
    }
}
