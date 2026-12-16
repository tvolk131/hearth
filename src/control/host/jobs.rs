//! Durable submission, admission against the latest journal, and job completion.

use super::*;
use crate::control::persist::JOBS;
use redb::ReadableDatabase;

impl Host {
    /// Status and repeated submissions are read-only. The exclusively held
    /// database was fully checked at open and every commit validates scope.
    /// Never use this single-row lookup to admit or execute new work.
    pub(super) fn recorded_job(&self, operation_id: &str) -> Result<Option<HostJob>> {
        let tx = self.database.begin_read()?;
        let table = tx.open_table(JOBS)?;
        let Some(row) = table.get(operation_id)? else {
            return Ok(None);
        };
        let record: HostJob = serde_json::from_slice(row.value())
            .with_context(|| format!("decoding helper job {operation_id}"))?;
        ensure!(
            record.job.operation_id == operation_id,
            "helper job row {operation_id} is keyed under the wrong ID"
        );
        Ok(Some(record))
    }

    pub fn submit(&self, job: Job) -> Result<HostResponse> {
        let digest = fingerprint(&job)?;
        let duplicate = |record: &HostJob| -> Result<HostResponse> {
            ensure!(
                record.fingerprint == digest,
                "operation {} already exists with a different payload",
                job.operation_id
            );
            Ok(response(&self.binding, record))
        };
        // Polling the same accepted operation must not acquire the journal
        // writer or decode and reserialize every historical job.
        if let Some(existing) = self.recorded_job(&job.operation_id)? {
            return duplicate(&existing);
        }
        let (result, queued) = self.change(|journal| {
            // A competing submission could have committed since the read.
            // Deduplicate before validation even if admission rules changed.
            if let Some(existing) = journal.jobs.get(&job.operation_id) {
                return Ok((duplicate(existing)?, false));
            }
            // Refusals before anything is journaled are typed: the caller may
            // fail the operation, because no effect can have happened.
            self.binding
                .validate_job(&job)
                .map_err(HelperError::rejected)?;
            if !valid_operation_id(&job.operation_id) {
                return Err(HelperError::rejected("invalid operation identifier"));
            }
            journal.sequence += 1;
            let (status, step, error, steps) = match self.binding.job_plan(&job) {
                Ok(plan) => (
                    OperationStatus::Queued,
                    "queued".to_string(),
                    None,
                    plan.iter()
                        .map(|step| StepRecord {
                            step: *step,
                            phase: Phase::Planned,
                            boot_id: None,
                            upid: None,
                            identity: None,
                            witness: None,
                            started_at: None,
                            finished_at: None,
                        })
                        .collect(),
                ),
                Err(error) => (
                    OperationStatus::Blocked,
                    "rejected".to_string(),
                    Some(format!("{error:#}")),
                    Vec::new(),
                ),
            };
            let record = HostJob {
                sequence: journal.sequence,
                fingerprint: digest.clone(),
                job: job.clone(),
                status,
                step,
                error,
                attempts: 0,
                steps,
                started_at: None,
                updated_at: Some(crate::control::store::now()),
                finished_at: None,
                retry: None,
                failure: None,
            };
            let result = response(&self.binding, &record);
            if job.extension.is_some() {
                journal.schema = journal.schema.max(6);
            }
            if job.disk_shrink.is_some() || job.kind == JobKind::Shutdown {
                journal.schema = journal.schema.max(5);
            }
            if record.status == OperationStatus::Queued && job.kind == JobKind::ShrinkVm {
                let vm = job.vm.as_ref().context("shrink VM missing")?;
                ensure!(
                    !journal.disk_shrinks.contains_key(&vm.vm_id),
                    "VM already retains shrink recovery"
                );
                journal.disk_shrinks.insert(
                    vm.vm_id,
                    crate::control::shrink::PendingShrink {
                        operation_id: job.operation_id.clone(),
                        vm_id: vm.vm_id,
                        owner: job.owner.user_id.clone(),
                        spec: *job
                            .disk_shrink
                            .clone()
                            .context("shrink specification missing")?,
                        prepared: false,
                    },
                );
            }
            if job.kind == JobKind::UpdateUserPolicy {
                journal.schema = journal.schema.max(2);
            }
            if job.kind == JobKind::DeleteUser {
                journal.schema = journal.schema.max(3);
            }
            let queued = record.status == OperationStatus::Queued;
            journal.jobs.insert(job.operation_id.clone(), record);
            Ok((result, queued))
        })?;
        // Publish only after the durable commit. Controller polling resubmits
        // the same operation repeatedly and must not trigger queue scans.
        if queued {
            self.notify.notify_one();
        }
        Ok(result)
    }

    pub(super) async fn run_job(&self, operation_id: &str, boot_id: &str) -> Result<()> {
        let record = self.change(|journal| {
            let job = journal
                .jobs
                .get_mut(operation_id)
                .ok_or_else(|| anyhow!("operation missing"))?;
            job.status = OperationStatus::Running;
            job.started_at
                .get_or_insert_with(crate::control::store::now);
            job.updated_at = Some(crate::control::store::now());
            job.attempts += 1;
            Ok(job.clone())
        })?;
        let context = Context {
            environment: self.binding.environment.clone(),
            operation_id: operation_id.into(),
            kind: record.job.kind,
            owner: record.job.owner.user_id.clone(),
            budget_mib: record.job.owner.budget_mib,
            vm: record.job.vm.clone(),
            boot_id: boot_id.into(),
            policy_revision: record.job.owner.policy_revision,
            owner_policy: record.job.owner.policy(),
            policy_change: record.job.policy_change.clone(),
            disk_shrink: record.job.disk_shrink.clone(),
            extension: record.job.extension.clone(),
            scope: self.binding.namespace(),
            managed: self.binding.managed.clone(),
        };
        // Validation and admission read only the frozen job and the journal:
        // a refusal here is deterministic and cannot be cured by retrying.
        self.binding.job_plan(&record.job).map_err(permanent)?;
        self.binding.validate_job(&record.job).map_err(permanent)?;
        self.admit(&context).map_err(permanent)?;
        for step in record.steps.iter().map(|record| record.step) {
            if self.stopping() {
                return Err(ShuttingDown.into());
            }
            self.change(|journal| {
                let job = journal.jobs.get_mut(operation_id).expect("running job");
                job.step = step.name().into();
                job.updated_at = Some(crate::control::store::now());
                let record = job
                    .steps
                    .iter_mut()
                    .find(|r| r.step == step)
                    .expect("planned step");
                if record.phase != Phase::Verified {
                    record
                        .started_at
                        .get_or_insert_with(crate::control::store::now);
                }
                Ok(())
            })?;
            self.run_step(&context, step)
                .await
                .with_context(|| format!("{} step {}", context.kind, step.name()))?;
            if record.retry.is_some() {
                // The step that was backing off has now succeeded.
                self.change(|journal| {
                    let job = journal.jobs.get_mut(operation_id).expect("running job");
                    if job.retry.as_ref().is_some_and(|r| r.step == step.name()) {
                        job.retry = None;
                        job.error = None;
                    }
                    Ok(())
                })?;
            }
        }
        self.change(|journal| {
            match context.kind {
                JobKind::EnsureUser => {
                    journal
                        .owners
                        .get_mut(&context.owner)
                        .expect("admitted owner")
                        .ready = true
                }
                JobKind::Create | JobKind::CreateGuest | JobKind::EnrollVm => {
                    journal
                        .machines
                        .get_mut(&context.vm_id())
                        .expect("preflighted machine")
                        .state = MachineState::Present
                }
                JobKind::Start
                | JobKind::Shutdown
                | JobKind::Stop
                | JobKind::Delete
                | JobKind::DeleteUser
                | JobKind::UpdateUserPolicy
                | JobKind::GrowVm
                | JobKind::ShrinkVm
                | JobKind::FinishVmShrink
                | JobKind::RecoverOperation
                | JobKind::RetireAllocation
                | JobKind::Migration
                | JobKind::Inspect => {}
            }
            let job = journal.jobs.get_mut(operation_id).expect("running job");
            job.status = OperationStatus::Verified;
            job.step = "complete".into();
            job.error = None;
            job.retry = None;
            job.updated_at = Some(crate::control::store::now());
            job.finished_at = job.updated_at;
            Ok(())
        })
    }

    pub(super) fn owner_policy(
        journal: &Journal,
        owner: &OwnerRecord,
    ) -> Result<crate::control::protocol::ResourcePolicy> {
        if let Some(policy) = &owner.policy {
            return Ok(policy.clone());
        }
        ensure!(
            owner.policy_revision == 0,
            "current helper policy missing after revision update"
        );
        let initial = journal
            .jobs
            .get(&owner.operation_id)
            .ok_or_else(|| anyhow!("legacy initial owner policy proof missing"))?;
        ensure!(
            initial.job.kind == JobKind::EnsureUser
                && initial.job.owner.user_id == owner.user_id
                && initial.job.owner.policy_revision == 0
                && initial.job.owner.budget_mib == owner.budget_mib,
            "legacy initial owner policy proof mismatches"
        );
        Ok(initial.job.owner.policy())
    }

    pub(super) fn admit(&self, context: &Context) -> Result<()> {
        self.change(|journal| {
            managed::admit_scope(journal, context)?;
            ensure!(!journal.migrations.values().any(|r| {
                let owner=if r.role==crate::control::migration::Role::Source {&r.plan.source_owner}else{&r.plan.target_owner};
                !r.phase.terminal() && owner==&context.owner
            }), "owner has an active migration or retained recovery; use its explicit handoff/abort/finish workflow");
            if context.kind==JobKind::RecoverOperation {
                let Some(crate::control::vm_change::JobExtension::Recover(spec))=context.extension.as_deref() else {bail!("recovery specification missing")};
                let original=journal.jobs.get(&spec.operation_id).context("original operation missing")?;
                let proved=journal.jobs[&context.operation_id].steps.iter().any(|s|s.step==Step::Recover && s.phase==Phase::Verified);
                ensure!((original.status==OperationStatus::Blocked || proved) && original.job.owner==journal.jobs[&context.operation_id].job.owner && original.job.vm.as_ref().map(|v|v.vm_id)==context.vm.as_ref().map(|v|v.vm_id),"recovery does not match the blocked operation or its verified decision");
                return Ok(());
            }
            if context.kind == JobKind::EnsureUser {
                ensure!(!journal.jobs.values().any(|job| job.job.owner.user_id == context.owner && job.job.kind == JobKind::DeleteUser
                    && !job.status.is_terminal()), "owner deletion is pending or blocked");
                let owner = journal
                    .owners
                    .entry(context.owner.clone())
                    .or_insert_with(|| OwnerRecord {
                        user_id: context.owner.clone(),
                        budget_mib: context.budget_mib,
                        operation_id: context.operation_id.clone(),
                        ready: false,
                        identities: BTreeMap::new(),
                        policy_revision: context.policy_revision,
                        policy: Some(context.owner_policy.clone()),
                        state: AccountState::Active,
                        delete_operation: None,
                    });
                ensure!(
                    owner.budget_mib == context.budget_mib,
                    "owner budget differs from the provisioned dataset; resizing is unsupported"
                );
                let owner = owner.clone();
                ensure!(owner.state == AccountState::Active, "owner identity has a deletion tombstone; never recreate it");
                ensure!(
                    owner.policy_revision == context.policy_revision
                        && Self::owner_policy(journal, &owner)? == context.owner_policy,
                    "ensure_user cannot alter an existing owner policy"
                );
                return Ok(());
            }
            let owner = journal
                .owners
                .get(&context.owner)
                .ok_or_else(|| anyhow!("owner storage has no helper history"))?;
            if context.kind == JobKind::DeleteUser {
                let initial = journal.jobs.get(&owner.operation_id).ok_or_else(|| anyhow!("initial account role proof missing"))?;
                ensure!(initial.job.kind == JobKind::EnsureUser && initial.job.owner.user_id == context.owner
                    && initial.job.owner.role == Role::Member, "helper refuses deletion of an account originally provisioned as administrator");
                ensure!(owner.policy_revision == context.policy_revision && owner.budget_mib == context.budget_mib
                    && Self::owner_policy(journal, owner)? == context.owner_policy, "delete_user current policy differs from frozen account");
                ensure!(owner.state == AccountState::Active || owner.delete_operation.as_deref() == Some(&context.operation_id),
                    "owner deletion belongs to another operation");
                ensure!(!journal.jobs.values().any(|job| job.job.owner.user_id == context.owner
                    && job.job.operation_id != context.operation_id && !job.status.is_terminal()),
                    "owner has unfinished helper operations");
                ensure!(!journal.machines.values().any(|machine| machine.owner == context.owner && machine.state != MachineState::Deleted),
                    "owner still has managed machines; explicit VM deletion must precede account deletion");
                return Ok(());
            }
            ensure!(owner.state == AccountState::Active, "owner account is being deleted or has a retained tombstone");
            ensure!(!journal.jobs.values().any(|j| j.job.owner.user_id == context.owner && j.job.operation_id != context.operation_id
                && j.job.extension.is_some() && !j.status.is_terminal()), "owner has an unsettled disk growth or enrollment");

            if matches!(context.kind, JobKind::ShrinkVm | JobKind::FinishVmShrink) {
                ensure!(!journal.jobs.values().any(|j| j.job.owner.user_id == context.owner
                    && j.job.operation_id != context.operation_id && !j.status.is_terminal()), "shrink owner has unfinished helper work");
                if context.kind == JobKind::FinishVmShrink {
                    if let Some(hold) = journal.disk_shrinks.get(&context.vm_id()) {
                        let mut expected = hold.spec.clone(); expected.preparation_id = Some(hold.operation_id.clone());
                        ensure!(context.disk_shrink.as_deref() == Some(&expected), "finish specification differs from retained preparation");
                    } else {
                        ensure!(journal.jobs[&context.operation_id].steps.iter().any(|r| r.step == Step::ShrinkFinish && r.phase == Phase::Verified),
                            "retained shrink hold missing without this finish's durable deletion proof");
                    }
                }
            }
            if let Some(hold) = journal.disk_shrinks.values().find(|s| s.owner == context.owner) {
                ensure!((context.kind == JobKind::ShrinkVm && hold.operation_id == context.operation_id)
                    || (context.kind == JobKind::FinishVmShrink && hold.prepared && context.disk_shrink.as_ref().and_then(|s| s.preparation_id.as_ref()) == Some(&hold.operation_id))
                    || (matches!(context.kind, JobKind::Start | JobKind::Stop | JobKind::Shutdown) && hold.prepared && hold.vm_id == context.vm_id()),
                    "owner retains disk shrink recovery; only target lifecycle and explicit finish are allowed");
            }
            ensure!(
                owner.ready,
                "owner storage is not verified ready on the host"
            );
            ensure!(
                context.kind == JobKind::UpdateUserPolicy || owner.budget_mib == context.budget_mib,
                "owner budget differs from the provisioned dataset"
            );
            ensure!(
                !journal
                    .jobs
                    .values()
                    .any(|job| job.job.owner.user_id == context.owner
                        && job.job.operation_id != context.operation_id
                        && matches!(job.job.kind, JobKind::UpdateUserPolicy | JobKind::DeleteUser)
                        && !job.status.is_terminal()),
                "owner policy is pending or blocked"
            );
            if context.kind == JobKind::UpdateUserPolicy {
                let change = context
                    .policy_change
                    .as_ref()
                    .ok_or_else(|| anyhow!("policy change missing"))?;
                ensure!(
                    !journal
                        .jobs
                        .values()
                        .any(|job| job.job.owner.user_id == context.owner
                            && job.job.operation_id != context.operation_id
                            && !job.status.is_terminal()),
                    "owner has unfinished helper work"
                );
                let committed = journal.jobs[&context.operation_id]
                    .steps
                    .iter()
                    .any(|step| step.step == Step::PolicyCommit && step.phase == Phase::Verified);
                ensure!(
                    (owner.budget_mib == change.previous.budget_mib
                        && owner.policy_revision == change.previous.policy_revision)
                        || (committed
                            && owner.budget_mib == change.target.budget_mib
                            && owner.policy_revision == change.target.policy_revision),
                    "helper current policy revision differs from frozen previous/committed target"
                );
                let expected_policy = if committed {
                    change.target.policy()
                } else {
                    change.previous.policy()
                };
                ensure!(
                    Self::owner_policy(journal, owner)? == expected_policy,
                    "helper previous resource policy differs from frozen payload"
                );
                return Ok(());
            }
            ensure!(
                Self::owner_policy(journal, owner)? == context.owner_policy,
                "job resource policy differs from helper current policy"
            );
            ensure!(
                owner.policy_revision == context.policy_revision,
                "owner policy revision differs from helper history"
            );
            let vm = context.vm()?;
            match journal.machines.get(&vm.vm_id) {
                None => ensure!(
                    matches!(context.kind, JobKind::Create | JobKind::CreateGuest | JobKind::EnrollVm),
                    "VM {} has no helper creation history; refusing",
                    vm.vm_id
                ),
                Some(machine) => {
                    ensure!(
                        machine.owner == context.owner && (machine.profile == profile(vm)
                            || (context.kind == JobKind::ShrinkVm && journal.jobs[&context.operation_id].steps.iter().any(|r| r.step == Step::ShrinkSwap && r.phase == Phase::Verified)
                                && context.disk_shrink.as_ref().is_some_and(|s| { let mut p = profile(vm); p.disk_mib = s.target_disk_mib; machine.profile == p }))
                            || (context.kind == JobKind::GrowVm && journal.jobs[&context.operation_id].steps.iter().any(|r| r.step == Step::GrowFilesystem && r.phase == Phase::Verified)
                                && matches!(context.extension.as_deref(), Some(crate::control::vm_change::JobExtension::Grow(s)) if {let mut p=profile(vm);p.disk_mib=s.target_disk_mib;machine.profile==p}))),
                        "VM {} ownership or profile differs from helper history",
                        vm.vm_id
                    );
                    let allowed = match context.kind {
                        JobKind::Create | JobKind::CreateGuest | JobKind::EnrollVm => {
                            machine.create_operation == context.operation_id
                                && machine.state == MachineState::Creating
                        }
                        JobKind::Start | JobKind::Stop | JobKind::Shutdown | JobKind::ShrinkVm | JobKind::FinishVmShrink | JobKind::GrowVm => machine.state == MachineState::Present,
                        JobKind::Delete => {
                            machine.state == MachineState::Present
                                || (matches!(
                                    machine.state,
                                    MachineState::Deleting | MachineState::Deleted
                                ) && machine.delete_operation.as_deref()
                                    == Some(&context.operation_id))
                        }
                        // Only a deleted adopted VM keeps an allocation to
                        // retire, and only one retirement may own it.
                        JobKind::RetireAllocation => {
                            machine.state == MachineState::Deleted
                                && context.adopted().is_some()
                                && machine.retirement.as_ref().is_none_or(|r| {
                                    !r.retired && r.operation_id == context.operation_id
                                })
                        }
                        JobKind::EnsureUser
                        | JobKind::DeleteUser
                        | JobKind::UpdateUserPolicy
                        | JobKind::RecoverOperation
                        | JobKind::Migration
                        | JobKind::Inspect => false,
                    };
                    ensure!(
                        allowed,
                        "VM {} is {:?} in helper history (VMIDs are never reused); refusing {}",
                        vm.vm_id,
                        machine.state,
                        context.kind
                    );
                }
            }
            Ok(())
        })
    }
}
