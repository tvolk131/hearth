//! Journaled step transitions, task receipts, reconciliation, and effect dispatch.

use super::*;

impl Host {
    pub(super) fn step_record(&self, context: &Context, step: Step) -> Result<StepRecord> {
        let journal = self.journal()?;
        journal.jobs[&context.operation_id]
            .steps
            .iter()
            .find(|record| record.step == step)
            .cloned()
            .ok_or_else(|| anyhow!("step missing from plan"))
    }

    pub(super) fn update_step<T>(
        &self,
        context: &Context,
        step: Step,
        action: impl FnOnce(&mut Journal, &mut StepRecord) -> Result<T>,
    ) -> Result<T> {
        self.change(|journal| {
            let mut record = journal.jobs[&context.operation_id]
                .steps
                .iter()
                .find(|record| record.step == step)
                .cloned()
                .ok_or_else(|| anyhow!("step missing"))?;
            let previous_phase = record.phase;
            let result = action(journal, &mut record)?;
            if record.phase == Phase::Verified && previous_phase != Phase::Verified {
                record.finished_at = Some(crate::control::store::now());
            }
            let job = journal
                .jobs
                .get_mut(&context.operation_id)
                .expect("job exists");
            job.updated_at = Some(crate::control::store::now());
            *job.steps
                .iter_mut()
                .find(|candidate| candidate.step == step)
                .expect("step exists") = record;
            Ok(result)
        })
    }

    pub(super) fn intent(&self, context: &Context, step: Step) -> Result<()> {
        self.update_step(context, step, |_, record| {
            record.phase = Phase::Intent;
            record.boot_id = Some(context.boot_id.clone());
            record.upid = None;
            Ok(())
        })
    }

    pub(super) fn receipt(&self, context: &Context, step: Step, upid: &str) -> Result<()> {
        self.update_step(context, step, |_, record| {
            record.upid = Some(upid.into());
            Ok(())
        })
    }

    pub(super) fn verified(
        &self,
        context: &Context,
        step: Step,
        identity: Value,
        witness: Option<Value>,
    ) -> Result<()> {
        self.update_step(context, step, |journal, record| {
            remember(journal, context, step, &identity)?;
            if step == Step::Verify && context.kind == JobKind::Delete {
                let machine = journal
                    .machines
                    .get_mut(&context.vm_id())
                    .expect("admitted machine");
                machine.state = MachineState::Deleting;
                machine.delete_operation = Some(context.operation_id.clone());
            }
            if step == Step::Release {
                journal
                    .machines
                    .get_mut(&context.vm_id())
                    .expect("admitted machine")
                    .state = MachineState::Deleted;
            }
            if step == Step::Preflight {
                let vm = context.vm()?;
                if let Some(existing) = journal.machines.get(&vm.vm_id) {
                    ensure!(
                        existing.create_operation == context.operation_id,
                        "VMID {} already has helper history",
                        vm.vm_id
                    );
                } else {
                    journal.machines.insert(
                        vm.vm_id,
                        MachineRecord {
                            vm_id: vm.vm_id,
                            owner: context.owner.clone(),
                            profile: profile(vm),
                            create_operation: context.operation_id.clone(),
                            delete_operation: None,
                            state: MachineState::Creating,
                            identities: BTreeMap::new(),
                            pinned_config: None,
                            retirement: None,
                        },
                    );
                }
            }
            record.phase = Phase::Verified;
            record.boot_id = Some(context.boot_id.clone());
            record.identity = Some(identity);
            if witness.is_some() {
                record.witness = witness;
            }
            Ok(())
        })
    }

    pub(super) async fn run_step(&self, context: &Context, step: Step) -> Result<()> {
        if step == Step::Recover {
            let record = self.step_record(context, step)?;
            return self.run_recovery_step(context, step, &record).await;
        }
        if step == Step::Enroll {
            let record = self.step_record(context, step)?;
            return self.run_enroll_step(context, step, &record).await;
        }
        if matches!(
            step,
            Step::GrowPrepare
                | Step::GrowVolume
                | Step::GrowPartition
                | Step::GrowFilesystem
                | Step::GrowUnlock
        ) {
            let record = self.step_record(context, step)?;
            return self.run_grow_step(context, step, &record).await;
        }

        if self.binding.physical_trial.is_some() || self.binding.managed.is_some() {
            self.check_host().await?;
        }
        let record = self.step_record(context, step)?;
        if matches!(
            step,
            Step::ShrinkStage | Step::ShrinkSwap | Step::ShrinkUnlock | Step::ShrinkFinish
        ) {
            return self.run_shrink_step(context, step, &record).await;
        }
        if matches!(
            step,
            Step::OwnerPreflight | Step::OwnerStorage | Step::OwnerDataset | Step::OwnerRelease
        ) {
            return self.run_owner_deletion_step(context, step, &record).await;
        }
        if matches!(
            step,
            Step::PolicyPreflight | Step::PolicyFirst | Step::PolicySecond | Step::PolicyCommit
        ) {
            return self.run_policy_step(context, step, &record).await;
        }
        if matches!(
            step,
            Step::RetireVerify | Step::RemoveStorage | Step::DestroyDataset | Step::RetireRelease
        ) {
            return self.run_retire_step(context, step, &record).await;
        }
        match step {
            Step::Preflight => return self.preflight(context, &record).await,
            Step::Verify => {
                if record.phase != Phase::Verified {
                    self.verify_machine(context).await?;
                    self.verified(context, step, json!({"verified": true}), None)?;
                }
                return Ok(());
            }
            Step::Release => {
                if record.phase != Phase::Verified {
                    ensure!(
                        self.observe(context, Step::Destroy).await?.is_some(),
                        "VM or managed volumes reappeared before capacity release; investigate"
                    );
                    self.cleanup_migration_metadata(context).await?;
                    self.verified(context, step, json!({"released": true}), None)?;
                }
                return Ok(());
            }
            _ => {}
        }
        let mut reexecute = false;
        match record.phase {
            Phase::Verified => {
                if step.persistent() {
                    let current = self.observe(context, step).await?;
                    ensure!(
                        current == record.identity,
                        "verified {} disappeared or drifted; refusing to recreate or overwrite it",
                        step.name()
                    );
                }
                return Ok(());
            }
            Phase::Planned => {
                self.verify_effect_target(context, step).await?;
                if let Some(identity) = self.observe(context, step).await? {
                    ensure!(
                        self.preexisting(context, step, &identity)?,
                        "{} already exists without durable helper provenance; refusing adoption",
                        step.name()
                    );
                    return self.verified(context, step, identity, None);
                }
                self.prepare(context, step).await?;
                self.intent(context, step)?;
            }
            Phase::Intent => {
                if let Some(upid) = &record.upid {
                    self.wait(upid).await?;
                    self.verify_effect_target(context, step).await?;
                    let identity = self.observe(context, step).await?.ok_or_else(|| {
                        anyhow!(
                            "{} postcondition missing after task {upid} completed",
                            step.name()
                        )
                    })?;
                    return self.verified(context, step, identity, None);
                }
                if let Some(identity) = self.reconcile_intent(context, step).await? {
                    return self.verified(context, step, identity, None);
                }
                ensure!(
                    record.boot_id.as_deref() != Some(context.boot_id.as_str()),
                    "{} intent was recorded during this host boot without an authoritative task receipt and its effect is absent; blocked pending investigation",
                    step.name()
                );
                reexecute = true;
                self.prepare(context, step).await?;
                self.intent(context, step)?;
            }
        }
        self.backend.trip(step, FaultPoint::BeforeEffect)?;
        self.verify_effect_target(context, step).await?;
        let upid = match self.run_effect(context, step, reexecute).await {
            Ok(upid) => upid,
            Err(error) if error.chain().any(|cause| cause.is::<Crash>()) => return Err(error),
            Err(error) => return self.reconcile_failed_effect(context, step, error).await,
        };
        self.backend.trip(step, FaultPoint::AfterEffect)?;
        if let Some(upid) = &upid {
            self.receipt(context, step, upid)?;
            self.backend.trip(step, FaultPoint::AfterReceipt)?;
            self.wait(upid).await?;
        }
        self.verify_effect_target(context, step).await?;
        let identity = self
            .observe(context, step)
            .await?
            .ok_or_else(|| anyhow!("{} postcondition missing after its effect", step.name()))?;
        self.verified(context, step, identity, None)
    }

    /// The effect command, or a registered simulated failure in its place.
    async fn run_effect(
        &self,
        context: &Context,
        step: Step,
        reexecute: bool,
    ) -> Result<Option<String>> {
        match self.backend.effect_fault(step)? {
            None => self.effect(context, step, reexecute).await,
            Some(fault) => {
                if fault.applied {
                    self.effect(context, step, reexecute).await?;
                }
                bail!(
                    "simulated {} effect command failure (effect applied: {})",
                    step.name(),
                    fault.applied
                )
            }
        }
    }

    /// Reconcile an intent that has no task receipt, exactly as after a crash:
    /// recheck the recorded target identities, then observe the host once.
    /// `Some` is the exact verified postcondition; `None` means it is absent.
    async fn reconcile_intent(&self, context: &Context, step: Step) -> Result<Option<Value>> {
        self.verify_effect_target(context, step).await?;
        self.observe(context, step).await
    }

    /// An effect command returned an error, so whether it acted is unknown.
    /// Treat it like a crash right after the effect: accept the step only if
    /// the post-crash reconciliation would, and never repeat the effect.
    async fn reconcile_failed_effect(
        &self,
        context: &Context,
        step: Step,
        error: anyhow::Error,
    ) -> Result<()> {
        match self.reconcile_intent(context, step).await {
            Ok(Some(identity)) => {
                eprintln!(
                    "hearth-host: {} effect reported an error but its exact postcondition was observed; verified ({error:#})",
                    step.name()
                );
                self.verified(context, step, identity, None)
            }
            Ok(None) => Err(ambiguous(error.context(format!(
                "{} effect command failed and its postcondition is absent; blocked pending investigation",
                step.name()
            )))),
            Err(observation) => Err(ambiguous(error.context(format!(
                "{} effect command failed and reconciling it also failed ({observation:#}); blocked pending investigation",
                step.name()
            )))),
        }
    }

    fn preexisting(&self, context: &Context, step: Step, identity: &Value) -> Result<bool> {
        if step.runtime() {
            return Ok(true);
        }
        let journal = self.journal()?;
        Ok(match step {
            Step::Control => journal.control.as_ref() == Some(identity),
            Step::Dataset | Step::Storage => {
                journal
                    .owners
                    .get(&context.owner)
                    .and_then(|owner| owner.identities.get(step.name()))
                    == Some(identity)
            }
            _ => false,
        })
    }

    async fn prepare(&self, context: &Context, step: Step) -> Result<()> {
        if step == Step::Dataset {
            let available: u64 = self
                .backend
                .available(true)
                .await?
                .parse()
                .context("pool available space")?;
            let needed = (context.budget_mib + SAFETY_FLOOR_MIB) * MIB;
            ensure!(
                available >= needed,
                "pool has {available} bytes available; owner reservation plus the {SAFETY_FLOOR_MIB} MiB safety floor needs {needed}"
            );
        }
        Ok(())
    }

    pub(super) async fn wait(&self, upid: &str) -> Result<()> {
        ensure!(
            valid_upid_on(upid, self.backend.node()),
            "invalid task receipt"
        );
        let deadline = Instant::now() + self.task_timeout;
        loop {
            let status = self
                .backend
                .api_get(
                    &format!("/nodes/{}/tasks/{upid}/status", self.backend.node()),
                    &[],
                )
                .await
                .with_context(|| format!("task {upid} status is unknown"))?;
            match status["status"].as_str() {
                Some("stopped") => {
                    let exit = text(&status["exitstatus"]);
                    ensure!(exit == "OK", "Proxmox task {upid} failed: {exit}");
                    return Ok(());
                }
                Some("running") => {}
                _ => bail!("Proxmox task {upid} returned an unrecognized status"),
            }
            ensure!(
                Instant::now() < deadline,
                "Proxmox task {upid} was still running at the timeout; outcome uncertain"
            );
            sleep(self.poll_interval).await;
        }
    }

    async fn effect(
        &self,
        context: &Context,
        step: Step,
        reexecute: bool,
    ) -> Result<Option<String>> {
        match step {
            Step::Control => {
                self.backend
                    .zfs_create(
                        &context.control_dataset(),
                        None,
                        &[
                            ("org.pve-dev:control", context.control_marker()),
                            ("mountpoint", "none".into()),
                        ],
                    )
                    .await?;
                Ok(None)
            }
            Step::Dataset => {
                let bytes = (context.budget_mib * MIB).to_string();
                self.backend
                    .zfs_create(
                        &context.dataset(),
                        None,
                        &[
                            ("org.pve-dev:owner", context.owner_marker()),
                            ("quota", bytes.clone()),
                            ("reservation", bytes),
                            ("mountpoint", "none".into()),
                        ],
                    )
                    .await?;
                Ok(None)
            }
            Step::Storage => {
                self.backend
                    .api_create(
                        "/storage",
                        &[
                            ("storage", context.storage()),
                            ("type", "zfspool".into()),
                            ("pool", context.dataset()),
                            ("content", "images".into()),
                            ("sparse", "0".into()),
                            ("nodes", context.node().into()),
                        ],
                    )
                    .await?;
                Ok(None)
            }
            Step::Vm => {
                let mut arguments = vec![("vmid", context.vm_id().to_string())];
                arguments.extend(context.expected_config()?);
                arguments.push(("protection", "1".into()));
                Ok(Some(
                    self.backend
                        .api_task(
                            "create",
                            &format!("/nodes/{}/qemu", context.node()),
                            &arguments,
                        )
                        .await?,
                ))
            }
            Step::Volume => {
                self.backend
                    .zfs_create(
                        &context.root_volume(),
                        Some(context.vm()?.disk_mib),
                        &[("org.pve-dev:owner", context.vm_marker())],
                    )
                    .await?;
                Ok(None)
            }
            Step::Image => {
                ensure!(
                    self.status(context).await? == "stopped",
                    "image import requires a stopped VM"
                );
                let config = self.managed_config(context, true).await?;
                ensure!(
                    !config.as_object().unwrap().contains_key("scsi0")
                        && !config.as_object().unwrap().contains_key("ide2"),
                    "image import requires an unattached, never-booted root disk"
                );
                let journal = self.journal()?;
                let recorded = journal.machines[&context.vm_id()]
                    .identities
                    .get(Step::Volume.name())
                    .ok_or_else(|| anyhow!("root disk has no durable helper provenance"))?;
                ensure!(
                    self.observe(context, Step::Volume).await?.as_ref() == Some(recorded),
                    "root disk identity changed before image import"
                );
                self.backend.import_image(context).await?;
                Ok(None)
            }
            Step::Attach => {
                self.backend
                    .api_set(
                        &format!("{}/config", context.vm_path()),
                        &[
                            (
                                "scsi0",
                                format!("{}:{}", context.storage(), context.root_name()),
                            ),
                            ("boot", "order=scsi0".into()),
                        ],
                    )
                    .await?;
                Ok(None)
            }
            Step::CloudInit => {
                let exists = self
                    .backend
                    .zfs_names()
                    .await?
                    .contains(&context.cloud_init_volume());
                let attachment = if exists {
                    ensure!(
                        reexecute,
                        "cloud-init volume appeared without helper provenance; refusing adoption"
                    );
                    format!(
                        "{}:{},media=cdrom",
                        context.storage(),
                        context.cloud_init_name()
                    )
                } else {
                    format!("{}:cloudinit", context.storage())
                };
                self.backend
                    .api_set(
                        &format!("{}/config", context.vm_path()),
                        &[("ide2", attachment)],
                    )
                    .await?;
                Ok(None)
            }
            Step::Start => Ok(Some(
                self.backend
                    .api_task(
                        "create",
                        &format!("{}/status/start", context.vm_path()),
                        &[],
                    )
                    .await?,
            )),
            Step::Stop => Ok(Some(
                self.backend
                    .api_task("create", &format!("{}/status/stop", context.vm_path()), &[])
                    .await?,
            )),
            Step::Shutdown => Ok(Some(
                self.backend
                    .api_task_at_least(
                        "create",
                        &format!("{}/status/shutdown", context.vm_path()),
                        &[("timeout", GUEST_SHUTDOWN_TIMEOUT.as_secs().to_string())],
                        GUEST_SHUTDOWN_TIMEOUT + GUEST_SHUTDOWN_MARGIN,
                    )
                    .await?,
            )),
            Step::Unprotect => {
                self.backend
                    .api_set(
                        &format!("{}/config", context.vm_path()),
                        &[("protection", "0".into())],
                    )
                    .await?;
                Ok(None)
            }
            Step::Destroy => Ok(Some(
                self.backend
                    .api_task("delete", &context.vm_path(), &context.delete_arguments())
                    .await?,
            )),
            Step::Recover
            | Step::Enroll
            | Step::GrowPrepare
            | Step::GrowVolume
            | Step::GrowPartition
            | Step::GrowFilesystem
            | Step::GrowUnlock
            | Step::ShrinkStage
            | Step::ShrinkSwap
            | Step::ShrinkUnlock
            | Step::ShrinkFinish
            | Step::Preflight
            | Step::Verify
            | Step::Release
            | Step::PolicyPreflight
            | Step::PolicyFirst
            | Step::PolicySecond
            | Step::PolicyCommit
            | Step::OwnerPreflight
            | Step::OwnerStorage
            | Step::OwnerDataset
            | Step::OwnerRelease
            | Step::RetireVerify
            | Step::RemoveStorage
            | Step::DestroyDataset
            | Step::RetireRelease => {
                bail!("journal-only step has no effect")
            }
        }
    }
}

fn remember(journal: &mut Journal, context: &Context, step: Step, identity: &Value) -> Result<()> {
    let slot = match step {
        Step::Control => {
            match &journal.control {
                Some(existing) => ensure!(existing == identity, "control dataset identity changed"),
                None => journal.control = Some(identity.clone()),
            }
            return Ok(());
        }
        Step::Dataset | Step::Storage => {
            &mut journal
                .owners
                .get_mut(&context.owner)
                .ok_or_else(|| anyhow!("owner missing"))?
                .identities
        }
        Step::Vm | Step::Volume | Step::Image | Step::Attach | Step::CloudInit => {
            &mut journal
                .machines
                .get_mut(&context.vm_id())
                .ok_or_else(|| anyhow!("machine missing"))?
                .identities
        }
        _ => return Ok(()),
    };
    match slot.get(step.name()) {
        Some(existing) => ensure!(existing == identity, "{} identity changed", step.name()),
        None => {
            slot.insert(step.name().into(), identity.clone());
        }
    }
    Ok(())
}
