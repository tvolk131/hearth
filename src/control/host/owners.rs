//! Owner policy updates and removal of verified empty owner allocations.

use super::*;

impl Host {
    async fn verify_empty_owner_state(
        &self,
        context: &Context,
        inspect: bool,
    ) -> Result<(bool, bool)> {
        let journal = self.journal()?;
        let owner = journal
            .owners
            .get(&context.owner)
            .ok_or_else(|| anyhow!("owner history missing"))?;
        ensure!(
            journal.control.is_some()
                && self.observe(context, Step::Control).await? == journal.control,
            "shared control dataset drifted; refusing owner cleanup"
        );
        ensure!(
            !journal
                .machines
                .values()
                .any(|machine| machine.owner == context.owner
                    && machine.state != MachineState::Deleted),
            "owner still has a managed VM; account deletion never cascades"
        );
        let job = &journal.jobs[&context.operation_id];
        let phase = |step| {
            job.steps
                .iter()
                .find(|record| record.step == step)
                .map(|record| record.phase)
                .ok_or_else(|| anyhow!("owner cleanup plan missing"))
        };
        let names = self.backend.zfs_names().await?;
        let dataset_present = names.contains(&context.dataset());
        let prefix = format!("{}/", context.dataset());
        ensure!(
            !names.iter().any(|name| name.starts_with(&prefix)),
            "owner has remaining descendants; explicit cleanup required"
        );
        match phase(Step::OwnerDataset)? {
            Phase::Planned => ensure!(
                dataset_present,
                "owner dataset disappeared before its deletion intent"
            ),
            Phase::Verified => ensure!(
                !dataset_present,
                "owner dataset reappeared after verified deletion"
            ),
            Phase::Intent => {}
        }
        if dataset_present {
            ensure!(
                self.observe(context, Step::Dataset).await?.as_ref()
                    == owner.identities.get("dataset"),
                "owner dataset identity/current policy drifted"
            );
            ensure!(
                self.backend
                    .owner_snapshots(&context.dataset())
                    .await?
                    .is_empty(),
                "owner snapshots/bookmarks remain; remove them explicitly before account cleanup"
            );
            let properties = self
                .backend
                .zfs_get(&context.dataset(), &["mountpoint", "mounted"])
                .await?;
            ensure!(
                properties["mountpoint"] == "none" && properties["mounted"] == "no",
                "owner dataset is mounted or has an unexpected mountpoint; preserve it"
            );
        }
        let storage = self.observe(context, Step::Storage).await?;
        let storage_present = storage.is_some();
        match phase(Step::OwnerStorage)? {
            Phase::Planned => ensure!(
                storage.as_ref() == owner.identities.get("storage"),
                "owner storage disappeared or drifted before its deletion intent"
            ),
            Phase::Verified => ensure!(
                !storage_present,
                "owner storage reappeared after verified deletion"
            ),
            Phase::Intent => {
                if storage_present {
                    ensure!(
                        storage.as_ref() == owner.identities.get("storage"),
                        "owner storage binding drifted"
                    );
                }
            }
        }
        if !dataset_present {
            ensure!(
                !storage_present,
                "storage still exists while owner dataset is absent"
            );
        }
        // Proxmox permits multiple storage IDs for the same ZFS pool path.
        // Never strand an unrelated alias when deleting our empty scaffold,
        // including recovery after our own storage entry has been removed.
        let storages = self.backend.api_get("/storage", &[]).await?;
        for storage in storages
            .as_array()
            .ok_or_else(|| anyhow!("storage inventory missing"))?
        {
            let kind = storage["type"]
                .as_str()
                .ok_or_else(|| anyhow!("storage type missing"))?;
            if kind != "zfspool" {
                continue;
            }
            let id = storage["storage"]
                .as_str()
                .ok_or_else(|| anyhow!("storage ID missing"))?;
            if id == context.storage() {
                continue;
            }
            ensure!(
                !id.is_empty()
                    && id.len() <= 128
                    && !id.contains("..")
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)),
                "unsupported storage ID; inspect before owner cleanup"
            );
            let config = self.backend.api_get(&format!("/storage/{id}"), &[]).await?;
            ensure!(
                config["type"] == "zfspool",
                "storage type changed during alias inspection"
            );
            let pool = config["pool"]
                .as_str()
                .ok_or_else(|| anyhow!("ZFS storage pool binding missing"))?;
            ensure!(
                pool != context.dataset() && !pool.starts_with(&prefix),
                "another storage ID aliases this owner dataset or a descendant; preserve it"
            );
        }
        let resources = self
            .backend
            .api_get("/cluster/resources", &[("type", "vm".into())])
            .await?;
        let resources = resources
            .as_array()
            .ok_or_else(|| anyhow!("VM inventory missing"))?;
        for resource in resources {
            let vm_id = resource["vmid"]
                .as_u64()
                .ok_or_else(|| anyhow!("invalid VM identity in inventory"))?;
            ensure!(
                resource["node"] == context.node(),
                "nonlocal VM inventory is unsupported for owner cleanup"
            );
            ensure!(
                !journal
                    .machines
                    .values()
                    .any(|machine| machine.owner == context.owner
                        && u64::from(machine.vm_id) == vm_id),
                "a historical owner VMID reappeared; investigate before account cleanup"
            );
            let kind = text(&resource["type"]);
            ensure!(
                matches!(kind.as_str(), "qemu" | "lxc"),
                "unsupported guest type during empty-owner verification"
            );
            for current in ["1", "0"] {
                let config = self
                    .backend
                    .api_get(
                        &format!("/nodes/{}/{kind}/{vm_id}/config", context.node()),
                        &[("current", current.into())],
                    )
                    .await?;
                let config = config
                    .as_object()
                    .ok_or_else(|| anyhow!("guest configuration missing"))?;
                let reference = format!("{}:", context.storage());
                let marker = format!("pve-dev-control:{}:{}:", context.environment, context.owner);
                ensure!(
                    !config.values().any(|value| value
                        .as_str()
                        .is_some_and(|value| value.contains(&reference)))
                        && !config
                            .get("description")
                            .and_then(Value::as_str)
                            .is_some_and(|description| description.contains(&marker)),
                    "guest configuration still references this owner allocation"
                );
            }
        }
        let pools = self.backend.api_get("/pools", &[]).await?;
        for pool in pools
            .as_array()
            .ok_or_else(|| anyhow!("resource pool inventory missing"))?
        {
            let id = pool["poolid"]
                .as_str()
                .ok_or_else(|| anyhow!("resource pool ID missing"))?;
            ensure!(
                valid_label(id, 64),
                "unsupported resource pool identity; inspect before owner cleanup"
            );
            let config = self.backend.api_get(&format!("/pools/{id}"), &[]).await?;
            let members = config["members"]
                .as_array()
                .ok_or_else(|| anyhow!("pool members missing"))?;
            ensure!(
                !members
                    .iter()
                    .any(|member| member["storage"] == context.storage()
                        || member["id"] == format!("storage/{}", context.storage())),
                "an unmanaged resource pool still references owner storage; detach it explicitly"
            );
        }
        if storage_present {
            let contents = self
                .backend
                .api_get(
                    &format!(
                        "/nodes/{}/storage/{}/content",
                        context.node(),
                        context.storage()
                    ),
                    &[],
                )
                .await?;
            ensure!(
                contents.as_array().is_some_and(Vec::is_empty),
                "owner storage content is not verified empty"
            );
        }
        if inspect && dataset_present {
            self.backend
                .inspect_empty_owner(
                    &context.dataset(),
                    &self
                        .state_dir
                        .join(format!("empty-owner-{}", context.operation_id)),
                )
                .await?;
            ensure!(
                self.backend
                    .zfs_get(&context.dataset(), &["mounted"])
                    .await?["mounted"]
                    == "no",
                "owner inspection did not leave dataset unmounted"
            );
        }
        Ok((storage_present, dataset_present))
    }

    pub(super) async fn run_owner_deletion_step(
        &self,
        context: &Context,
        step: Step,
        record: &StepRecord,
    ) -> Result<()> {
        let state = self.verify_empty_owner_state(context, false).await?;
        if step == Step::OwnerPreflight {
            if record.phase != Phase::Verified {
                if record.phase == Phase::Planned {
                    self.intent(context, step)?;
                }
                self.backend.trip(step, FaultPoint::BeforeEffect)?;
                self.verify_empty_owner_state(context, true).await?;
                self.backend.trip(step, FaultPoint::AfterEffect)?;
                self.update_step(context, step, |journal, record| {
                    let owner = journal
                        .owners
                        .get_mut(&context.owner)
                        .ok_or_else(|| anyhow!("owner history missing"))?;
                    owner.state = AccountState::Deleting;
                    owner.delete_operation = Some(context.operation_id.clone());
                    record.phase = Phase::Verified;
                    record.boot_id = Some(context.boot_id.clone());
                    record.identity = Some(json!({"empty":true}));
                    Ok(())
                })?;
            }
            return Ok(());
        }
        if step == Step::OwnerRelease {
            ensure!(
                !state.0 && !state.1,
                "owner scaffolding is not absent; retain admission claims"
            );
            if record.phase != Phase::Verified {
                self.backend.trip(step, FaultPoint::BeforeEffect)?;
                self.update_step(context, step, |journal, record| {
                    let owner = journal
                        .owners
                        .get_mut(&context.owner)
                        .ok_or_else(|| anyhow!("owner history missing"))?;
                    owner.state = AccountState::Deleted;
                    owner.ready = false;
                    record.phase = Phase::Verified;
                    record.boot_id = Some(context.boot_id.clone());
                    record.identity = Some(json!({"absent":true}));
                    Ok(())
                })?;
                self.backend.trip(step, FaultPoint::AfterEffect)?;
            }
            return Ok(());
        }
        let present = if step == Step::OwnerStorage {
            state.0
        } else {
            state.1
        };
        if record.phase == Phase::Verified {
            return Ok(());
        }
        if record.phase == Phase::Intent && !present {
            return self.verified(context, step, json!({"absent":true}), None);
        }
        if record.phase == Phase::Intent {
            ensure!(
                record.boot_id.as_deref() != Some(context.boot_id.as_str()),
                "same-boot owner removal intent without completion proof is ambiguous; retain claims"
            );
        } else {
            self.intent(context, step)?;
        }
        self.backend.trip(step, FaultPoint::BeforeEffect)?;
        self.verify_empty_owner_state(context, true).await?;
        if step == Step::OwnerStorage {
            self.backend
                .remove_owner_storage(&context.storage())
                .await?;
        } else {
            self.backend
                .remove_empty_owner_dataset(&context.dataset())
                .await?;
        }
        self.backend.trip(step, FaultPoint::AfterEffect)?;
        let after = self.verify_empty_owner_state(context, false).await?;
        ensure!(
            if step == Step::OwnerStorage {
                !after.0
            } else {
                !after.1
            },
            "owner removal postcondition missing"
        );
        self.verified(context, step, json!({"absent":true}), None)
    }

    pub(super) async fn verify_policy_owner(&self, context: &Context) -> Result<()> {
        let journal = self.journal()?;
        let owner = journal
            .owners
            .get(&context.owner)
            .filter(|owner| owner.ready)
            .ok_or_else(|| anyhow!("owner storage is not ready"))?;
        ensure!(
            journal.control.is_some()
                && self.observe(context, Step::Control).await? == journal.control,
            "control identity drifted during policy change"
        );
        ensure!(
            self.observe(context, Step::Storage).await?.as_ref() == owner.identities.get("storage"),
            "owner storage binding drifted during policy change"
        );
        let actual = self
            .zfs_identity(
                &context.dataset(),
                "filesystem",
                &[("org.pve-dev:owner", context.owner_marker())],
                &[],
            )
            .await?
            .ok_or_else(|| anyhow!("owner dataset missing"))?;
        let mut recorded = owner
            .identities
            .get("dataset")
            .cloned()
            .ok_or_else(|| anyhow!("owner dataset provenance missing"))?;
        recorded
            .as_object_mut()
            .ok_or_else(|| anyhow!("invalid dataset identity"))?
            .remove("quota");
        recorded.as_object_mut().unwrap().remove("reservation");
        ensure!(
            actual == recorded,
            "owner dataset GUID/creation identity changed; refusing policy update"
        );
        Ok(())
    }

    fn policy_property(context: &Context, step: Step) -> Result<&'static str> {
        let change = context
            .policy_change
            .as_ref()
            .ok_or_else(|| anyhow!("policy change missing"))?;
        let increase = change.target.budget_mib >= change.previous.budget_mib;
        Ok(match (step, increase) {
            (Step::PolicyFirst, true) | (Step::PolicySecond, false) => "quota",
            (Step::PolicySecond, true) | (Step::PolicyFirst, false) => "reservation",
            _ => bail!("not a policy property step"),
        })
    }

    async fn verify_policy_state(&self, context: &Context) -> Result<BTreeMap<String, String>> {
        self.verify_policy_owner(context).await?;
        let change = context
            .policy_change
            .as_ref()
            .ok_or_else(|| anyhow!("policy change missing"))?;
        let journal = self.journal()?;
        let job = &journal.jobs[&context.operation_id];
        let properties = self
            .backend
            .zfs_get(&context.dataset(), &["quota", "reservation", "used"])
            .await?;
        for step in [Step::PolicyFirst, Step::PolicySecond] {
            let property = Self::policy_property(context, step)?;
            let phase = job
                .steps
                .iter()
                .find(|record| record.step == step)
                .ok_or_else(|| anyhow!("policy step absent"))?
                .phase;
            let value = properties[property]
                .parse::<u64>()
                .context("invalid ZFS policy property")?;
            let old = change.previous.budget_mib * MIB;
            let target = change.target.budget_mib * MIB;
            ensure!(
                match phase {
                    Phase::Planned => value == old,
                    Phase::Intent => value == old || value == target,
                    Phase::Verified => value == target,
                },
                "unexpected {property} drift during frozen policy plan"
            );
        }
        let target_bytes = change.target.budget_mib * MIB;
        let used = properties["used"]
            .parse::<u64>()
            .context("invalid ZFS used accounting")?;
        ensure!(
            used <= target_bytes,
            "target disk budget below actual ZFS used bytes (including descendants, snapshots and thick reservations)"
        );
        let reservation = properties["reservation"].parse::<u64>()?;
        let available = self
            .backend
            .available(change.target.budget_mib > change.previous.budget_mib)
            .await?
            .parse::<u64>()?;
        if change.target.budget_mib > change.previous.budget_mib {
            ensure!(
                available >= target_bytes.saturating_sub(reservation) + SAFETY_FLOOR_MIB * MIB,
                "pool lacks target reservation plus required safety floor"
            );
        }
        let mut expected_names = BTreeSet::new();
        let mut disk = 0_u64;
        let mut unbacked_margin = 0_u64;
        let mut min_memory = 0_u64;
        let mut max_memory = 0_u64;
        let mut cores = 0_u64;
        let mut count = 0_u64;
        for machine in journal.machines.values().filter(|machine| {
            machine.owner == context.owner && machine.state != MachineState::Deleted
        }) {
            ensure!(
                machine.state == MachineState::Present,
                "owner has unsettled helper machine"
            );
            let mut vm_context = context.clone();
            vm_context.vm = Some(Vm {
                vm_id: machine.vm_id,
                owner: machine.owner.clone(),
                name: machine.profile.name.clone(),
                disk_mib: machine.profile.disk_mib,
                memory_mib: machine.profile.memory_mib,
                min_memory_mib: machine.profile.min_memory_mib,
                cores: machine.profile.cores,
                state: crate::control::protocol::VmState::Stopped,
                guest: machine.profile.guest.clone(),
            });
            self.verify_machine(&vm_context).await?;
            expected_names.insert(vm_context.root_volume());
            expected_names.insert(vm_context.cloud_init_volume());
            let mut vm_backing = 0_u64;
            for volume in [vm_context.root_volume(), vm_context.cloud_init_volume()] {
                let backing = self
                    .backend
                    .zfs_get(&volume, &["refreservation", "volsize"])
                    .await?;
                let reservation = backing["refreservation"]
                    .parse::<u64>()
                    .context("invalid thick backing reservation")?;
                ensure!(
                    reservation >= backing["volsize"].parse::<u64>()?,
                    "managed volume is not fully reserved"
                );
                vm_backing = vm_backing
                    .checked_add(reservation)
                    .ok_or_else(|| anyhow!("backing reservation accounting overflow"))?;
            }
            let vm_charge = crate::control::store::disk_charge(vm_context.vm()?);
            unbacked_margin += (vm_charge * MIB).saturating_sub(vm_backing);
            disk += vm_charge;
            min_memory += machine.profile.min_memory_mib;
            max_memory += machine.profile.memory_mib;
            cores += u64::from(machine.profile.cores);
            count += 1;
        }
        let prefix = format!("{}/", context.dataset());
        let actual_names: BTreeSet<_> = self
            .backend
            .zfs_names()
            .await?
            .into_iter()
            .filter(|name| name.starts_with(&prefix))
            .collect();
        ensure!(
            actual_names == expected_names,
            "unmanaged or missing descendants in owner allocation; refusing policy change"
        );
        // `used` includes child reservations plus snapshot/metadata growth.
        // Add the controller allowance not already backed by those reservations
        // instead of merely taking max(used, disk_charge), which loses headroom.
        // An unchanged disk budget is not a new storage admission: memory/CPU
        // edits must not freeze a valid owner merely to impose extra disk margin.
        // Actual used, thick backing and logical disk commitments remain checked.
        let additional_margin = if change.target.budget_mib == change.previous.budget_mib {
            0
        } else {
            unbacked_margin
        };
        let conservative_used = used
            .checked_add(additional_margin)
            .ok_or_else(|| anyhow!("policy usage accounting overflow"))?;
        ensure!(
            target_bytes >= conservative_used,
            "target below actual ZFS usage plus committed metadata allowance"
        );
        let target = &change.target;
        ensure!(
            target.budget_mib >= disk
                && target.min_memory_budget_mib >= min_memory
                && target.max_memory_budget_mib >= max_memory
                && u64::from(target.max_cores) >= cores
                && u64::from(target.max_vms) >= count,
            "target below helper's actual committed VM profiles"
        );
        Ok(properties)
    }

    pub(super) async fn run_policy_step(
        &self,
        context: &Context,
        step: Step,
        record: &StepRecord,
    ) -> Result<()> {
        if self.binding.physical_trial.is_some() || self.binding.managed.is_some() {
            self.check_host().await?;
        }
        // Even a remembered preflight is historical; every resumed boundary
        // rechecks exact provenance, usage, topology and allowed old/target values.
        let properties = self.verify_policy_state(context).await?;
        let change = context
            .policy_change
            .as_ref()
            .ok_or_else(|| anyhow!("policy change missing"))?;
        if step == Step::PolicyPreflight {
            if record.phase != Phase::Verified {
                self.verified(
                    context,
                    step,
                    json!({"checked":true}),
                    Some(json!({"dataset":context.dataset(),"properties":properties})),
                )?;
            }
            return Ok(());
        }
        if step == Step::PolicyCommit {
            if record.phase != Phase::Verified {
                let target = (change.target.budget_mib * MIB).to_string();
                ensure!(
                    properties["quota"] == target && properties["reservation"] == target,
                    "target storage policy not verified"
                );
                self.backend.trip(step, FaultPoint::BeforeEffect)?;
                self.update_step(context, step, |journal, record| {
                    let owner = journal
                        .owners
                        .get_mut(&context.owner)
                        .ok_or_else(|| anyhow!("owner missing"))?;
                    owner.budget_mib = change.target.budget_mib;
                    owner.policy_revision = change.target.policy_revision;
                    owner.policy = Some(change.target.policy());
                    let identity = owner
                        .identities
                        .get_mut("dataset")
                        .and_then(Value::as_object_mut)
                        .ok_or_else(|| anyhow!("dataset identity missing"))?;
                    identity.insert("quota".into(), json!(target));
                    identity.insert("reservation".into(), json!(target));
                    record.phase = Phase::Verified;
                    record.boot_id = Some(context.boot_id.clone());
                    record.identity =
                        Some(json!({"policy_revision":change.target.policy_revision}));
                    Ok(())
                })?;
                self.backend.trip(step, FaultPoint::AfterEffect)?;
            }
            return Ok(());
        }
        let property = Self::policy_property(context, step)?;
        let target = change.target.budget_mib * MIB;
        let current = properties[property].parse::<u64>()?;
        match record.phase {
            Phase::Verified => return Ok(()),
            Phase::Planned => {
                self.intent(context, step)?;
            }
            Phase::Intent if current != target => ensure!(
                record.boot_id.as_deref() != Some(context.boot_id.as_str()),
                "same-boot policy intent without a verified effect is ambiguous; blocked pending investigation"
            ),
            Phase::Intent => {}
        }
        if current != target {
            self.backend.trip(step, FaultPoint::BeforeEffect)?;
            self.verify_policy_state(context).await?;
            self.backend
                .set_policy_property(&context.dataset(), property, target)
                .await?;
            self.backend.trip(step, FaultPoint::AfterEffect)?;
        }
        let actual = self.verify_policy_state(context).await?;
        ensure!(
            actual[property] == target.to_string(),
            "policy property effect not verified"
        );
        self.verified(context, step, json!({property:target.to_string()}), None)
    }
}
