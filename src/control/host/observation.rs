//! Live resource identity and ownership checks before and after effects.

use super::*;

impl Host {
    pub(super) async fn zfs_identity(
        &self,
        name: &str,
        kind: &str,
        expected: &[(&str, String)],
        extra: &[&str],
    ) -> Result<Option<Value>> {
        if !self.backend.zfs_names().await?.contains(name) {
            return Ok(None);
        }
        let mut keys = vec!["type", "guid", "createtxg"];
        keys.extend(expected.iter().map(|(key, _)| *key));
        keys.extend(extra);
        let values = self.backend.zfs_get(name, &keys).await?;
        ensure!(values["type"] == kind, "{name} is not a {kind}");
        for (key, value) in expected {
            ensure!(
                &values[*key] == value,
                "{name} {key} is {:?}, expected {value:?}; refusing to adopt or overwrite drift",
                values[*key]
            );
        }
        let identity: serde_json::Map<String, Value> = keys
            .iter()
            .filter(|key| **key != "type")
            .map(|key| (key.to_string(), Value::String(values[*key].clone())))
            .collect();
        Ok(Some(Value::Object(identity)))
    }

    pub(super) async fn vm_present(&self, context: &Context) -> Result<bool> {
        let resources = self
            .backend
            .api_get("/cluster/resources", &[("type", "vm".into())])
            .await?;
        let resources = resources
            .as_array()
            .ok_or_else(|| anyhow!("unexpected cluster resource listing"))?;
        let mut present = false;
        for resource in resources {
            if resource["vmid"].as_u64() == Some(u64::from(context.vm_id())) {
                ensure!(
                    resource["type"] == "qemu" && resource["node"] == context.node(),
                    "VMID {} is not a QEMU guest on {NODE}",
                    context.vm_id()
                );
                present = true;
            }
        }
        Ok(present)
    }

    pub(super) async fn vm_config(
        &self,
        context: &Context,
        require_protection: bool,
    ) -> Result<Option<Value>> {
        if !self.vm_present(context).await? {
            return Ok(None);
        }
        let config = self
            .backend
            .api_get(&format!("{}/config", context.vm_path()), &[])
            .await?;
        let map = config
            .as_object()
            .ok_or_else(|| anyhow!("VM configuration is not an object"))?;
        let pinned = self
            .journal()?
            .machines
            .get(&context.vm_id())
            .and_then(|m| m.pinned_config.clone());
        if let Some(pinned) = pinned {
            ensure!(
                normalized_pinned_config(&config)? == normalized_pinned_config(&pinned)?,
                "enrolled VM configuration drifted"
            );
            ensure!(
                attachment_bytes(&text(&config["scsi0"]))? == context.vm()?.disk_mib * MIB,
                "enrolled root attachment size differs from its admitted profile"
            );
            if config.get("lock").is_some_and(|v| !v.is_null()) {
                let migration_owned = context.kind == JobKind::Migration
                    && self
                        .journal()?
                        .migrations
                        .get(&context.operation_id)
                        .is_some_and(|r| {
                            let id = if r.role == crate::control::migration::Role::Source {
                                r.plan.source_vm_id
                            } else {
                                r.plan.target_vm_id
                            };
                            id == context.vm_id() && !r.phase.terminal()
                        });
                ensure!(
                    text(&config["lock"]) == "migrate"
                        && (matches!(context.kind, JobKind::ShrinkVm | JobKind::GrowVm)
                            || migration_owned),
                    "enrolled VM has an unowned lock"
                );
            }
            if require_protection {
                let expected = context.adopted().map_or("1".into(), |a| {
                    let value = text(&a.configuration["protection"]);
                    if value.is_empty() { "0".into() } else { value }
                });
                let actual = text(&config["protection"]);
                ensure!(
                    (if actual.is_empty() { "0" } else { &actual }) == expected,
                    "enrolled VM protection is disabled"
                );
            }
            ensure!(
                text(&config["smbios1"]).starts_with("uuid="),
                "enrolled VM lacks its SMBIOS identity"
            );
            return Ok(Some(config));
        }
        let expected_config = context.expected_config()?;
        for key in map.keys() {
            if context.vm()?.guest.is_some()
                && (key.starts_with("ci")
                    || key.starts_with("ipconfig")
                    || matches!(key.as_str(), "sshkeys" | "nameserver" | "searchdomain"))
            {
                ensure!(
                    expected_config.iter().any(|(expected, _)| *expected == key),
                    "VM {} has an unpinned cloud-init setting {key}; refusing",
                    context.vm_id()
                );
            }
            ensure!(
                !FORBIDDEN_KEYS.contains(&key.as_str())
                    || (key == "lock"
                        && config[key] == "migrate"
                        && (matches!(context.kind, JobKind::ShrinkVm | JobKind::GrowVm)
                            || (context.kind == JobKind::Migration
                                && self
                                    .journal()?
                                    .migrations
                                    .get(&context.operation_id)
                                    .is_some_and(|r| {
                                        (if r.role == crate::control::migration::Role::Source {
                                            r.plan.source_vm_id
                                        } else {
                                            r.plan.target_vm_id
                                        }) == context.vm_id()
                                            && !r.phase.terminal()
                                    })))),
                "VM {} has forbidden or locked configuration key {key}; investigate",
                context.vm_id()
            );
            ensure!(
                !is_device(key) || context.managed_devices().contains(key),
                "VM {} has unmanaged device {key}; refusing",
                context.vm_id()
            );
        }
        for (key, expected) in expected_config {
            let mut actual = text(&config[key]);
            if key == "memory" {
                actual = actual.trim_start_matches("current=").to_string();
            }
            if key == "description" {
                actual = actual.trim().to_string();
            }
            ensure!(
                actual == expected,
                "VM {} {key} is {actual:?}, expected {expected:?}; refusing ownership or profile drift",
                context.vm_id()
            );
        }
        if require_protection {
            ensure!(
                text(&config["protection"]) == "1",
                "VM {} protection is disabled",
                context.vm_id()
            );
        }
        ensure!(
            text(&config["smbios1"]).starts_with("uuid="),
            "VM {} lacks an SMBIOS UUID identity",
            context.vm_id()
        );
        Ok(Some(config))
    }

    pub(super) async fn managed_config(
        &self,
        context: &Context,
        require_protection: bool,
    ) -> Result<Value> {
        self.vm_config(context, require_protection)
            .await?
            .ok_or_else(|| anyhow!("managed VM {} disappeared", context.vm_id()))
    }

    pub(super) fn recorded_uuid(&self, context: &Context) -> Result<String> {
        let journal = self.journal()?;
        let machine = journal
            .machines
            .get(&context.vm_id())
            .ok_or_else(|| anyhow!("machine history missing"))?;
        Ok(text(
            &machine
                .identities
                .get(Step::Vm.name())
                .ok_or_else(|| anyhow!("VM identity missing"))?["smbios1"],
        ))
    }

    pub(super) async fn status(&self, context: &Context) -> Result<String> {
        let status = self
            .backend
            .api_get(&format!("{}/status/current", context.vm_path()), &[])
            .await?;
        ensure!(
            status.get("lock").is_none_or(Value::is_null),
            "VM {} has an outstanding Proxmox lock; investigate",
            context.vm_id()
        );
        Ok(text(&status["status"]))
    }

    pub(super) async fn observe(&self, context: &Context, step: Step) -> Result<Option<Value>> {
        self.observe_with_protection(context, step, true).await
    }

    pub(super) async fn observe_with_protection(
        &self,
        context: &Context,
        step: Step,
        require_protection: bool,
    ) -> Result<Option<Value>> {
        match step {
            Step::Control => {
                self.zfs_identity(
                    &context.control_dataset(),
                    "filesystem",
                    &[("org.pve-dev:control", context.control_marker())],
                    &[],
                )
                .await
            }
            Step::Dataset => {
                let bytes = (context.budget_mib * MIB).to_string();
                self.zfs_identity(
                    &context.dataset(),
                    "filesystem",
                    &[
                        ("org.pve-dev:owner", context.owner_marker()),
                        ("quota", bytes.clone()),
                        ("reservation", bytes),
                    ],
                    &[],
                )
                .await
            }
            Step::Storage => {
                let storages = self.backend.api_get("/storage", &[]).await?;
                let listed = storages
                    .as_array()
                    .ok_or_else(|| anyhow!("unexpected storage listing"))?
                    .iter()
                    .any(|entry| entry["storage"] == context.storage());
                if !listed {
                    return Ok(None);
                }
                let entry = self
                    .backend
                    .api_get(&format!("/storage/{}", context.storage()), &[])
                    .await?;
                let sparse = match text(&entry["sparse"]) {
                    value if value.is_empty() => "0".to_string(),
                    value => value,
                };
                ensure!(
                    text(&entry["type"]) == "zfspool"
                        && text(&entry["pool"]) == context.dataset()
                        && text(&entry["content"]) == "images"
                        && sparse == "0",
                    "storage {} does not target exactly {} as thick image storage; refusing",
                    context.storage(),
                    context.dataset()
                );
                let nodes = text(&entry["nodes"]);
                ensure!(
                    nodes.is_empty() || nodes == context.node(),
                    "storage {} node restriction drifted",
                    context.storage()
                );
                ensure!(
                    text(&entry["disable"]).is_empty() || text(&entry["disable"]) == "0",
                    "storage {} is disabled",
                    context.storage()
                );
                Ok(Some(
                    json!({"storage": context.storage(), "type": "zfspool", "pool": context.dataset(), "content": "images", "sparse": sparse}),
                ))
            }
            Step::Vm => {
                let Some(config) = self.vm_config(context, require_protection).await? else {
                    return Ok(None);
                };
                if self
                    .journal()?
                    .machines
                    .get(&context.vm_id())
                    .is_some_and(|m| m.pinned_config.is_some())
                {
                    return Ok(Some(
                        json!({"smbios1":text(&config["smbios1"]),"vmgenid":text(&config["vmgenid"]),"configuration":normalized_pinned_config(&config)?}),
                    ));
                }
                let mut identity = serde_json::Map::new();
                for key in ["smbios1", "vmgenid"] {
                    identity.insert(key.into(), Value::String(text(&config[key])));
                }
                for (key, expected) in context.expected_config()? {
                    identity.insert(key.into(), Value::String(expected));
                }
                Ok(Some(Value::Object(identity)))
            }
            Step::Volume => {
                let size = context.vm()?.disk_mib * MIB;
                let identity = self
                    .zfs_identity(
                        &context.root_volume(),
                        "volume",
                        &[
                            ("org.pve-dev:owner", context.vm_marker()),
                            ("volsize", size.to_string()),
                        ],
                        &[],
                    )
                    .await?;
                if identity.is_some() {
                    let reservation: u64 = self
                        .backend
                        .zfs_get(&context.root_volume(), &["refreservation"])
                        .await?["refreservation"]
                        .parse()
                        .unwrap_or_default();
                    ensure!(
                        reservation >= size,
                        "{} is not thick-provisioned",
                        context.root_volume()
                    );
                }
                Ok(identity)
            }
            Step::Attach => {
                let config = self.managed_config(context, require_protection).await?;
                let Some(attachment) = config.get("scsi0").map(text) else {
                    return Ok(None);
                };
                let reference = format!("{}:{}", context.storage(), context.root_name());
                ensure!(
                    attachment.split(',').next() == Some(reference.as_str()),
                    "scsi0 is attached to an unexpected volume; refusing"
                );
                ensure!(text(&config["boot"]) == "order=scsi0", "boot order drifted");
                Ok(Some(json!({"scsi0": attachment, "boot": "order=scsi0"})))
            }
            Step::Image => {
                let vm = context.vm()?;
                let guest = vm
                    .guest
                    .as_ref()
                    .ok_or_else(|| anyhow!("guest specification missing"))?;
                let properties = self
                    .backend
                    .zfs_get(
                        &context.root_volume(),
                        &["org.pve-dev:image", "guid", "createtxg"],
                    )
                    .await?;
                let marker = &properties["org.pve-dev:image"];
                if marker == "-" {
                    return Ok(None);
                }
                ensure!(
                    marker == &guest.image_sha256,
                    "root disk image provenance drifted"
                );
                Ok(Some(
                    json!({"image_sha256": marker, "guid": properties["guid"], "createtxg": properties["createtxg"]}),
                ))
            }
            Step::CloudInit => {
                let config = self.managed_config(context, require_protection).await?;
                let Some(attachment) = config.get("ide2").map(text) else {
                    return Ok(None);
                };
                let expected = format!(
                    "{}:{},media=cdrom",
                    context.storage(),
                    context.cloud_init_name()
                );
                ensure!(
                    attachment == expected
                        || (attachment.strip_suffix(",size=4M") == Some(expected.as_str())),
                    "ide2 attachment {attachment:?} is not the managed cloud-init drive"
                );
                let volume = self
                    .zfs_identity(&context.cloud_init_volume(), "volume", &[], &["volsize"])
                    .await?
                    .ok_or_else(|| anyhow!("attached cloud-init volume is missing"))?;
                Ok(Some(
                    json!({"ide2": expected, "guid": volume["guid"], "createtxg": volume["createtxg"], "volsize": volume["volsize"]}),
                ))
            }
            Step::Start | Step::Stop | Step::Shutdown => {
                let state = self.status(context).await?;
                ensure!(
                    state == "running" || state == "stopped",
                    "VM {} has unexpected status {state:?}",
                    context.vm_id()
                );
                let wanted = if step == Step::Start {
                    "running"
                } else {
                    "stopped"
                };
                Ok((state == wanted).then(|| json!({"status": state})))
            }
            Step::Unprotect => {
                let config = self.managed_config(context, false).await?;
                ensure!(
                    text(&config["smbios1"]) == self.recorded_uuid(context)?,
                    "VM {} identity changed; refusing",
                    context.vm_id()
                );
                Ok((text(&config["protection"]) != "1").then(|| json!({"protection": "0"})))
            }
            Step::Destroy => {
                if let Some(config) = self.vm_config(context, false).await? {
                    ensure!(
                        text(&config["smbios1"]) == self.recorded_uuid(context)?,
                        "VM {} identity changed; refusing",
                        context.vm_id()
                    );
                    return Ok(None);
                }
                let names = self.backend.zfs_names().await?;
                ensure!(
                    !names.contains(&context.root_volume())
                        && !names.contains(&context.cloud_init_volume()),
                    "VM {} is absent but its managed volumes remain; investigate",
                    context.vm_id()
                );
                Ok(Some(json!({"absent": true})))
            }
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
                bail!("journal-only step has no observation")
            }
        }
    }

    pub(super) async fn verify_owner(&self, context: &Context) -> Result<()> {
        if context.adopted().is_some() {
            return self.verify_adopted_allocation(context).await;
        }
        if context.kind == JobKind::UpdateUserPolicy {
            return self.verify_policy_owner(context).await;
        }
        let journal = self.journal()?;
        let owner = journal
            .owners
            .get(&context.owner)
            .filter(|owner| owner.ready)
            .ok_or_else(|| anyhow!("owner storage is not verified ready"))?;
        ensure!(
            journal.control.is_some()
                && self.observe(context, Step::Control).await? == journal.control,
            "control dataset disappeared or drifted"
        );
        for step in [Step::Dataset, Step::Storage] {
            ensure!(
                self.observe(context, step).await?.as_ref() == owner.identities.get(step.name()),
                "owner {} disappeared or drifted; refusing",
                step.name()
            );
        }
        Ok(())
    }

    pub(super) async fn verify_machine(&self, context: &Context) -> Result<()> {
        self.verify_machine_with_protection(context, true).await
    }

    pub(super) async fn verify_machine_with_protection(
        &self,
        context: &Context,
        require_protection: bool,
    ) -> Result<()> {
        self.verify_owner(context).await?;
        if context.adopted().is_some() {
            self.verify_adopted_volumes(context).await?;
            self.managed_config(context, require_protection).await?;
            if context.kind == JobKind::Delete {
                self.verify_adopted_deletion(context).await?;
            }
            return Ok(());
        }
        let journal = self.journal()?;
        let machine = journal
            .machines
            .get(&context.vm_id())
            .ok_or_else(|| anyhow!("machine history missing"))?;
        let mut steps = vec![Step::Vm, Step::Volume, Step::Attach, Step::CloudInit];
        if context.vm()?.guest.is_some() {
            steps.push(Step::Image);
        }
        for step in steps {
            let recorded = machine
                .identities
                .get(step.name())
                .ok_or_else(|| anyhow!("managed {} identity was never recorded", step.name()))?;
            ensure!(
                self.observe_with_protection(context, step, require_protection)
                    .await?
                    .as_ref()
                    == Some(recorded),
                "managed {} disappeared or drifted; refusing",
                step.name()
            );
        }
        let config = self.managed_config(context, require_protection).await?;
        let expected = machine
            .pinned_config
            .as_ref()
            .map_or_else(|| context.managed_devices(), devices);
        ensure!(
            devices(&config) == expected,
            "VM {} device set differs from the managed set",
            context.vm_id()
        );
        Ok(())
    }

    // A previously verified step is historical evidence, not authority to act
    // on whatever now occupies a VMID. Recheck every identity at reconciliation
    // and effect boundaries, including deletion after protection was removed.
    pub(super) async fn verify_effect_target(&self, context: &Context, step: Step) -> Result<()> {
        if self.binding.physical_trial.is_some() || self.binding.managed.is_some() {
            self.check_host().await?;
        }
        match step {
            Step::Start | Step::Stop | Step::Shutdown => self.verify_machine(context).await,
            Step::Unprotect | Step::Destroy => {
                self.verify_owner(context).await?;
                if step == Step::Destroy && !self.vm_present(context).await? {
                    // observe(Destroy) still requires both managed volumes to
                    // be absent; only an existing durable intent can accept it.
                    return Ok(());
                }
                if context.adopted().is_some() {
                    self.verify_adopted_deletion(context).await?;
                }
                self.verify_machine_with_protection(context, false).await?;
                ensure!(
                    self.status(context).await? == "stopped",
                    "VM restarted during deletion; refusing to unprotect or destroy it"
                );
                if step == Step::Destroy {
                    let config = self.managed_config(context, false).await?;
                    ensure!(
                        matches!(text(&config["protection"]).as_str(), "0" | ""),
                        "VM protection changed before destruction; refusing"
                    );
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub(super) async fn preflight(&self, context: &Context, record: &StepRecord) -> Result<()> {
        if record.phase == Phase::Verified {
            return Ok(());
        }
        self.verify_owner(context).await?;
        if context.vm()?.guest.is_some() {
            self.backend.check_image(context.vm()?).await?;
        }
        ensure!(
            !self.vm_present(context).await?,
            "VMID {} already exists on the host without helper provenance; refusing adoption",
            context.vm_id()
        );
        let prefix = format!("vm-{}-", context.vm_id());
        let collisions: Vec<String> = self
            .backend
            .zfs_names()
            .await?
            .into_iter()
            .filter(|name| {
                name.rsplit('/')
                    .next()
                    .is_some_and(|base| base.starts_with(&prefix))
            })
            .collect();
        ensure!(
            collisions.is_empty(),
            "volumes for VMID {} already exist ({}); refusing",
            context.vm_id(),
            collisions.join(", ")
        );
        self.verified(
            context,
            Step::Preflight,
            json!({"vm_absent": true}),
            Some(json!({"vm_absent": true, "volumes_absent": true, "boot_id": context.boot_id})),
        )
    }
}
