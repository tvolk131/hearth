//! Offline recovery never opens a dirty original for writing. Compare complete
//! logical state, including the audit trail and request tombstones. A matching
//! comparison alone is never authority to resume work against real resources.
use std::{fs::File, path::PathBuf};

use serde_json::{Value, json};

use super::*;
use crate::control::{protocol::Role, transport::Network};

#[derive(Clone, Copy, Serialize)]
pub struct StoppedPair<'a> {
    pub controller: &'a Path,
    pub helper: &'a Path,
    pub simulated_world: Option<&'a Path>,
}

type Locks = (Database, Database);

impl StoppedPair<'_> {
    fn paths(&self) -> Result<(PathBuf, PathBuf)> {
        directory(self.controller)?;
        directory(self.helper)?;
        let controller = self.controller.join("state.redb");
        let helper = self.helper.join("host-journal.redb");
        regular(&controller)?;
        regular(&helper)?;
        Ok((controller, helper))
    }

    pub(super) fn lock(&self) -> Result<Locks> {
        ensure_not_quarantined(self.controller)?;
        ensure_not_quarantined(self.helper)?;
        let (controller, helper) = self.paths()?;
        Ok((
            open_unrepaired(&controller).context("controller must be stopped")?,
            open_unrepaired(&helper).context("helper must be stopped")?,
        ))
    }

    pub(super) fn payload(&self, locks: &Locks, pins: &Pins) -> Result<Payload> {
        ensure!(
            read(&self.controller.join("initialized"))? == b"controller-v1\n",
            "controller initialization incomplete"
        );
        ensure!(
            read(&self.helper.join("initialized"))? == format!("{}\n", pins.environment).as_bytes(),
            "helper initialization incomplete"
        );
        let payload = Payload {
            schema: 1,
            created_at: crate::control::store::now(),
            config: serde_json::from_slice(&read(&self.controller.join("config.json"))?)?,
            identity: read(&self.controller.join("identity.key"))?,
            catalog: read_live_catalog(&locks.0)?,
            journal: read_live_journal(&locks.1)?,
            simulated_world: self
                .simulated_world
                .map(|path| -> Result<World> { Ok(serde_json::from_slice(&read(path)?)?) })
                .transpose()?,
        };
        validate(&payload, pins)?;
        Ok(payload)
    }

    /// Take the same exclusive file locks as redb's Unix backend before copying
    /// either file. Normal opens may perform native recovery on the copies only.
    /// Do not create a service-shaped state directory or initialize a missing DB.
    pub fn recover_offline(
        &self,
        output: &Path,
        pins: &Pins,
        external_effects_quiesced: bool,
    ) -> Result<Receipt> {
        ensure!(
            external_effects_quiesced,
            "explicit external-effects quiescence assertion required"
        );
        ensure_not_quarantined(self.controller)?;
        ensure_not_quarantined(self.helper)?;
        let (controller, helper) = self.paths()?;
        let lock = |path| -> Result<File> {
            let file = File::open(path)?;
            file.try_lock()
                .context("both services must be stopped and exclusive locking supported")?;
            Ok(file)
        };
        let mut controller = lock(controller)?;
        let mut helper = lock(helper)?;
        new_directory(output)?;
        let copies = output.join("native-recovery");
        new_directory(&copies)?;
        write(
            &copies.join(QUARANTINE),
            b"Database working copies only. Never install or serve.\n",
        )?;
        let cold_copy = |original: &mut File, name: &str| -> Result<PathBuf> {
            let path = copies.join(name);
            let mut copy = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            ensure!(
                std::io::copy(original, &mut copy)? == original.metadata()?.len(),
                "incomplete cold copy"
            );
            copy.sync_all()?;
            Ok(path)
        };
        let catalog = cold_copy(&mut controller, "controller.redb")?;
        let journal = cold_copy(&mut helper, "helper.redb")?;
        File::open(&copies)?.sync_all()?;
        // Drop both normal opens before demanding the exact same strict,
        // non-repairing reads and pair validation used by ordinary backup.
        drop(Database::open(&catalog).context("native controller recovery failed on copy")?);
        drop(Database::open(&journal).context("native helper recovery failed on copy")?);
        let locks = (open_unrepaired(&catalog)?, open_unrepaired(&journal)?);
        let bundle = export(self.payload(&locks, pins)?)?;
        write_bundle(&output.join("bundle.json"), &bundle)?;
        Ok(receipt(&bundle, pins, false))
    }
}

/// Paths and independent pins for one quarantined restoration. With no surviving
/// originals the report is historical evidence only.
pub struct RestoreReview<'a> {
    pub bundle: &'a Path,
    pub restored: &'a Path,
    pub pins: &'a Pins,
    pub expected_bundle: &'a str,
    pub current: Option<StoppedPair<'a>>,
}

#[derive(Debug, Serialize)]
pub struct Review {
    pub review_sha256: String,
    pub evidence: Value,
}

impl RestoreReview<'_> {
    /// Check the bytes actually installed by restore, including both databases,
    /// before using the pinned bundle as evidence. Keep all locks through use.
    fn checked<T>(&self, action: impl FnOnce(Bundle, Review) -> Result<T>) -> Result<T> {
        let bundle = load(self.bundle, self.pins, self.expected_bundle)?;
        let controller = self.restored.join("controller");
        let helper = self.restored.join("helper");
        let world = self.restored.join("simulated-world.json");
        directory(self.restored)?;
        for dir in [self.restored, &controller, &helper] {
            regular(&dir.join(QUARANTINE))
                .context("missing or unsafe restore quarantine marker")?;
        }
        ensure!(
            read(&self.restored.join("restore-receipt.json"))?
                == serde_json::to_vec_pretty(&receipt(&bundle, self.pins, true))?,
            "restore receipt differs from pinned bundle"
        );
        let staged = StoppedPair {
            controller: &controller,
            helper: &helper,
            simulated_world: bundle
                .payload
                .simulated_world
                .as_ref()
                .map(|_| world.as_path()),
        };
        let (catalog, journal) = staged.paths()?;
        let staged_locks = (open_unrepaired(&catalog)?, open_unrepaired(&journal)?);
        compare(staged, &staged_locks, &bundle, self.pins)
            .context("quarantined restore changed")?;
        let current_locks = self.current.map(|source| source.lock()).transpose()?;
        if let (Some(source), Some(locks)) = (self.current, &current_locks) {
            if let Some(path) = source.simulated_world {
                // The staged and current files also pass regular() when read.
                // Check before comparing prefixes and reject filesystem aliases.
                regular(path)?;
                let current = fs::metadata(path)?;
                let restored = fs::metadata(&world)?;
                ensure!(
                    !path.starts_with(self.restored)
                        && !path.starts_with(self.bundle)
                        && (current.dev(), current.ino()) != (restored.dev(), restored.ino()),
                    "supply the independent current simulation, not a restored world"
                );
            }
            compare(source, locks, &bundle, self.pins)
                .context("stale backup or changed current state")?;
        }

        let evidence = evidence(&bundle, self)?;
        let review = Review {
            review_sha256: sha(&evidence)?,
            evidence,
        };
        action(bundle, review)
    }

    pub fn review(&self) -> Result<Review> {
        self.checked(|_, review| Ok(review))
    }
}

fn compare(source: StoppedPair<'_>, locks: &Locks, bundle: &Bundle, pins: &Pins) -> Result<()> {
    let mut candidate = source.payload(locks, pins)?;
    // An older decoder can otherwise discard an unfamiliar external effect.
    if let Some(world) = source.simulated_world {
        ensure!(
            serde_json::from_slice::<Value>(&read(world)?)?
                == serde_json::to_value(&candidate.simulated_world)?,
            "unknown or changed simulated world fields"
        );
    }
    // A second export time is the ONLY allowed difference.
    candidate.created_at = bundle.payload.created_at;
    ensure!(
        sha(&candidate.catalog.devices)? == sha(&bundle.payload.catalog.devices)?,
        "device enrollment or revocation records differ"
    );
    ensure!(
        sha(&candidate)? == bundle.payload_sha256,
        "configuration, full catalog, journal or simulated world differs from pinned bundle"
    );
    Ok(())
}

fn evidence(bundle: &Bundle, review: &RestoreReview<'_>) -> Result<Value> {
    let p = &bundle.payload;
    let c = &p.catalog;
    let j = &p.journal;
    // Exclude private identity bytes, user keys, job payloads, audit details
    // and device labels from stdout. The report is still sensitive metadata.
    let devices: Vec<_> = c
        .devices
        .iter()
        .map(|(id, d)| {
            json!({
                "endpoint_id":id, "user_id":d.user_id, "revoked":d.revoked
            })
        })
        .collect();
    let operations: Vec<_> = c
        .operations
        .values()
        .map(|r| {
            json!({
                "operation_id":r.public.operation_id, "kind":r.public.kind, "vm_id":r.public.vm_id,
                "status":r.public.status, "request_id":r.public.request_id
            })
        })
        .collect();
    let mut jobs = Vec::with_capacity(j.jobs.len());
    for (id, job) in &j.jobs {
        let steps: Vec<_> = job
            .steps
            .iter()
            .filter(|s| s.upid.is_some() || s.phase == host::Phase::Intent)
            .map(|s| {
                json!({
                    "step": s.step, "phase": s.phase, "upid": s.upid, "boot_id": s.boot_id
                })
            })
            .collect();
        jobs.push(json!({
            "operation_id": id, "status": job.status, "fingerprint": job.fingerprint,
            "tasks_and_intents": steps
        }));
    }
    let mut machines = Vec::with_capacity(j.machines.len());
    for m in j.machines.values() {
        let vm = m.identities.get("vm");
        let guids: std::collections::BTreeMap<_, _> = m
            .identities
            .iter()
            .filter_map(|(name, identity)| Some((name, identity.get("guid")?)))
            .collect();
        // Adopted disks are pinned in the root binding, outside the job receipts.
        let adopted = c
            .binding
            .managed
            .as_ref()
            .and_then(|b| b.adopted(m.vm_id))
            .map(|a| {
                json!({
                    "dataset": a.dataset, "storage": a.storage,
                    "dataset_guid": a.dataset_properties.get("guid"),
                    "root_guid": a.root_properties.get("guid"),
                    "cloud_init_guid": a.cloud_init_properties.get("guid"),
                    "retired": m.allocation_retired()
                })
            });
        machines.push(json!({
            "vm_id": m.vm_id, "owner": m.owner, "state": m.state,
            "identities_sha256": sha(&m.identities)?,
            "smbios1": vm.and_then(|v| v.get("smbios1")),
            "vmgenid": vm.and_then(|v| v.get("vmgenid")),
            "dataset_guids": guids, "adopted": adopted
        }));
    }
    let simulation_blocker = simulation_admin(p)
        .err()
        .map(|e| e.to_string())
        .or_else(|| {
            review
                .current
                .is_none()
                .then(|| "no independent current pair".into())
        });
    Ok(json!({
        "schema": 1, "bundle_sha256": bundle.payload_sha256, "pins": review.pins,
        "restored": serde_json::to_value(review.restored)?,
        "compared_with": serde_json::to_value(review.current)?,
        "backend": p.config.binding.backend, "controller_revision": c.revision,
        "helper_sequence": j.sequence, "catalog_sha256": sha(c)?, "journal_sha256": sha(j)?,
        "devices": devices, "operations": operations, "jobs": jobs,
        "control": j.control, "owners": j.owners, "machines": machines,
        "migrations": c.migrations.keys().collect::<Vec<_>>(),
        "quarantined": true, "activates_workers": false, "physical_activation_supported": false,
        "physical_resources_verified": false, "external_revocations_verified": false,
        "simulation_blocker": simulation_blocker
    }))
}

/// A deliberately small independently checkable world. There is no inference
/// from matching journals that arbitrary VM contents, task outcomes or
/// migration peers are current. Reconstruct the expected empty simulator in
/// memory and require the entire external file and bootstrap receipts to agree.
fn simulation_admin(p: &Payload) -> Result<&str> {
    let world = p
        .simulated_world
        .as_ref()
        .context("physical backends must remain quarantined")?;
    let c = &p.catalog;
    let j = &p.journal;
    ensure!(
        p.config.network == Network::Loopback
            && p.config.migration_network.unwrap_or(Network::Loopback) == Network::Loopback,
        "simulation requires loopback transport"
    );
    ensure!(
        c.operations
            .values()
            .all(|r| r.public.status == OperationStatus::Verified)
            && j.jobs
                .values()
                .all(|r| r.status == OperationStatus::Verified),
        "unsettled or unverified work cannot be activated"
    );
    ensure!(
        c.schema == 1
            && j.schema == 1
            && j.sequence == 1
            && c.users.len() == 1
            && j.owners.len() == 1
            && c.operations.len() == 1
            && c.requests.len() == 1
            && j.jobs.len() == 1
            && c.vms.is_empty()
            && j.machines.is_empty()
            && c.disk_shrinks.is_empty()
            && j.disk_shrinks.is_empty()
            && c.disk_growths.is_empty()
            && c.migrations.is_empty()
            && j.migrations.is_empty()
            && c.enrollment_plans.is_empty()
            && c.enrollments.is_empty()
            && c.retired_allocations.is_empty()
            && c.pending_retirements.is_empty(),
        "only a bootstrap-only simulator without VM or transfer history can be activated"
    );
    let user = c
        .users
        .get("erin")
        .context("simulated bootstrap administrator absent")?;
    let owner = j
        .owners
        .get("erin")
        .context("simulated bootstrap owner absent")?;
    let id = c
        .requests
        .get("erin/bootstrap")
        .context("bootstrap request absent")?;
    let op = c.operations.get(id).context("bootstrap operation absent")?;
    let job = j.jobs.get(id).context("bootstrap job absent")?;
    ensure!(
        user.role == Role::Admin
            && user.user_id == "erin"
            && user.ready
            && user.state == AccountState::Active
            && user.policy_revision == 0
            && owner.policy_revision == 0
            && owner.user_id == user.user_id
            && owner.ready
            && owner.state == AccountState::Active
            && owner.delete_operation.is_none()
            && owner.operation_id == *id
            && owner.budget_mib == user.budget_mib
            && owner.policy == Some(user.policy())
            && op.public.request_id == "bootstrap"
            && op.public.kind == JobKind::EnsureUser
            && job.job.kind == JobKind::EnsureUser
            && job.job.owner.user_id == user.user_id
            && job.job.owner.role == Role::Admin
            && job.job.owner.policy() == user.policy()
            && job.retry.is_none()
            && job.failure.is_none()
            && job.error.is_none()
            && job
                .steps
                .iter()
                .map(|s| s.step)
                .eq(host::validate(&job.job)?.iter().copied())
            && job
                .steps
                .iter()
                .all(|s| s.phase == host::Phase::Verified && s.upid.is_none()),
        "bootstrap account or effect proof differs"
    );
    let mut active = c.devices.iter().filter(|(_, d)| !d.revoked);
    let (admin, device) = active.next().context("no active bootstrap device")?;
    ensure!(
        active.next().is_none()
            && device.user_id == user.user_id
            && admin.parse::<iroh::EndpointId>()?.to_string() == *admin,
        "one independently pinned active administrator device required"
    );

    let env = &c.binding.environment;
    let mut expected = World::new(env);
    let control = host::CONTROL_DATASET;
    let dataset = format!("{control}/{}", user.user_id);
    let storage = format!("ctl-{}", user.user_id);
    let bytes = user
        .budget_mib
        .checked_mul(host::MIB)
        .context("invalid bootstrap quota")?
        .to_string();
    expected.zfs_create(
        control,
        None,
        &[
            ("org.pve-dev:control", format!("pve-dev-control:{env}")),
            ("mountpoint", "none".into()),
        ],
    )?;
    expected.zfs_create(
        &dataset,
        None,
        &[
            (
                "org.pve-dev:owner",
                format!("pve-dev-control:{env}:{}", user.user_id),
            ),
            ("quota", bytes.clone()),
            ("reservation", bytes),
            ("mountpoint", "none".into()),
        ],
    )?;
    let mut entry =
        json!({"storage":storage,"type":"zfspool","pool":dataset,"content":"images","sparse":"0"});
    let identity = |path: &str| {
        let mut values = expected.datasets[path].clone();
        values.remove("type");
        values.remove("mountpoint");
        json!(values)
    };
    let proofs = [identity(control), identity(&dataset), entry.clone()];
    ensure!(
        j.control.as_ref() == Some(&proofs[0])
            && owner.identities.get("dataset") == Some(&proofs[1])
            && owner.identities.get("storage") == Some(&proofs[2])
            && job
                .steps
                .iter()
                .zip(&proofs)
                .all(|(s, proof)| s.identity.as_ref() == Some(proof)),
        "simulation dataset or storage receipts differ"
    );
    entry["nodes"] = json!(host::NODE);
    expected
        .storages
        .insert(storage, serde_json::from_value(entry)?);
    ensure!(
        sha(world)? == sha(&expected)?,
        "simulation has drift, tasks or unknown effects"
    );
    Ok(admin)
}

#[derive(Debug, Serialize)]
pub struct SimulationReceipt {
    pub review_sha256: String,
    pub source_bundle_sha256: String,
    pub new_server_id: String,
    pub host_socket: PathBuf,
    pub restored_quarantined: bool,
    pub activates_workers: bool,
}

impl RestoreReview<'_> {
    /// Produce a new loopback-only simulator. Never remove a marker or publish
    /// another runnable copy of the backed-up server identity.
    pub fn activate_simulation(
        &self,
        output: &Path,
        expected_review: &str,
        expected_admin: &str,
        external_effects_quiesced: bool,
    ) -> Result<SimulationReceipt> {
        ensure!(
            external_effects_quiesced,
            "explicit external-effects quiescence assertion required"
        );
        self.current
            .context("independent stopped originals required")?;
        self.checked(|bundle, review| {
            ensure!(
                review.review_sha256 == expected_review,
                "review digest changed; inspect a fresh review"
            );
            let mut p = bundle.payload;
            ensure!(
                simulation_admin(&p)? == expected_admin,
                "active device differs from independent administrator pin"
            );
            let key = SecretKey::generate();
            p.identity = key.to_bytes().to_vec();
            p.config.port = 0;
            p.config.host_socket = output.join("host.sock");
            let pins = Pins {
                server_id: key.public().to_string(),
                ..self.pins.clone()
            };
            validate(&p, &pins)?;
            let result = SimulationReceipt {
                review_sha256: review.review_sha256,
                source_bundle_sha256: bundle.payload_sha256,
                new_server_id: pins.server_id.clone(),
                host_socket: p.config.host_socket.clone(),
                restored_quarantined: true,
                activates_workers: false,
            };
            new_directory(output)?;
            // Publish the checked pair together inside our own fresh private
            // directory. A failed attempt must never replace a previous pair.
            let work = output.join(".preparing");
            new_directory(&work)?;
            new_directory(&work.join("controller"))?;
            new_directory(&work.join("helper"))?;
            write_state(&work, &p)?;
            let pair = StoppedPair {
                controller: &work.join("controller"),
                helper: &work.join("helper"),
                simulated_world: Some(&work.join("simulated-world.json")),
            };
            let locks = pair.lock()?;
            let wanted = export(p)?;
            compare(pair, &locks, &wanted, &pins)?;
            drop(locks);
            write(
                &work.join("simulation-receipt.json"),
                &serde_json::to_vec_pretty(&result)?,
            )?;
            fs::rename(&work, output.join("ready"))?;
            File::open(output)?.sync_all()?;
            Ok(result)
        })
    }
}
