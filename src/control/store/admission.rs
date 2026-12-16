//! Mutation authorization, validation and admission in one write transaction.
use super::*;

pub(super) fn apply(
    catalog: &mut Catalog,
    peer: &str,
    request: Request,
) -> Result<Value, ApiError> {
    let actor = authenticate(catalog, peer)?;
    if catalog
        .binding
        .managed
        .as_ref()
        .is_some_and(|m| m.admin_only_mutations)
    {
        admin(&actor)?;
    }
    let fingerprint = digest(&request);
    match request {
        Request::HostInventory {} => Err(failure(
            "unavailable",
            "host inventory requires a live bound helper",
        )),
        Request::EnrollVm {
            request_id,
            plan_id,
            vm_id,
            owner,
            confirm_enrollment,
        } => {
            admin(&actor)?;
            let fingerprint = digest(&("enroll_vm", &plan_id, vm_id, &owner, confirm_enrollment));
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            if !confirm_enrollment || !catalog.binding.feature("enrollment") {
                return Err(failure(
                    "forbidden",
                    "explicit enrollment approval and scope are required",
                ));
            }
            let plan = catalog
                .enrollment_plans
                .get(&plan_id)
                .ok_or_else(|| failure("invalid", "review the live enrollment plan first"))?
                .clone();
            if !plan.eligible
                || plan.vm.vm_id != vm_id
                || plan.vm.owner != owner
                || now().saturating_sub(plan.observed_at) > 300
            {
                return Err(failure(
                    "conflict",
                    "enrollment plan is stale or belongs to another VM/owner",
                ));
            }
            let user = catalog
                .users
                .get(&owner)
                .filter(|u| u.ready && u.state == AccountState::Active)
                .ok_or_else(|| failure("invalid", "owner is not ready/active"))?
                .clone();
            if catalog.vms.contains_key(&vm_id)
                || owner_busy(catalog, &owner)
                || policy_busy(catalog, &owner)
            {
                return Err(failure(
                    "conflict",
                    "VM has prior history or owner has unsettled work",
                ));
            }
            let current = budget(catalog, &user);
            if current.remaining_mib < disk_charge(&plan.vm)
                || current.min_memory_allocated_mib + plan.vm.min_memory_mib
                    > user.min_memory_budget_mib
                || current.memory_allocated_mib + plan.vm.memory_mib > user.max_memory_budget_mib
                || current.cores_allocated + u64::from(plan.vm.cores) > u64::from(user.max_cores)
                || catalog
                    .vms
                    .values()
                    .filter(|v| v.owner == owner && v.state != VmState::Deleted)
                    .count()
                    >= usize::from(user.max_vms)
            {
                return Err(failure(
                    "conflict",
                    "owner policy cannot cover the existing VM",
                ));
            }
            if let Some(scope) = &catalog.binding.physical_trial
                && !scope.scope.permits(&owner, Some(vm_id))
            {
                return Err(failure("forbidden", "enrollment escapes physical scope"));
            }
            let mut admitted = plan.vm.clone();
            admitted.state = VmState::Creating;
            catalog.vms.insert(vm_id, admitted);
            let accepted = queue(
                catalog,
                &actor,
                &request_id,
                &fingerprint,
                JobKind::EnrollVm,
                user,
                Some(plan.vm.clone()),
            );
            let id = accepted["operation_id"].as_str().expect("operation ID");
            catalog
                .operations
                .get_mut(id)
                .expect("queued enrollment")
                .job
                .extension = Some(Box::new(crate::control::vm_change::JobExtension::Enroll(
                crate::control::vm_change::EnrollmentSpec { plan },
            )));
            catalog.schema = catalog.schema.max(6);
            Ok(accepted)
        }
        Request::PlanVmGrowth {
            vm_id,
            target_disk_mib,
            root_partition_uuid,
        } => Ok(json!(growth_plan(
            catalog,
            &actor,
            vm_id,
            target_disk_mib,
            root_partition_uuid
        )?)),
        Request::GrowVm {
            request_id,
            vm_id,
            expected_disk_mib,
            target_disk_mib,
            confirm_downtime,
            root_partition_uuid,
        } => {
            admin(&actor)?;
            let fingerprint = digest(&(
                "grow_vm",
                vm_id,
                expected_disk_mib,
                target_disk_mib,
                confirm_downtime,
                &root_partition_uuid,
            ));
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            if !confirm_downtime {
                return Err(failure(
                    "invalid",
                    "explicit downtime acknowledgment is required",
                ));
            }
            let _plan = growth_plan(
                catalog,
                &actor,
                vm_id,
                target_disk_mib,
                root_partition_uuid.clone(),
            )?;
            let vm = catalog.vms[&vm_id].clone();
            if vm.disk_mib != expected_disk_mib {
                return Err(failure("conflict", "disk size changed since review"));
            }
            let owner = catalog.users[&vm.owner].clone();
            let spec = crate::control::vm_change::GrowthSpec {
                previous_disk_mib: expected_disk_mib,
                target_disk_mib,
                root_partition_uuid,
            };
            let accepted = queue(
                catalog,
                &actor,
                &request_id,
                &fingerprint,
                JobKind::GrowVm,
                owner,
                Some(vm.clone()),
            );
            let id = accepted["operation_id"]
                .as_str()
                .expect("operation id")
                .to_string();
            catalog
                .operations
                .get_mut(&id)
                .expect("queued operation")
                .job
                .extension = Some(Box::new(crate::control::vm_change::JobExtension::Grow(
                spec.clone(),
            )));
            catalog.disk_growths.insert(
                vm_id,
                crate::control::vm_change::PendingGrowth {
                    operation_id: id,
                    vm_id,
                    owner: vm.owner,
                    spec,
                },
            );
            catalog.schema = catalog.schema.max(6);
            Ok(accepted)
        }
        Request::InspectOperation { .. }
        | Request::RecoverOperation { .. }
        | Request::PlanVmEnrollment { .. }
        | Request::Migration { .. } => Err(failure(
            "unavailable",
            "this action requires the live, bound helper service",
        )),
        Request::PlanVmShrink {
            vm_id,
            target_disk_mib,
            root_partition_uuid,
        } => Ok(json!(shrink_plan(
            catalog,
            &actor,
            vm_id,
            target_disk_mib,
            root_partition_uuid
        )?)),
        Request::ShrinkVm {
            request_id,
            vm_id,
            expected_disk_mib,
            target_disk_mib,
            confirm_downtime,
            root_partition_uuid,
        } => {
            admin(&actor)?;
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            if !confirm_downtime {
                return Err(failure(
                    "invalid",
                    "explicit downtime acknowledgement required",
                ));
            }
            let plan = shrink_plan(
                catalog,
                &actor,
                vm_id,
                target_disk_mib,
                root_partition_uuid.clone(),
            )?;
            if expected_disk_mib != plan.expected_disk_mib {
                return Err(failure(
                    "conflict",
                    "disk size changed; refresh and review a new shrink plan",
                ));
            }
            let vm = catalog.vms[&vm_id].clone();
            let owner = catalog.users[&vm.owner].clone();
            let spec = ShrinkSpec {
                previous_disk_mib: expected_disk_mib,
                target_disk_mib,
                preparation_id: None,
                root_partition_uuid,
            };
            let value = queue(
                catalog,
                &actor,
                &request_id,
                &fingerprint,
                JobKind::ShrinkVm,
                owner,
                Some(vm.clone()),
            );
            let id = value["operation_id"].as_str().expect("queued operation");
            catalog
                .operations
                .get_mut(id)
                .expect("queued operation")
                .job
                .disk_shrink = Some(Box::new(spec.clone()));
            catalog.disk_shrinks.insert(
                vm_id,
                PendingShrink {
                    operation_id: id.into(),
                    vm_id,
                    owner: vm.owner,
                    spec,
                    prepared: false,
                },
            );
            catalog.schema = catalog.schema.max(5);
            Ok(value)
        }
        Request::FinishVmShrink {
            request_id,
            vm_id,
            preparation_id,
            confirm_guest_verified,
            confirm_delete_recovery,
        } => {
            admin(&actor)?;
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            if !confirm_guest_verified || !confirm_delete_recovery {
                return Err(failure(
                    "invalid",
                    "explicit guest verification and recovery-copy deletion acknowledgements required",
                ));
            }
            if !catalog.binding.feature("resize") {
                return Err(failure(
                    "forbidden",
                    "physical scope does not authorize finishing disk shrink",
                ));
            }
            let hold =
                catalog.disk_shrinks.get(&vm_id).cloned().ok_or_else(|| {
                    failure("conflict", "no retained shrink recovery for this VM")
                })?;
            let vm = catalog.vms[&vm_id].clone();
            if !hold.prepared
                || hold.operation_id != preparation_id
                || vm.state != VmState::Stopped
                || vm.disk_mib != hold.spec.target_disk_mib
                || owner_busy(catalog, &vm.owner)
            {
                return Err(failure(
                    "conflict",
                    "finish requires the exact prepared shrink, a stopped verified guest and a settled owner",
                ));
            }
            let owner = catalog.users[&vm.owner].clone();
            let value = queue(
                catalog,
                &actor,
                &request_id,
                &fingerprint,
                JobKind::FinishVmShrink,
                owner,
                Some(vm),
            );
            let id = value["operation_id"].as_str().expect("queued operation");
            let mut spec = hold.spec;
            spec.preparation_id = Some(preparation_id);
            catalog
                .operations
                .get_mut(id)
                .expect("queued operation")
                .job
                .disk_shrink = Some(Box::new(spec));
            Ok(value)
        }
        Request::EnrollDevice {
            user_id,
            endpoint_id,
            label,
        } => {
            admin(&actor)?;
            let endpoint_id = device_endpoint(&endpoint_id)
                .map_err(|message| failure("invalid", message))?
                .to_string();
            if !catalog
                .users
                .get(&user_id)
                .is_some_and(|user| user.state == AccountState::Active)
            {
                return Err(failure("invalid", "active account does not exist"));
            }
            if label.len() > 80 || label.chars().any(char::is_control) {
                return Err(failure("invalid", "invalid device label"));
            }
            if let Some(device) = catalog.devices.get(&endpoint_id)
                && (device.user_id != user_id || device.revoked)
            {
                return Err(failure(
                    "conflict",
                    "device identity was previously assigned or revoked; enroll a fresh key",
                ));
            }
            catalog.devices.insert(
                endpoint_id.clone(),
                Device {
                    user_id: user_id.clone(),
                    label,
                    revoked: false,
                },
            );
            catalog.audit.push(json!({"at":now(),"actor":actor.user_id,"event":"device_enrolled","user_id":user_id,"endpoint_id":endpoint_id}));
            Ok(json!({"updated":true}))
        }
        Request::RevokeDevice { endpoint_id } => {
            admin(&actor)?;
            let endpoint_id = device_endpoint(&endpoint_id)
                .map_err(|message| failure("invalid", message))?
                .to_string();
            let target = catalog
                .devices
                .get(&endpoint_id)
                .ok_or_else(|| failure("invalid", "device not found"))?;
            if catalog.users[&target.user_id].role == Role::Admin
                && !target.revoked
                && catalog
                    .devices
                    .values()
                    .filter(|device| {
                        !device.revoked && catalog.users[&device.user_id].role == Role::Admin
                    })
                    .count()
                    <= 1
            {
                return Err(failure(
                    "conflict",
                    "cannot revoke the last administrator device",
                ));
            }
            catalog
                .devices
                .get_mut(&endpoint_id)
                .expect("existing device")
                .revoked = true;
            catalog.audit.push(json!({"at":now(),"actor":actor.user_id,"event":"device_revoked","endpoint_id":endpoint_id}));
            Ok(json!({"updated":true}))
        }
        Request::CreateUser {
            request_id,
            user_id,
            budget_mib,
            min_memory_budget_mib,
            max_memory_budget_mib,
            max_cores,
            max_vms,
        } => {
            admin(&actor)?;
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            if !valid_name(&user_id)
                || user_id.len() > 24
                || !(ResourcePolicy {
                    budget_mib,
                    min_memory_budget_mib,
                    max_memory_budget_mib,
                    max_cores,
                    max_vms,
                })
                .valid_with_limits(catalog.binding.limits())
            {
                return Err(failure("invalid", "invalid account resource policy"));
            }
            if catalog
                .binding
                .physical_trial
                .as_ref()
                .is_some_and(|trial| !trial.scope.permits(&user_id, None))
            {
                return Err(failure(
                    "forbidden",
                    "account is outside the explicit physical trial scope",
                ));
            }
            if catalog
                .binding
                .managed
                .as_ref()
                .is_some_and(|m| !m.scope.permits(&user_id, None))
            {
                return Err(failure(
                    "forbidden",
                    "account outside root managed allowlist",
                ));
            }
            if catalog.users.contains_key(&user_id) {
                return Err(failure("conflict", "account already exists"));
            }
            if committed_capacity(catalog).0 + budget_mib > catalog.binding.disk_capacity_mib
                || committed_capacity(catalog).1 + min_memory_budget_mib
                    > catalog.binding.min_memory_capacity_mib
            {
                return Err(failure(
                    "conflict",
                    "host disk or minimum-memory admission budget exhausted",
                ));
            }
            let user = User {
                user_id,
                role: Role::Member,
                budget_mib,
                min_memory_budget_mib,
                max_memory_budget_mib,
                max_cores,
                max_vms,
                ready: false,
                policy_revision: 0,
                state: AccountState::Active,
            };
            catalog.users.insert(user.user_id.clone(), user.clone());
            Ok(queue(
                catalog,
                &actor,
                &request_id,
                &fingerprint,
                JobKind::EnsureUser,
                user,
                None,
            ))
        }
        Request::UpdateUserPolicy {
            request_id,
            user_id,
            expected_revision,
            policy,
        } => {
            admin(&actor)?;
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            if !policy.valid_with_limits(catalog.binding.limits()) {
                return Err(failure(
                    "invalid",
                    "positive lab policy required; zero, unlimited quota and allocation removal are unsupported",
                ));
            }
            let previous = catalog
                .users
                .get(&user_id)
                .cloned()
                .ok_or_else(|| failure("invalid", "account not found"))?;
            if previous.policy_revision != expected_revision {
                return Err(failure(
                    "conflict",
                    "policy changed; refresh and review the current policy revision",
                ));
            }
            if previous.state != AccountState::Active
                || !previous.ready
                || owner_busy(catalog, &user_id)
                || policy_busy(catalog, &user_id)
            {
                return Err(failure(
                    "conflict",
                    "owner has pending work or retained shrink recovery; policy changes require a settled owner",
                ));
            }
            let usage = budget(catalog, &previous);
            let count = catalog
                .vms
                .values()
                .filter(|vm| {
                    vm.owner == user_id
                        && vm.state != VmState::Deleted
                        && uses_namespace_budget(catalog, vm)
                })
                .count();
            if policy.budget_mib < usage.allocated_mib
                || policy.min_memory_budget_mib < usage.min_memory_allocated_mib
                || policy.max_memory_budget_mib < usage.memory_allocated_mib
                || u64::from(policy.max_cores) < usage.cores_allocated
                || usize::from(policy.max_vms) < count
            {
                return Err(failure(
                    "conflict",
                    "target policy is below existing committed allocations; free allocations first (guest disk contents do not reduce a thick disk commitment)",
                ));
            }
            if previous.policy() == policy {
                return Err(failure("conflict", "policy is unchanged"));
            }
            let target = previous
                .with_policy(&policy)
                .ok_or_else(|| failure("conflict", "policy revision exhausted"))?;
            let capacity = committed_capacity(catalog);
            if capacity.0 + target.budget_mib.saturating_sub(previous.budget_mib)
                > catalog.binding.disk_capacity_mib
                || capacity.1
                    + target
                        .min_memory_budget_mib
                        .saturating_sub(previous.min_memory_budget_mib)
                    > catalog.binding.min_memory_capacity_mib
            {
                return Err(failure(
                    "conflict",
                    "host budget exhausted, including pending policy reservations",
                ));
            }
            let value = queue(
                catalog,
                &actor,
                &request_id,
                &fingerprint,
                JobKind::UpdateUserPolicy,
                previous.clone(),
                None,
            );
            let id = value["operation_id"].as_str().expect("queued operation");
            catalog
                .operations
                .get_mut(id)
                .expect("queued operation")
                .job
                .policy_change = Some(Box::new(PolicyChange { previous, target }));
            catalog
                .users
                .get_mut(&user_id)
                .expect("existing owner")
                .ready = false;
            catalog.schema = catalog.schema.max(2);
            Ok(value)
        }
        Request::DeleteUser {
            request_id,
            user_id,
            expected_revision,
        } => {
            admin(&actor)?;
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            let owner = catalog
                .users
                .get(&user_id)
                .cloned()
                .ok_or_else(|| failure("invalid", "account not found"))?;
            if owner.user_id == actor.user_id || owner.role != Role::Member {
                return Err(failure(
                    "forbidden",
                    "self-deletion and administrator deletion are unsupported",
                ));
            }
            if owner.policy_revision != expected_revision {
                return Err(failure(
                    "conflict",
                    "policy changed; refresh before deleting the empty account",
                ));
            }
            if owner.state != AccountState::Active || !owner.ready || owner_busy(catalog, &user_id)
            {
                return Err(failure(
                    "conflict",
                    "account is inactive, not ready, or has pending/blocked work",
                ));
            }
            if catalog
                .vms
                .values()
                .any(|vm| vm.owner == user_id && vm.state != VmState::Deleted)
            {
                return Err(failure(
                    "conflict",
                    "delete every VM explicitly and wait for verified deletion before deleting this account; no cascade is performed",
                ));
            }
            let result = queue(
                catalog,
                &actor,
                &request_id,
                &fingerprint,
                JobKind::DeleteUser,
                owner,
                None,
            );
            let user = catalog.users.get_mut(&user_id).expect("existing user");
            user.state = AccountState::Deleting;
            user.ready = false;
            for device in catalog
                .devices
                .values_mut()
                .filter(|device| device.user_id == user_id)
            {
                device.revoked = true;
            }
            catalog.schema = catalog.schema.max(3);
            catalog.audit.push(json!({"at":now(),"event":"empty_user_deletion_accepted_devices_revoked","user_id":user_id}));
            Ok(result)
        }
        Request::CreateVm {
            request_id,
            name,
            disk_mib,
            memory_mib,
            min_memory_mib,
            cores,
            owner,
            guest,
        } => {
            let owner_id = owner.as_deref().unwrap_or(&actor.user_id);
            if !visible(&actor, owner_id) {
                return Err(failure("forbidden", "cannot allocate for another account"));
            }
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            let owner = catalog
                .users
                .get(owner_id)
                .cloned()
                .ok_or_else(|| failure("invalid", "account not found"))?;
            if owner.state != AccountState::Active || !owner.ready || policy_busy(catalog, owner_id)
            {
                return Err(failure(
                    "conflict",
                    "account storage is not verified ready or policy change is unfinished",
                ));
            }
            if let Some(guest) = &guest {
                guest
                    .validate()
                    .map_err(|error| failure("invalid", &error.to_string()))?;
                if !catalog.binding.guest_images.contains(&guest.image_sha256) {
                    return Err(failure(
                        "invalid",
                        "image digest is not in the administrator-approved allowlist",
                    ));
                }
            }
            if let Some(m) = &catalog.binding.managed {
                let g = guest.as_ref().ok_or_else(|| {
                    failure(
                        "invalid",
                        "managed creation requires a bootable guest specification",
                    )
                })?;
                let i = m
                    .images
                    .iter()
                    .find(|i| i.image_sha256 == g.image_sha256)
                    .ok_or_else(|| failure("invalid", "image is not root-approved"))?;
                if disk_mib < i.min_disk_mib {
                    return Err(failure("invalid", "disk is below approved image minimum"));
                }
                let active = catalog
                    .vms
                    .values()
                    .filter(|v| v.state != VmState::Deleted && m.adopted(v.vm_id).is_none())
                    .collect::<Vec<_>>();
                if active
                    .iter()
                    .map(|v| v.memory_mib)
                    .sum::<u64>()
                    .saturating_add(memory_mib)
                    > m.scope.memory_capacity_mib
                    || active.iter().map(|v| u64::from(v.cores)).sum::<u64>() + u64::from(cores)
                        > u64::from(m.scope.cores_capacity)
                {
                    return Err(failure(
                        "conflict",
                        "managed scope compute capacity exhausted",
                    ));
                }
            }
            let limits = catalog.binding.limits();
            let expanded = catalog.binding.managed.is_some()
                || catalog
                    .binding
                    .physical_trial
                    .as_ref()
                    .is_some_and(|b| b.scope.limits.is_some());
            let (max_disk, max_memory) = if guest.is_some() || expanded {
                (limits.disk_mib, limits.memory_mib)
            } else {
                (512, 512)
            };
            if !valid_name(&name)
                || !(16..=max_disk).contains(&disk_mib)
                || !(128..=max_memory).contains(&memory_mib)
                || min_memory_mib < 128
                || min_memory_mib > memory_mib
                || !(1..=if expanded { limits.cores } else { 4 }).contains(&cores)
            {
                return Err(failure("invalid", "invalid VM resource profile"));
            }
            let machines: Vec<_> = catalog
                .vms
                .values()
                .filter(|vm| {
                    vm.owner == owner_id
                        && vm.state != VmState::Deleted
                        && uses_namespace_budget(catalog, vm)
                })
                .collect();
            if machines.iter().any(|vm| vm.name == name) {
                return Err(failure("conflict", "VM name already allocated"));
            }
            let vm_id = (9001..=9299)
                .find(|id| {
                    !catalog.vms.contains_key(id)
                        && !catalog.imported_vms.iter().any(|r| r.vm.vm_id == *id)
                        && if let Some(m) = &catalog.binding.managed {
                            m.scope.vm_ids.contains(id)
                        } else {
                            (9001..=9099).contains(id)
                                && catalog
                                    .binding
                                    .physical_trial
                                    .as_ref()
                                    .is_none_or(|trial| trial.scope.vm_ids.contains(id))
                        }
                })
                .ok_or_else(|| {
                    failure(
                        "conflict",
                        "no unused VM identifiers remain in this host’s approved range",
                    )
                })?;
            let kind = if guest.is_some() {
                JobKind::CreateGuest
            } else {
                JobKind::Create
            };
            let vm = Vm {
                vm_id,
                owner: owner.user_id.clone(),
                name,
                disk_mib,
                memory_mib,
                min_memory_mib,
                cores,
                state: VmState::Creating,
                guest: guest.map(Box::new),
            };
            let usage = budget(catalog, &owner);
            if machines.len() >= usize::from(owner.max_vms)
                || usage.allocated_mib + disk_charge(&vm) > owner.budget_mib
                || usage.min_memory_allocated_mib + min_memory_mib > owner.min_memory_budget_mib
                || usage.memory_allocated_mib + memory_mib > owner.max_memory_budget_mib
                || usage.cores_allocated + u64::from(cores) > u64::from(owner.max_cores)
            {
                return Err(failure(
                    "conflict",
                    "account resource budget exhausted, including pending or blocked allocations",
                ));
            }
            catalog.vms.insert(vm_id, vm.clone());
            Ok(queue(
                catalog,
                &actor,
                &request_id,
                &fingerprint,
                kind,
                owner,
                Some(vm),
            ))
        }
        Request::RetireStorage {
            request_id,
            vm_id,
            dataset,
            confirm_retire_storage,
        } => {
            admin(&actor)?;
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            if !confirm_retire_storage {
                return Err(failure(
                    "invalid",
                    "explicit storage retirement confirmation is required",
                ));
            }
            accept_retirement(catalog, &actor, &request_id, &fingerprint, vm_id, &dataset)
        }
        Request::VmAction {
            request_id,
            vm_id,
            kind,
            retire_storage,
        } => {
            let vm = catalog
                .vms
                .get(&vm_id)
                .filter(|vm| visible(&actor, &vm.owner))
                .cloned()
                .ok_or_else(|| failure("forbidden", "VM not found or forbidden"))?;
            if let Some(result) = retry(catalog, &actor, &request_id, &fingerprint)? {
                return Ok(result);
            }
            let retirement = if retire_storage {
                Some(retirement_with_delete(catalog, &actor, &kind, vm_id)?)
            } else {
                None
            };
            if vm.state == VmState::Deleted
                || catalog.operations.values().any(|record| {
                    record.public.vm_id == Some(vm_id) && !record.public.status.is_terminal()
                })
            {
                return Err(failure(
                    "conflict",
                    "VM is deleted, busy, or blocked pending investigation",
                ));
            }
            let kind = match kind {
                VmAction::Start => JobKind::Start,
                VmAction::Shutdown => JobKind::Shutdown,
                VmAction::Stop => JobKind::Stop,
                VmAction::Delete => JobKind::Delete,
            };
            if kind == JobKind::Shutdown {
                if catalog
                    .binding
                    .physical_trial
                    .as_ref()
                    .is_some_and(|trial| {
                        !trial.scope.features.contains("resize")
                            && !trial.scope.features.contains("migration")
                    })
                {
                    return Err(failure(
                        "forbidden",
                        "graceful shutdown is currently lab-qualified only",
                    ));
                }
                catalog.schema = catalog.schema.max(5);
            }
            if catalog.users[&vm.owner].state != AccountState::Active {
                return Err(failure("conflict", "owner is inactive or being deleted"));
            }
            let shrink_lifecycle =
                catalog.disk_shrinks.get(&vm_id).is_some_and(|s| s.prepared) && kind.is_lifecycle();
            if policy_busy(catalog, &vm.owner) && !shrink_lifecycle {
                return Err(failure(
                    "conflict",
                    "owner policy change or disk shrink recovery is pending or blocked",
                ));
            }
            if kind == JobKind::Delete {
                catalog.vms.get_mut(&vm_id).expect("existing VM").state = VmState::Deleting;
            }
            let owner = catalog.users[&vm.owner].clone();
            let accepted = queue(
                catalog,
                &actor,
                &request_id,
                &fingerprint,
                kind,
                owner,
                Some(vm),
            );
            if let Some(pending) = retirement {
                let operation_id = accepted["operation_id"]
                    .as_str()
                    .expect("operation ID")
                    .to_string();
                catalog.audit.push(json!({"at":now(),"actor":actor.user_id,"event":"storage_retirement_requested_with_delete","operation_id":operation_id,"vm_id":vm_id,"dataset":pending.dataset}));
                catalog.pending_retirements.insert(operation_id, pending);
            }
            Ok(accepted)
        }

        Request::Dashboard {}
        | Request::Whoami {}
        | Request::Budget {}
        | Request::ListImages {}
        | Request::ListImageCatalog {}
        | Request::ListVms {}
        | Request::ListDevices {}
        | Request::ListOperations { .. }
        | Request::ListAudit { .. }
        | Request::GetOperation { .. } => {
            Err(failure("internal", "read request reached mutation handler"))
        }
    }
}
