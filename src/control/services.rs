//! Live bound helper routing. Pure catalog requests remain usable in simulation;
//! read-only observations and queued mutations never bypass root-side scope.
use super::{
    host::{self, HostRequest},
    migration_transport,
    protocol::*,
    store::{Store, failure},
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};

pub struct Services {
    pub host_socket: PathBuf,
    pub migration: Option<Arc<migration_transport::Service>>,
}
impl Services {
    async fn helper(
        &self,
        store: &Store,
        request: HostRequest,
    ) -> Result<host::HostResponse, ApiError> {
        let response = host::rpc(&self.host_socket, &request)
            .await
            .map_err(|e| failure("unavailable", &format!("{e:#}")))?;
        let binding = store
            .binding()
            .map_err(|e| failure("internal", &e.to_string()))?;
        if !response
            .binding
            .as_ref()
            .is_some_and(|b| binding.attested_by(b))
        {
            return Err(failure("forbidden", "helper backend/scope binding changed"));
        }
        Ok(response)
    }
    /// Inspection and recovery need only an active administrator. `ready` is
    /// cleared while the admin's own policy edit is pending, and if that edit
    /// blocks, these RPCs are the way out, so they must not depend on it.
    fn administrator(store: &Store, peer: &str) -> Result<User, ApiError> {
        let actor = store.actor(peer)?;
        if actor.role != Role::Admin || actor.state != AccountState::Active {
            return Err(failure("forbidden", "active administrator required"));
        }
        Ok(actor)
    }
    /// Other helper-backed mutations still wait for a settled account.
    fn ready_administrator(store: &Store, peer: &str) -> Result<User, ApiError> {
        let actor = Self::administrator(store, peer)?;
        if !actor.ready {
            return Err(failure("forbidden", "ready administrator required"));
        }
        Ok(actor)
    }
    pub async fn handle(
        &self,
        store: &Store,
        peer: &str,
        request: Request,
    ) -> Result<Value, ApiError> {
        match request {
            Request::Dashboard {} | Request::ListVms {} => {
                // Authorize before asking the helper for live state. Read the
                // member-scoped snapshot after the await, including any
                // revocations and unfinished work accepted in the meantime.
                store.actor(peer)?;
                let binding = store
                    .binding()
                    .map_err(|e| failure("internal", &e.to_string()))?;
                let Some(managed) = binding.managed else {
                    return store.handle(peer, request);
                };
                let response = self
                    .helper(
                        store,
                        HostRequest::VmStates {
                            binding: Box::new(host::HostBinding {
                                environment: binding.environment,
                                backend: binding.backend,
                                pool_guid: managed.pool_guid.clone(),
                                managed: Some(managed),
                                physical_trial: None,
                            }),
                        },
                    )
                    .await?;
                let states = response
                    .inspection
                    .as_ref()
                    .and_then(Value::as_array)
                    .ok_or_else(|| failure("internal", "invalid runtime inventory"))?;
                let mut dashboard = store.dashboard_for(peer)?;
                for vm in &mut dashboard.vms {
                    if matches!(vm.state, VmState::Running | VmState::Stopped)
                        && !dashboard
                            .operations
                            .iter()
                            .any(|o| o.vm_id == Some(vm.vm_id) && !o.status.is_terminal())
                        && let Some(observed) = states
                            .iter()
                            .find(|s| s["vmid"].as_u64() == Some(u64::from(vm.vm_id)))
                    {
                        match observed["status"].as_str() {
                            Some("running") => vm.state = VmState::Running,
                            Some("stopped") => vm.state = VmState::Stopped,
                            _ => {}
                        }
                    }
                }
                if matches!(request, Request::ListVms {}) {
                    Ok(json!(dashboard.vms))
                } else {
                    Ok(json!(dashboard))
                }
            }
            Request::HostInventory {} => {
                Self::administrator(store, peer)?;
                let catalog = store
                    .read()
                    .map_err(|e| failure("internal", &e.to_string()))?;
                let binding = super::host::HostBinding {
                    environment: catalog.binding.environment.clone(),
                    backend: catalog.binding.backend.clone(),
                    pool_guid: catalog
                        .binding
                        .managed
                        .as_ref()
                        .ok_or_else(|| {
                            failure("forbidden", "host inventory requires a managed backend")
                        })?
                        .pool_guid
                        .clone(),
                    managed: catalog.binding.managed.clone(),
                    physical_trial: None,
                };
                let response = self
                    .helper(
                        store,
                        HostRequest::Inventory {
                            binding: Box::new(binding),
                        },
                    )
                    .await?;
                let mut inventory = response
                    .inspection
                    .ok_or_else(|| failure("internal", "host inventory missing"))?;
                inventory["storage_allocations"] = json!(super::adoption::allocations(&catalog));
                Ok(inventory)
            }
            Request::InspectOperation { operation_id } => {
                Self::administrator(store, peer)?;
                let c = store
                    .read()
                    .map_err(|e| failure("internal", &e.to_string()))?;
                if !c.binding.feature("recovery") {
                    return Err(failure(
                        "forbidden",
                        "scope does not authorize recovery inspection",
                    ));
                }
                let operation = c
                    .operations
                    .get(&operation_id)
                    .ok_or_else(|| failure("invalid", "operation not found"))?
                    .public
                    .clone();
                let response = self
                    .helper(
                        store,
                        HostRequest::InspectOperation {
                            environment: c.binding.environment,
                            operation_id,
                        },
                    )
                    .await?;
                let mut inspection = response
                    .inspection
                    .ok_or_else(|| failure("internal", "helper inspection missing"))?;
                inspection["operation"] = json!(operation);
                Ok(inspection)
            }
            Request::RecoverOperation {
                request_id,
                operation_id,
                inspection_id,
                kind,
                confirm_recovery,
            } => {
                Self::administrator(store, peer)?;
                if let Some(result) = store.recovery_retry(
                    peer,
                    &request_id,
                    &operation_id,
                    &inspection_id,
                    &kind,
                    confirm_recovery,
                )? {
                    return Ok(result);
                }
                let c = store
                    .read()
                    .map_err(|e| failure("internal", &e.to_string()))?;
                if !c.binding.feature("recovery") {
                    return Err(failure("forbidden", "scope does not authorize recovery"));
                }
                let response = self
                    .helper(
                        store,
                        HostRequest::InspectOperation {
                            environment: c.binding.environment,
                            operation_id: operation_id.clone(),
                        },
                    )
                    .await?;
                let review = response
                    .inspection
                    .ok_or_else(|| failure("internal", "helper inspection missing"))?;
                let actions: Vec<super::vm_change::RecoveryKind> =
                    serde_json::from_value(review["allowed_actions"].clone())
                        .map_err(|_| failure("internal", "invalid helper action list"))?;
                if review["inspection_id"] != inspection_id || !actions.contains(&kind) {
                    return Err(failure(
                        "conflict",
                        "inspection is stale or does not authorize this action; inspect again",
                    ));
                }
                store.queue_reviewed_recovery(
                    peer,
                    &request_id,
                    &operation_id,
                    &inspection_id,
                    kind,
                    confirm_recovery,
                )
            }
            Request::PlanVmEnrollment { vm_id, owner } => {
                Self::ready_administrator(store, peer)?;
                let c = store
                    .read()
                    .map_err(|e| failure("internal", &e.to_string()))?;
                if !c.binding.feature("enrollment") {
                    return Err(failure("forbidden", "scope does not authorize enrollment"));
                }
                let response = self
                    .helper(
                        store,
                        HostRequest::PlanEnrollment {
                            environment: c.binding.environment,
                            vm_id,
                            owner,
                        },
                    )
                    .await?;
                let plan: super::vm_change::EnrollmentPlan = serde_json::from_value(
                    response
                        .enrollment
                        .ok_or_else(|| failure("internal", "helper enrollment plan missing"))?,
                )
                .map_err(|_| failure("internal", "invalid helper enrollment plan"))?;
                store.remember_enrollment_plan(peer, plan.clone())?;
                Ok(json!(plan))
            }
            Request::Migration { request } => {
                Self::ready_administrator(store, peer)?;
                let c = store
                    .read()
                    .map_err(|e| failure("internal", &e.to_string()))?;
                if !c.binding.feature("migration") {
                    return Err(failure("forbidden", "scope does not authorize migration"));
                }
                self.migration
                    .as_ref()
                    .ok_or_else(|| failure("unavailable", "migration service is disabled"))?
                    .handle_admin(peer, *request)
                    .await
                    .map_err(|e| failure("conflict", &format!("{e:#}")))
            }
            other => store.handle(peer, other),
        }
    }
}
