//! Short, read-only paths for authentication, polling and member dashboards.
use super::*;
use crate::control::persist::OPERATIONS;
use redb::ReadableDatabase;

/// Only held under the store's lock. This is never used to admit or validate
/// changes. Those always authenticate again in the durable write transaction.
pub(super) struct View {
    catalog: Catalog,
    omitted_by_owner: BTreeMap<String, u64>,
}

fn recency(op: &Operation) -> (u64, &str) {
    (
        op.progress
            .as_ref()
            .map_or(op.created_at, |p| p.updated_at.max(op.created_at)),
        &op.operation_id,
    )
}

impl View {
    pub(super) fn new(mut catalog: Catalog) -> Self {
        // A member may have no entries among the latest 200 for the whole
        // fleet. Bound recent history independently for every account.
        let mut recent: BTreeMap<String, BTreeSet<(u64, String)>> = BTreeMap::new();
        let mut omitted_by_owner = BTreeMap::new();
        catalog.requests = BTreeMap::new();
        catalog.audit = Vec::new();
        for (_, record) in std::mem::take(&mut catalog.operations) {
            let op = &record.public;
            if op.status.is_terminal() {
                let entries = recent.entry(op.owner.clone()).or_default();
                entries.insert((recency(op).0, op.operation_id.clone()));
                if entries.len() > DASHBOARD_TERMINAL_OPERATIONS {
                    *omitted_by_owner.entry(op.owner.clone()).or_default() += 1;
                    if let Some((_, oldest)) = entries.pop_first() {
                        if oldest == op.operation_id {
                            continue;
                        }
                        catalog.operations.remove(&oldest);
                    }
                }
            }
            catalog.operations.insert(op.operation_id.clone(), record);
        }
        Self {
            catalog,
            omitted_by_owner,
        }
    }

    fn dashboard_operations(&self, actor: &User) -> (Vec<Operation>, u64) {
        let mut omitted = self
            .omitted_by_owner
            .iter()
            .filter(|(owner, _)| visible(actor, owner))
            .map(|(_, count)| count)
            .sum::<u64>();
        let (mut done, mut kept): (Vec<_>, Vec<_>) = self
            .catalog
            .operations
            .values()
            .map(|r| &r.public)
            .filter(|op| visible(actor, &op.owner))
            .partition(|op| op.status.is_terminal());
        done.sort_by(|a, b| recency(b).cmp(&recency(a)));
        let mut size = 0;
        for (index, op) in done.iter().enumerate() {
            let length = encoded_len(*op);
            if index == DASHBOARD_TERMINAL_OPERATIONS || (index > 0 && size + length > PAGE_BYTES) {
                omitted += (done.len() - index) as u64;
                break;
            }
            size += length + 1;
            kept.push(*op);
        }
        kept.sort_by_key(|op| &op.operation_id);
        (kept.into_iter().cloned().collect(), omitted)
    }
}

fn devices(catalog: &Catalog) -> Vec<DeviceSummary> {
    catalog
        .devices
        .iter()
        .map(|(endpoint_id, device)| DeviceSummary {
            endpoint_id: endpoint_id.clone(),
            user_id: device.user_id.clone(),
            label: device.label.clone(),
            revoked: device.revoked,
        })
        .collect()
}

fn guest_access(binding: &Binding, vm: &Vm) -> Option<GuestAccess> {
    let managed = binding.managed.as_ref()?;
    if !matches!(vm.state, VmState::Running | VmState::Stopped) {
        return None;
    }
    let guest = vm.guest.as_ref()?;
    let image = managed
        .images
        .iter()
        .find(|image| image.image_sha256 == guest.image_sha256)?;
    Some(GuestAccess {
        vm_id: vm.vm_id,
        address: *managed.guest_network.addresses.get(&vm.vm_id)?,
        username: image.default_user.clone(),
    })
}

impl Store {
    pub fn capabilities_for(&self, binding: &Binding) -> Vec<String> {
        let mut values = Vec::new();
        for (feature, actions) in [
            (
                "resize",
                &["shutdown", "shrink_vm", "plan_vm_growth", "grow_vm"][..],
            ),
            ("recovery", &["inspect_operation", "recover_operation"][..]),
            ("enrollment", &["plan_vm_enrollment", "enroll_vm"][..]),
            ("migration", &["migration", "shutdown"][..]),
        ] {
            if binding.feature(feature) {
                values.extend(actions.iter().map(|s| (*s).to_string()));
            }
        }
        if binding
            .managed
            .as_ref()
            .is_some_and(|m| !m.adopted_vms.is_empty())
        {
            values.push("manage_existing_vm".into());
            values.push("retire_storage".into());
            values.push("delete_retires_storage".into());
        }
        if let Some(policy) = &binding.managed {
            if !policy.admin_only_mutations {
                values.push("member_vm_actions".into());
            }
            values.push("manage_devices".into());
            values.extend(
                [
                    "host_inventory",
                    "create_user",
                    "update_user_policy",
                    "delete_empty_user",
                    "create_guest",
                    "start_new_vm",
                    "shutdown_new_vm",
                    "stop_new_vm",
                    "delete_new_vm",
                    "list_image_catalog",
                ]
                .map(str::to_string),
            );
        }
        values.sort();
        values.dedup();
        values
    }

    pub fn binding(&self) -> Result<Binding> {
        Ok(self
            .view
            .read()
            .map_err(|_| anyhow::anyhow!("catalog view unavailable"))?
            .catalog
            .binding
            .clone())
    }

    pub fn actor(&self, peer: &str) -> Result<User, ApiError> {
        authenticate(&self.view.read().map_err(internal)?.catalog, peer)
    }

    pub fn authorized(&self, peer: &str) -> bool {
        self.actor(peer).is_ok()
    }

    pub fn pending(&self) -> Result<Vec<Record>> {
        let view = self
            .view
            .read()
            .map_err(|_| anyhow::anyhow!("catalog view unavailable"))?;
        Ok(view
            .catalog
            .operations
            .values()
            .filter(|r| {
                matches!(
                    r.public.status,
                    OperationStatus::Queued | OperationStatus::Running
                )
            })
            .cloned()
            .collect())
    }

    fn dashboard(&self, view: &View, actor: User) -> Dashboard {
        let catalog = &view.catalog;
        let (operations, omitted_operations) = view.dashboard_operations(&actor);
        let vms: Vec<_> = catalog
            .vms
            .values()
            .filter(|v| visible(&actor, &v.owner))
            .cloned()
            .collect();
        Dashboard {
            devices: if actor.role == Role::Admin {
                devices(catalog)
            } else {
                Vec::new()
            },
            guest_access: vms
                .iter()
                .filter_map(|v| guest_access(&catalog.binding, v))
                .collect(),
            // Storage IDs and physical dataset paths are for operators.
            // Members see their usage and limits through the budget.
            storage_allocations: if actor.role == Role::Admin {
                crate::control::adoption::allocations(catalog)
            } else {
                Vec::new()
            },
            users: catalog
                .users
                .values()
                .filter(|user| visible(&actor, &user.user_id))
                .cloned()
                .collect(),
            budget: budget(catalog, &actor),
            vms,
            operations,
            omitted_operations,
            environment: catalog.binding.environment.clone(),
            backend: catalog.binding.backend.clone(),
            disk_shrinks: catalog
                .disk_shrinks
                .values()
                .filter(|s| visible(&actor, &s.owner))
                .cloned()
                .collect(),
            capabilities: self.capabilities_for(&catalog.binding),
            imported_vms: if actor.role == Role::Admin {
                catalog
                    .imported_vms
                    .iter()
                    .filter(|r| {
                        catalog
                            .binding
                            .managed
                            .as_ref()
                            .is_none_or(|m| m.adopted(r.vm.vm_id).is_none())
                    })
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            },
            identity: actor,
        }
    }

    pub(crate) fn dashboard_for(&self, peer: &str) -> Result<Dashboard, ApiError> {
        let view = self.view.read().map_err(internal)?;
        let actor = authenticate(&view.catalog, peer)?;
        Ok(self.dashboard(&view, actor))
    }

    pub fn handle(&self, peer: &str, request: Request) -> Result<Value, ApiError> {
        let view = self.view.read().map_err(internal)?;
        let catalog = &view.catalog;
        let actor = authenticate(catalog, peer)?;
        match request {
            Request::Dashboard {} => Ok(json!(self.dashboard(&view, actor))),
            Request::Whoami {} => Ok(json!(actor)),
            Request::Budget {} => Ok(json!(budget(catalog, &actor))),
            Request::ListImages {} => Ok(json!(catalog.binding.guest_images)),
            Request::ListImageCatalog {} => Ok(json!(
                catalog.binding.managed.as_ref().map_or_else(Vec::new, |m| m
                    .images
                    .iter()
                    .map(|i| i.catalog())
                    .collect::<Vec<_>>())
            )),
            Request::ListVms {} => Ok(json!(
                catalog
                    .vms
                    .values()
                    .filter(|vm| visible(&actor, &vm.owner))
                    .collect::<Vec<_>>()
            )),
            Request::ListDevices {} => {
                admin(&actor)?;
                Ok(json!(devices(catalog)))
            }
            Request::ListAudit { cursor, limit } => {
                admin(&actor)?;
                let (entries, next_cursor) = self
                    .audit_page(cursor, page_limit(limit)?)
                    .map_err(internal)?;
                Ok(json!(AuditPage {
                    entries: entries
                        .into_iter()
                        .map(|(seq, entry)| AuditEntry { seq, entry })
                        .collect(),
                    next_cursor
                }))
            }
            Request::GetOperation { operation_id } => {
                let tx = self.database.begin_read().map_err(internal)?;
                drop(view);
                let table = tx.open_table(OPERATIONS).map_err(internal)?;
                if let Some(bytes) = table.get(operation_id.as_str()).map_err(internal)? {
                    let op = decode_operation(&operation_id, bytes.value())?;
                    if visible(&actor, &op.owner) {
                        return Ok(json!(op));
                    }
                }
                Err(failure("forbidden", "operation not found or forbidden"))
            }
            Request::ListOperations { cursor, limit } => {
                let tx = self.database.begin_read().map_err(internal)?;
                drop(view);
                let paged = cursor.is_some() || limit.is_some();
                let limit = page_limit(limit)?;
                let start = cursor
                    .as_deref()
                    .map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                let table = tx.open_table(OPERATIONS).map_err(internal)?;
                let mut operations: Vec<Operation> = Vec::new();
                let mut size = 0;
                let mut next_cursor = None;
                for row in table
                    .range::<&str>((start, std::ops::Bound::Unbounded))
                    .map_err(internal)?
                {
                    let (key, value) = row.map_err(internal)?;
                    let op = decode_operation(key.value(), value.value())?;
                    if !visible(&actor, &op.owner) {
                        continue;
                    }
                    if paged {
                        let length = encoded_len(&op);
                        if operations.len() == limit
                            || (!operations.is_empty() && size + length > PAGE_BYTES)
                        {
                            next_cursor = operations.last().map(|o| o.operation_id.clone());
                            break;
                        }
                        size += length + 1;
                    }
                    operations.push(op);
                }
                if paged {
                    Ok(json!(OperationPage {
                        operations,
                        next_cursor
                    }))
                } else {
                    Ok(json!(operations))
                }
            }
            mutation => {
                drop(view);
                self.change(|catalog| admission::apply(catalog, peer, mutation))
            }
        }
    }
}

fn decode_operation(id: &str, bytes: &[u8]) -> Result<Operation, ApiError> {
    #[derive(Deserialize)]
    struct Row {
        public: Operation,
    }
    let row: Row = serde_json::from_slice(bytes).map_err(internal)?;
    if row.public.operation_id != id {
        return Err(internal("mismatched operation row identity"));
    }
    Ok(row.public)
}
