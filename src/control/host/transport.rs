//! Bounded helper RPC over a local Unix socket and signal-driven draining.

use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostRequest {
    VmStates {
        binding: Box<HostBinding>,
    },
    Inventory {
        binding: Box<HostBinding>,
    },
    Migration {
        environment: String,
        request: Box<crate::control::migration::HostMigrationRequest>,
    },
    PlanEnrollment {
        environment: String,
        vm_id: u16,
        owner: String,
    },
    InspectOperation {
        environment: String,
        operation_id: String,
    },
    ImportedVms {
        binding: Box<HostBinding>,
    },
    Health,
    OwnedResources,
    Submit {
        environment: String,
        job: Job,
    },
    SubmitBound {
        binding: Box<HostBinding>,
        job: Job,
    },
    Status {
        environment: String,
        operation_id: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostResponse {
    pub environment: String,
    pub status: OperationStatus,
    pub step: String,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<HostBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<OwnedResources>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<crate::control::protocol::OperationProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OwnedResources {
    pub binding: HostBinding,
    pub datasets: BTreeMap<String, Value>,
    pub storages: BTreeMap<String, Value>,
    pub unsettled_jobs: BTreeMap<String, OperationStatus>,
    pub machines: BTreeMap<u16, MachineRecord>,
    pub control: Option<Value>,
    pub owners: BTreeMap<String, OwnedOwnerResources>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OwnedOwnerResources {
    pub state: AccountState,
    pub ready: bool,
    pub dataset: Option<Value>,
    pub storage: Option<Value>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response: Option<HostResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// Typed class of `error`. Absent for untyped failures, which callers
    /// must treat as possibly transient.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<HelperErrorCode>,
}

/// A helper failure whose meaning the caller may act on, carried on the wire
/// as [`Envelope::code`].
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HelperErrorCode {
    /// `submit` refused the job before journaling it (validation or scope).
    /// No effect can have happened, and resubmitting cannot succeed.
    Rejected,
    /// The helper cannot tell whether an effect happened; an administrator
    /// must inspect it.
    Ambiguous,
}

/// A typed helper failure. The helper raises it; [`rpc`] returns it to the
/// caller, who can downcast it from the `anyhow` chain.
#[derive(Debug)]
pub struct HelperError {
    pub code: HelperErrorCode,
    pub message: String,
}

impl HelperError {
    pub fn rejected(error: impl std::fmt::Display) -> anyhow::Error {
        Self::coded(HelperErrorCode::Rejected, error)
    }
    pub fn ambiguous(error: impl std::fmt::Display) -> anyhow::Error {
        Self::coded(HelperErrorCode::Ambiguous, error)
    }
    fn coded(code: HelperErrorCode, error: impl std::fmt::Display) -> anyhow::Error {
        anyhow::Error::new(Self {
            code,
            message: format!("{error:#}"),
        })
    }
    /// The typed helper failure in `error`'s chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
    /// Whether `error` carries the given typed helper code.
    pub fn has_code(error: &anyhow::Error, code: HelperErrorCode) -> bool {
        Self::find(error).is_some_and(|found| found.code == code)
    }
}

impl std::fmt::Display for HelperError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(&self.message)
    }
}

impl std::error::Error for HelperError {}

pub(super) fn response(binding: &HostBinding, job: &HostJob) -> HostResponse {
    HostResponse {
        environment: binding.environment.clone(),
        status: job.status.clone(),
        step: job.step.clone(),
        error: job.error.clone(),
        binding: Some(binding.clone()),
        resources: None,
        migration: None,
        enrollment: None,
        inspection: None,
        // Wall-clock milestones come from separate `now()` reads, so a clock
        // step backward can record `updated_at < started_at`. Report a
        // monotonic view; the controller rejects out-of-order milestones.
        progress: job
            .updated_at
            .map(|updated_at| crate::control::protocol::OperationProgress {
                started_at: job.started_at,
                updated_at: updated_at
                    .max(job.started_at.unwrap_or(0))
                    .max(job.finished_at.unwrap_or(0)),
                finished_at: job.finished_at,
                completed_steps: job
                    .steps
                    .iter()
                    .filter(|s| s.phase == Phase::Verified)
                    .count() as u32,
                total_steps: job.steps.len() as u32,
                detail: Some(job.step.clone()),
            }),
    }
}

impl Host {
    fn bound(&self, environment: &str) -> Result<()> {
        ensure!(
            environment == self.binding.environment,
            "request environment does not match this helper"
        );
        Ok(())
    }

    pub async fn handle(&self, request: HostRequest) -> Result<HostResponse> {
        match request {
            HostRequest::VmStates { binding } => {
                ensure!(
                    binding.as_ref() == &self.binding && self.binding.managed.is_some(),
                    "runtime inventory binding differs"
                );
                self.check_host().await?;
                let states = self
                    .backend
                    .api_get(&format!("/nodes/{}/qemu", self.backend.node()), &[])
                    .await?;
                Ok(HostResponse {
                    environment: self.binding.environment.clone(),
                    status: OperationStatus::Verified,
                    step: "vm_states".into(),
                    error: None,
                    binding: Some(self.binding.clone()),
                    resources: None,
                    migration: None,
                    enrollment: None,
                    inspection: Some(states),
                    progress: None,
                })
            }
            HostRequest::Inventory { binding } => {
                ensure!(
                    binding.as_ref() == &self.binding && self.binding.managed.is_some(),
                    "inventory binding differs"
                );
                self.check_host().await?;
                let Backend::Lab(lab) = &self.backend else {
                    bail!("physical inventory unavailable in simulation");
                };
                let mut inventory = managed::inventory::collect(
                    self.backend.node(),
                    self.backend.pool(),
                    lab.command_timeout,
                )
                .await?;
                inventory["managed_resource_checks"] = self.inspect_adopted_resources().await?;
                Ok(HostResponse {
                    environment: self.binding.environment.clone(),
                    status: OperationStatus::Verified,
                    step: "inventory".into(),
                    error: None,
                    binding: Some(self.binding.clone()),
                    resources: None,
                    migration: None,
                    enrollment: None,
                    inspection: Some(inventory),
                    progress: None,
                })
            }
            HostRequest::ImportedVms { binding } => {
                ensure!(
                    binding.as_ref() == &self.binding && self.binding.managed.is_some(),
                    "managed helper binding required for imports"
                );
                self.check_host().await?;
                Ok(HostResponse {
                    environment: self.binding.environment.clone(),
                    status: OperationStatus::Verified,
                    step: "read_only_imported_metadata".into(),
                    error: None,
                    binding: Some(self.binding.clone()),
                    resources: None,
                    progress: None,
                    migration: None,
                    enrollment: None,
                    inspection: Some(json!(self.journal()?.imported_vms)),
                })
            }
            HostRequest::Migration {
                environment,
                request,
            } => {
                self.bound(&environment)?;
                ensure!(
                    self.binding.managed.is_none(),
                    "managed migration is disabled"
                );
                if let Some(binding) = &self.binding.physical_trial {
                    ensure!(
                        binding.scope.features.contains("migration"),
                        "physical scope does not authorize migration"
                    );
                }
                let value = self.handle_migration(*request).await?;
                Ok(HostResponse {
                    environment: self.binding.environment.clone(),
                    status: OperationStatus::Verified,
                    step: "migration".into(),
                    error: None,
                    binding: Some(self.binding.clone()),
                    resources: None,
                    progress: None,
                    migration: Some(value),
                    enrollment: None,
                    inspection: None,
                })
            }
            HostRequest::InspectOperation {
                environment,
                operation_id,
            } => {
                self.bound(&environment)?;
                let _execution = self
                    .execution
                    .try_write()
                    .map_err(|_| anyhow!("helper is busy; retry inspection after current work"))?;
                if self.binding.managed.is_some() {
                    let journal = self.journal()?;
                    let job = journal
                        .jobs
                        .get(&operation_id)
                        .context("operation not found")?;
                    ensure!(
                        job.job.kind == JobKind::Start || recovery::refused_before_effect(job),
                        "managed inspection is limited to failed starts and operations refused before any effect"
                    );
                    self.binding.validate_job(&job.job)?;
                }
                let value = self.inspect_operation(&operation_id).await?;
                Ok(HostResponse {
                    environment: self.binding.environment.clone(),
                    status: OperationStatus::Verified,
                    step: "operation_inspection".into(),
                    error: None,
                    binding: Some(self.binding.clone()),
                    resources: None,
                    progress: None,
                    migration: None,
                    enrollment: None,
                    inspection: Some(value),
                })
            }
            HostRequest::PlanEnrollment {
                environment,
                vm_id,
                owner,
            } => {
                self.bound(&environment)?;
                let _execution = self
                    .execution
                    .try_write()
                    .map_err(|_| anyhow!("helper is busy; retry read-only inspection"))?;
                ensure!(
                    self.binding.managed.is_none(),
                    "managed enrollment is disabled"
                );
                let value = self.plan_enrollment(vm_id, &owner).await?;
                Ok(HostResponse {
                    environment: self.binding.environment.clone(),
                    status: OperationStatus::Verified,
                    step: "enrollment_plan".into(),
                    error: None,
                    binding: Some(self.binding.clone()),
                    resources: None,
                    progress: None,
                    migration: None,
                    enrollment: Some(json!(value)),
                    inspection: None,
                })
            }
            HostRequest::OwnedResources => {
                self.check_host().await?;
                let journal = self.journal()?;
                let unsettled_jobs = journal
                    .jobs
                    .iter()
                    .filter(|(_, job)| !job.status.is_terminal())
                    .map(|(id, job)| (id.clone(), job.status.clone()))
                    .collect();
                let mut datasets = BTreeMap::new();
                let mut storages = BTreeMap::new();
                if let Some(control) = &journal.control {
                    datasets.insert(self.backend.control_dataset(), control.clone());
                }
                for (id, owner) in &journal.owners {
                    if let Some(dataset) = owner.identities.get("dataset") {
                        datasets.insert(
                            format!("{}/{id}", self.backend.control_dataset()),
                            dataset.clone(),
                        );
                    }
                    if let Some(storage) = owner.identities.get("storage") {
                        let prefix = self
                            .backend
                            .scope()
                            .map_or("ctl-", |scope| scope.storage_prefix.as_str());
                        storages.insert(format!("{prefix}{id}"), storage.clone());
                    }
                }
                let owners = journal
                    .owners
                    .into_iter()
                    .map(|(id, owner)| {
                        (
                            id,
                            OwnedOwnerResources {
                                state: owner.state,
                                ready: owner.ready,
                                dataset: owner.identities.get("dataset").cloned(),
                                storage: owner.identities.get("storage").cloned(),
                            },
                        )
                    })
                    .collect();
                Ok(HostResponse {
                    environment: self.binding.environment.clone(),
                    status: OperationStatus::Verified,
                    step: "owned_resources".into(),
                    error: None,
                    binding: Some(self.binding.clone()),
                    progress: None,
                    migration: None,
                    enrollment: None,
                    inspection: None,
                    resources: Some(OwnedResources {
                        binding: self.binding.clone(),
                        datasets,
                        storages,
                        unsettled_jobs,
                        machines: journal.machines,
                        control: journal.control,
                        owners,
                    }),
                })
            }
            HostRequest::Health => {
                self.check_host().await?;
                self.journal()?;
                Ok(HostResponse {
                    environment: self.binding.environment.clone(),
                    status: OperationStatus::Verified,
                    step: "healthy".into(),
                    error: None,
                    binding: Some(self.binding.clone()),
                    resources: None,
                    progress: None,
                    migration: None,
                    enrollment: None,
                    inspection: None,
                })
            }
            HostRequest::Submit { environment, job } => {
                self.bound(&environment)?;
                ensure!(
                    self.binding.managed.is_none(),
                    "managed jobs require full helper binding"
                );
                self.submit(job)
            }
            HostRequest::SubmitBound { binding, job } => {
                ensure!(
                    binding.as_ref() == &self.binding,
                    "helper backend/scope binding does not match the submitted request"
                );
                self.check_host().await?;
                self.submit(job)
            }
            HostRequest::Status {
                environment,
                operation_id,
            } => {
                self.bound(&environment)?;
                let job = self
                    .recorded_job(&operation_id)?
                    .ok_or_else(|| anyhow!("unknown helper operation {operation_id}"))?;
                Ok(response(&self.binding, &job))
            }
        }
    }
}

fn envelope(result: Result<HostResponse>) -> Envelope {
    match result {
        Ok(response) => Envelope {
            ok: true,
            response: Some(response),
            error: None,
            code: None,
        },
        Err(error) => Envelope {
            ok: false,
            response: None,
            error: Some(format!("{error:#}")),
            code: HelperError::find(&error).map(|typed| typed.code),
        },
    }
}

async fn connection(host: Arc<Host>, stream: UnixStream) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut buffer = Vec::new();
    let read = timeout(
        EXCHANGE_TIMEOUT,
        reader
            .take(MAX_HOST_MESSAGE as u64 + 1)
            .read_to_end(&mut buffer),
    )
    .await;
    let result = match read {
        Err(_) => Err(anyhow!("request timed out")),
        Ok(Err(error)) => Err(error.into()),
        Ok(Ok(_)) if buffer.len() > MAX_HOST_MESSAGE => Err(anyhow!("request too large")),
        Ok(Ok(_)) => match serde_json::from_slice::<HostRequest>(&buffer) {
            Ok(request) => host.handle(request).await,
            Err(error) => Err(anyhow!("invalid request: {error}")),
        },
    };
    let bytes = serde_json::to_vec(&envelope(result))?;
    ensure!(bytes.len() <= MAX_HOST_MESSAGE, "helper response too large");
    timeout(EXCHANGE_TIMEOUT, async {
        writer.write_all(&bytes).await?;
        writer.shutdown().await
    })
    .await??;
    Ok(())
}

pub fn bind(socket: &Path) -> Result<UnixListener> {
    let runtime = socket
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("socket path needs a runtime directory"))?;
    prepare_private_dir(runtime, 0o750)?;
    match fs::symlink_metadata(socket) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_socket(),
                "refusing to replace non-socket {}",
                socket.display()
            );
            fs::remove_file(socket)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener =
        UnixListener::bind(socket).with_context(|| format!("binding {}", socket.display()))?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o660))?;
    let owner = fs::symlink_metadata(socket)?.uid();
    if fs::metadata(runtime)?.uid() != owner {
        let _ = fs::remove_file(socket);
        bail!(
            "runtime directory {} is not owned by the helper user",
            runtime.display()
        );
    }
    Ok(listener)
}

pub async fn serve(host: Arc<Host>, socket: &Path) -> Result<()> {
    let (_signals, never) = tokio::sync::mpsc::channel(1);
    serve_until(host, socket, never, SHUTDOWN_GRACE).await
}

/// Serve until the first message on `signals` (SIGTERM/SIGINT in the
/// binary), then stop starting new steps and wait up to `grace` for all active
/// steps or a migration effect to finish. A second message exits
/// immediately. Connections keep being served while draining, so status reads
/// and durable submissions still work, but new migration effects are refused;
/// accepted jobs resume on the next start.
pub async fn serve_until(
    host: Arc<Host>,
    socket: &Path,
    signals: tokio::sync::mpsc::Receiver<()>,
    grace: Duration,
) -> Result<()> {
    serve_until_with_controller(host, socket, signals, grace, None).await
}

fn allowed_peer(stream: &UnixStream, controller_uid: u32) -> Result<()> {
    let uid = stream
        .peer_cred()
        .context("obtaining helper socket credentials")?
        .uid();
    ensure!(
        uid == 0 || uid == controller_uid,
        "unexpected helper peer UID {uid}"
    );
    Ok(())
}

/// A managed helper requires a non-root controller UID. Root retains access
/// for bootstrap and local operator commands. Other backends retain their
/// existing socket permissions and use no external account lookup.
pub async fn serve_until_with_controller(
    host: Arc<Host>,
    socket: &Path,
    mut signals: tokio::sync::mpsc::Receiver<()>,
    grace: Duration,
    controller_uid: Option<u32>,
) -> Result<()> {
    ensure!(
        controller_uid != Some(0) && host.binding.managed.is_some() == controller_uid.is_some(),
        "managed service requires the unprivileged controller UID"
    );
    let listener = bind(socket)?;
    let slots = Arc::new(tokio::sync::Semaphore::new(64));
    let worker = host.clone();
    let connections = host.clone();
    let accept = async move {
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => return anyhow::Error::from(error),
            };
            if let Some(uid) = controller_uid
                && let Err(error) = allowed_peer(&stream, uid)
            {
                eprintln!("hearth-host refused peer: {error:#}");
                continue;
            }
            // Bound idle clients as well as active RPCs. Backpressure here
            // leaves the dispatcher and shutdown signals independently polled.
            let permit = slots
                .clone()
                .acquire_owned()
                .await
                .expect("semaphore stays open");
            let host = connections.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(error) = connection(host, stream).await {
                    eprintln!("hearth-host connection error: {error:#}");
                }
            });
        }
    };
    let work = worker.worker();
    tokio::pin!(accept, work);
    tokio::select! {
        error = &mut accept => return Err(error.context("accepting helper connections")),
        _ = &mut work => bail!("helper worker stopped"),
        Some(()) = signals.recv() => {}
    }
    eprintln!(
        "hearth-host stopping: no new steps start; waiting up to {}s for active steps (signal again to exit now)",
        grace.as_secs()
    );
    host.request_shutdown();
    // First drain every borrowed job future. The write guard also waits
    // for a migration RPC already inside its effect when the signal arrived.
    let drained = async {
        (&mut work).await;
        let _idle = host.execution.write().await;
    };
    tokio::select! {
        _ = drained => {
            eprintln!("hearth-host stopped with no step or migration effect in flight");
            Ok(())
        }
        _ = sleep(grace) => {
            eprintln!("hearth-host stop grace expired with a step still in flight; exiting");
            Ok(())
        }
        Some(()) = signals.recv() => {
            eprintln!("hearth-host received a second stop signal; exiting immediately");
            Ok(())
        }
        error = &mut accept => Err(error.context("accepting helper connections")),
    }
}

pub(super) fn helper_exchange_timeout(request: &HostRequest) -> Duration {
    use crate::control::migration::HostMigrationRequest;
    match request {
        HostRequest::Migration { request, .. }
            if matches!(
                request.as_ref(),
                HostMigrationRequest::Prepare { .. }
                    | HostMigrationRequest::Fence { .. }
                    | HostMigrationRequest::Seal { .. }
                    | HostMigrationRequest::Cleanup { .. }
                    | HostMigrationRequest::Abort { .. }
            ) =>
        {
            Duration::from_secs(72 * 3600)
        }
        _ => EXCHANGE_TIMEOUT,
    }
}

pub async fn rpc(socket: &Path, request: &HostRequest) -> Result<HostResponse> {
    let body = serde_json::to_vec(request)?;
    ensure!(body.len() <= MAX_HOST_MESSAGE, "helper request too large");
    let mut stream = timeout(CONNECT_TIMEOUT, UnixStream::connect(socket))
        .await
        .map_err(|_| anyhow!("timed out connecting to the host helper"))?
        .with_context(|| format!("connecting to host helper {}", socket.display()))?;
    let mut buffer = Vec::new();
    timeout(helper_exchange_timeout(request), async {
        stream.write_all(&body).await?;
        stream.shutdown().await?;
        (&mut stream)
            .take(MAX_HOST_MESSAGE as u64 + 1)
            .read_to_end(&mut buffer)
            .await
    })
    .await
    .map_err(|_| anyhow!("host helper exchange timed out"))??;
    ensure!(
        buffer.len() <= MAX_HOST_MESSAGE,
        "host helper response too large"
    );
    let envelope: Envelope =
        serde_json::from_slice(&buffer).context("invalid host helper response")?;
    if !envelope.ok {
        let message = format!(
            "host helper error: {}",
            envelope.error.unwrap_or_else(|| "unspecified".into())
        );
        return Err(match envelope.code {
            Some(code) => anyhow::Error::new(HelperError { code, message }),
            None => anyhow!(message),
        });
    }
    let response = envelope
        .response
        .ok_or_else(|| anyhow!("host helper response missing"))?;
    match request {
        HostRequest::Submit { environment, .. }
        | HostRequest::Status { environment, .. }
        | HostRequest::Migration { environment, .. }
        | HostRequest::PlanEnrollment { environment, .. }
        | HostRequest::InspectOperation { environment, .. } => {
            ensure!(
                &response.environment == environment,
                "host helper answered for a different environment"
            )
        }
        HostRequest::SubmitBound { binding, .. }
        | HostRequest::ImportedVms { binding }
        | HostRequest::Inventory { binding }
        | HostRequest::VmStates { binding } => ensure!(
            response.binding.as_ref() == Some(binding.as_ref())
                && response.environment == binding.environment,
            "helper answered for a different backend/scope binding"
        ),
        HostRequest::Health | HostRequest::OwnedResources => {}
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn managed_peers_are_checked_before_reading_a_request() {
        let (stream, _other) = UnixStream::pair().unwrap();
        let uid = stream.peer_cred().unwrap().uid();
        allowed_peer(&stream, uid).unwrap();
        let other_uid = if uid == 1 { 2 } else { 1 };
        assert_eq!(allowed_peer(&stream, other_uid).is_ok(), uid == 0);
    }
}
