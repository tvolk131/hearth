//! Dispatch of accepted operations, retry backoff, and graceful shutdown.

use super::*;
use std::{future::poll_fn, pin::Pin, task::Poll};

// Limit simultaneous Proxmox tasks and the state held across awaits.
const MAX_ACTIVE: usize = 2;
const IDLE: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq, Eq)]
enum Scope {
    Global,
    Lifecycle { owner: String, vm_id: u16 },
}

impl Scope {
    fn for_job(record: &HostJob) -> Self {
        let job = &record.job;
        // Both the frozen payload and the retained step list must describe a
        // power transition. Even separate creates compete for global admission.
        let effect = match job.kind {
            JobKind::Start => Step::Start,
            JobKind::Stop => Step::Stop,
            JobKind::Shutdown => Step::Shutdown,
            _ => return Self::Global,
        };
        if let Some(vm) = &job.vm
            && vm.owner == job.owner.user_id
            && job.extension.is_none()
            && job.policy_change.is_none()
            && job.disk_shrink.is_none()
            && record
                .steps
                .iter()
                .map(|r| r.step)
                .eq([Step::Verify, effect])
        {
            return Self::Lifecycle {
                owner: vm.owner.clone(),
                vm_id: vm.vm_id,
            };
        }
        Self::Global
    }
}

// Borrow the Host, never spawn detached executors. Dropping the dispatcher
// (forced exit or simulated process crash) drops every attempt and its guards.
struct Active<'a> {
    scope: Scope,
    attempt: Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>,
}

async fn complete_one(active: &mut Vec<Active<'_>>) -> Result<()> {
    let (index, result) = poll_fn(|cx| {
        for (index, job) in active.iter_mut().enumerate() {
            if let Poll::Ready(result) = job.attempt.as_mut().poll(cx) {
                return Poll::Ready((index, result));
            }
        }
        Poll::Pending
    })
    .await;
    active.swap_remove(index);
    result
}

#[derive(Default)]
struct Ready {
    jobs: Vec<(String, Scope)>,
    retry_in: Option<Duration>,
}

fn select(journal: &Journal, active: &[Active<'_>], now: u64) -> Ready {
    let mut ready = Ready::default();
    let mut owners = BTreeSet::new();
    let mut machines = BTreeSet::new();
    for job in active {
        let Scope::Lifecycle { owner, vm_id } = &job.scope else {
            return ready;
        };
        owners.insert(owner.as_str());
        machines.insert(*vm_id);
    }
    let mut pending: Vec<_> = journal
        .jobs
        .values()
        .filter(|job| {
            matches!(
                job.status,
                OperationStatus::Queued | OperationStatus::Running
            )
        })
        .map(|job| (job.steps.iter().any(|s| s.phase == Phase::Intent), job))
        .collect();
    // A process can exit with multiple receipts. Reconcile outstanding
    // intents before admitting new global work (including a newly due retry).
    pending.sort_by_key(|(intent, job)| (!intent, job.sequence));
    for (intent, record) in pending {
        if active.len() + ready.jobs.len() == MAX_ACTIVE {
            break;
        }
        let job = &record.job;
        // Reserve both keys even while waiting for a retry or an earlier
        // job. This keeps later submissions from jumping either queue.
        let first_owner = owners.insert(job.owner.user_id.as_str());
        let first_vm = job.vm.as_ref().is_none_or(|vm| machines.insert(vm.vm_id));
        if !first_owner || !first_vm {
            continue;
        }
        // A retry from a previous attempt can still be recorded at a crash.
        // Never let a backward clock step hide a subsequent durable intent.
        if !intent
            && let Some(retry) = &record.retry
            && retry.next_attempt_ms > now
        {
            let delay = Duration::from_millis(retry.next_attempt_ms - now);
            ready.retry_in = Some(ready.retry_in.map_or(delay, |old| old.min(delay)));
            continue;
        }
        let scope = Scope::for_job(record);
        if scope == Scope::Global {
            // Drain before runnable exclusive work. Later lifecycle requests
            // cannot keep filling the slots and starving it.
            if active.is_empty() && ready.jobs.is_empty() {
                ready.jobs.push((job.operation_id.clone(), scope));
            }
            break;
        }
        ready.jobs.push((job.operation_id.clone(), scope));
    }
    ready
}

impl Host {
    async fn attempt(&self, id: &str) -> Result<()> {
        if self.stopping() {
            return Ok(());
        }
        let boot_id = self
            .check_host()
            .await
            .context("host identity check failed; leaving operations queued")?;
        if self.stopping() {
            return Ok(());
        }
        match self.run_job(id, &boot_id).await {
            Ok(()) => Ok(()),
            Err(error) if error.chain().any(|cause| cause.is::<Crash>()) => Err(error),
            Err(error) if error.chain().any(|cause| cause.is::<ShuttingDown>()) => Ok(()),
            Err(error) => self.settle_failure(id, &error),
        }
    }

    fn reserve(&self, id: String, scope: Scope) -> Active<'_> {
        let exclusive = scope == Scope::Global;
        let attempt = Box::pin(async move {
            // Tokio gives queued writers priority. Migration RPCs get a turn
            // even while new lifecycle work keeps arriving.
            if exclusive {
                let _guard = self.execution.write().await;
                self.attempt(&id).await
            } else {
                let _guard = self.execution.read().await;
                self.attempt(&id).await
            }
        });
        Active { scope, attempt }
    }

    async fn dispatch(&self) -> Result<Option<Duration>> {
        let _dispatcher = self.dispatcher.lock().await;
        let mut active: Vec<Active<'_>> = Vec::with_capacity(MAX_ACTIVE);
        let mut failure = None;
        loop {
            let mut retry_in = None;
            if !self.stopping() && failure.is_none() {
                match self.journal() {
                    Ok(journal) => {
                        let ready = select(&journal, &active, error_policy::now_ms());
                        retry_in = ready.retry_in;
                        for (id, scope) in ready.jobs {
                            active.push(self.reserve(id, scope));
                        }
                    }
                    Err(error) => failure = Some(error),
                }
            }
            if active.is_empty() {
                return failure.map_or(Ok(retry_in), Err);
            }

            // A slow UPID must not hold up an independent submission or retry.
            // Do not rescan the journal on each poll of a running task.
            let listen = active.len() < MAX_ACTIVE
                && active[0].scope != Scope::Global
                && !self.stopping()
                && failure.is_none();
            tokio::select! {
                biased;
                result = complete_one(&mut active) => {
                    if let Err(error) = result {
                        if error.chain().any(|cause| cause.is::<Crash>()) {
                            return Err(error);
                        }
                        // Infrastructure errors pause dispatch. Let siblings
                        // finish recording any effects already in progress.
                        failure.get_or_insert(error);
                    }
                }
                _ = self.notify.notified(), if listen => {}
                _ = sleep(retry_in.unwrap_or_default()), if listen && retry_in.is_some() => {}
            }
        }
    }

    /// Run all currently eligible jobs, leaving future retries pending.
    pub async fn run_pending(&self) -> Result<()> {
        self.dispatch().await.map(|_| ())
    }

    pub async fn worker(&self) {
        while !self.stopping() {
            let idle = match self.dispatch().await {
                Ok(retry) => retry.unwrap_or(IDLE).min(IDLE),
                Err(error) => {
                    eprintln!("hearth-host worker paused: {error:#}");
                    if error.chain().any(|cause| cause.is::<Crash>()) {
                        return;
                    }
                    IDLE
                }
            };
            if self.stopping() {
                return;
            }
            tokio::select! {
                _ = self.notify.notified() => {}
                _ = sleep(idle) => {}
            }
        }
    }

    /// Stop dispatching. Each active step finishes and any remaining steps
    /// stay journaled for the next start.
    pub fn request_shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Whether any step of the job has an effect intent without verification.
    fn intent_outstanding(&self, operation_id: &str) -> Result<bool> {
        Ok(self
            .journal()?
            .jobs
            .get(operation_id)
            .is_some_and(|job| job.steps.iter().any(|step| step.phase == Phase::Intent)))
    }

    /// Decide what a failed job attempt means. A retryable error only stays
    /// retryable while no effect intent is outstanding; anything unclassified
    /// is ambiguous.
    fn failure_class(&self, operation_id: &str, error: &anyhow::Error) -> Result<ErrorClass> {
        Ok(match class_of(error) {
            Some(ErrorClass::Permanent) if !self.intent_outstanding(operation_id)? => {
                ErrorClass::Permanent
            }
            Some(ErrorClass::Retryable) if !self.intent_outstanding(operation_id)? => {
                ErrorClass::Retryable
            }
            _ => ErrorClass::Ambiguous,
        })
    }

    fn settle_failure(&self, operation_id: &str, error: &anyhow::Error) -> Result<()> {
        let message = format!("{error:#}");
        let class = self.failure_class(operation_id, error)?;
        if class != ErrorClass::Retryable {
            return self.block(operation_id, &message, class);
        }
        let policy = self.retry;
        self.change(|journal| {
            let job = journal
                .jobs
                .get_mut(operation_id)
                .ok_or_else(|| anyhow!("operation missing"))?;
            if job.status.is_terminal() || job.status == OperationStatus::Blocked {
                return Ok(());
            }
            let now = crate::control::store::now();
            job.updated_at = Some(now);
            match policy.record(job.retry.as_ref(), &job.step, error_policy::now_ms()) {
                error_policy::RetryDecision::Retry(state) => {
                    job.error = Some(format!(
                        "retry {} of step {} scheduled after a transient failure: {message}",
                        state.attempts, state.step
                    ));
                    job.retry = Some(state);
                }
                error_policy::RetryDecision::Exhausted { attempts, elapsed } => {
                    job.status = OperationStatus::Blocked;
                    job.error = Some(format!(
                        "step {} kept failing transiently for {}s over {attempts} attempts; retry budget exhausted: {message}",
                        job.step,
                        elapsed.as_secs()
                    ));
                    job.failure = Some(ErrorClass::Retryable);
                    job.retry = None;
                    job.finished_at = Some(now);
                }
            }
            Ok(())
        })
    }

    fn block(&self, operation_id: &str, error: &str, class: ErrorClass) -> Result<()> {
        self.change(|journal| {
            let job = journal
                .jobs
                .get_mut(operation_id)
                .ok_or_else(|| anyhow!("operation missing"))?;
            if !matches!(
                job.status,
                OperationStatus::Verified | OperationStatus::Blocked | OperationStatus::Cancelled
            ) {
                job.status = OperationStatus::Blocked;
                job.error = Some(error.into());
                job.failure = Some(class);
                job.retry = None;
                job.updated_at = Some(crate::control::store::now());
                job.finished_at = job.updated_at;
            }
            Ok(())
        })
    }
}
