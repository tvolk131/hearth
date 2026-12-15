use std::time::Duration;

use anyhow::{Context, Result, ensure};
use hearth::control::{
    protocol::{Operation, OperationStatus, Request, Response},
    transport::{ClientSession, Profile, ProfileBinding},
};
use tokio::time::{sleep, timeout};

use super::output::clean;

pub(super) async fn follow(
    profile: &Profile,
    binding: &ProfileBinding,
    request: Request,
    seconds: u64,
    human: bool,
) -> Result<Response> {
    let client = ClientSession::open(profile, Some(binding)).await?;
    let result = submit_and_wait(&client, request, seconds, human).await;
    client.close().await;
    result
}

async fn submit_and_wait(
    client: &ClientSession,
    request: Request,
    seconds: u64,
    human: bool,
) -> Result<Response> {
    // Submit at most once. From here on, a timeout, cancellation or transport
    // error can only interrupt observation of the accepted operation.
    let (id, initial) = if let Request::GetOperation { operation_id } = request {
        (operation_id, None)
    } else {
        let response = client.request(request).await?;
        if !response.ok {
            return Ok(response);
        }
        let id = response
            .result
            .as_ref()
            .and_then(|value| value["operation_id"].as_str())
            .context("controller omitted the operation ID")?
            .to_owned();
        (id, Some(response))
    };
    let display_id = clean(&id);
    eprintln!("operation_id: {display_id}");
    timeout(Duration::from_secs(seconds), poll(client, &id, initial, human))
        .await
        .with_context(|| format!("timed out after {seconds}s waiting for {display_id}. Server work is unaffected. Resume with operations wait --operation-id {display_id}"))?
}

async fn poll(
    client: &ClientSession,
    id: &str,
    mut initial: Option<Response>,
    human: bool,
) -> Result<Response> {
    let mut last = None;
    loop {
        let response = match initial.take() {
            Some(response) => response,
            None => {
                client
                    .request(Request::GetOperation {
                        operation_id: id.to_owned(),
                    })
                    .await?
            }
        };
        if !response.ok {
            return Ok(response);
        }
        let result = response.result.as_ref().context("missing operation")?;
        let operation: Operation =
            serde_json::from_value(result.clone()).context("malformed operation")?;
        ensure!(
            operation.operation_id == id,
            "controller returned a different operation"
        );
        if operation.status.is_terminal() || operation.status == OperationStatus::Blocked {
            return Ok(response);
        }
        if human {
            let message = format!(
                "{}  {}",
                result["status"].as_str().unwrap_or_default(),
                clean(&operation.step)
            );
            if last.as_ref() != Some(&message) {
                eprintln!("{message}");
                last = Some(message);
            }
        }
        sleep(Duration::from_secs(1)).await;
    }
}
