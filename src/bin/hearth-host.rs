use std::{path::PathBuf, sync::Arc};

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use hearth::control::host::{
    Host, HostConfig, HostRequest, SHUTDOWN_GRACE, rpc, serve_until_with_controller, valid_label,
};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
#[command(
    version,
    name = "hearth-host",
    about = "Privileged Proxmox helper for managed hosts, trials and isolated labs"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        socket: PathBuf,
        #[arg(long, conflicts_with_all = ["simulate", "environment", "world", "physical_trial_config", "managed_config"], required_unless_present_any = ["simulate", "physical_trial_config", "managed_config"])]
        lab_config: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["simulate", "environment", "world", "lab_config"])]
        physical_trial_config: Option<PathBuf>,
        #[arg(long, requires = "controller_user", conflicts_with_all = ["simulate", "environment", "world", "lab_config", "physical_trial_config"])]
        managed_config: Option<PathBuf>,
        /// Dedicated local account permitted on the managed helper socket.
        #[arg(long, requires = "managed_config")]
        controller_user: Option<String>,
        #[arg(long, requires = "environment")]
        simulate: bool,
        #[arg(long, requires = "simulate")]
        environment: Option<String>,
        #[arg(long, requires = "simulate")]
        world: Option<PathBuf>,
    },
    Health {
        #[arg(long)]
        socket: PathBuf,
    },
    Provenance {
        #[arg(long)]
        socket: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Serve {
            state_dir,
            socket,
            lab_config,
            physical_trial_config,
            managed_config,
            controller_user,
            simulate,
            environment,
            world,
        } => {
            let config = match (lab_config, physical_trial_config, managed_config) {
                (Some(file), None, None) => HostConfig::lab(state_dir, &file)?,
                (None, Some(file), None) => HostConfig::physical_trial(state_dir, &file)?,
                (None, None, Some(file)) => HostConfig::managed(state_dir, &file)?,
                (None, None, None) => {
                    ensure!(simulate, "either --lab-config or --simulate is required");
                    let environment = environment.unwrap_or_default();
                    let world = world.unwrap_or_else(|| state_dir.join("simulated-world.json"));
                    HostConfig::simulated(state_dir, &environment, world)
                }
                _ => anyhow::bail!("choose exactly one helper backend"),
            };
            let controller_uid = controller_user
                .as_deref()
                .map(resolve_controller)
                .transpose()?;
            let host = Arc::new(Host::open(config).await?);
            eprintln!(
                "hearth-host serving environment {} on {}",
                host.environment(),
                socket.display()
            );
            serve_until_with_controller(
                host,
                &socket,
                stop_signals()?,
                SHUTDOWN_GRACE,
                controller_uid,
            )
            .await
        }
        Command::Health { socket } => {
            let response = rpc(&socket, &HostRequest::Health).await?;
            println!("{}", serde_json::to_string(&response)?);
            Ok(())
        }
        Command::Provenance { socket } => {
            let response = rpc(&socket, &HostRequest::OwnedResources).await?;
            println!("{}", serde_json::to_string(&response)?);
            Ok(())
        }
    }
}

// Resolve the root-specified service account once, before opening any state.
// Use the system account database, including the host's configured NSS sources.
fn resolve_controller(name: &str) -> Result<u32> {
    ensure!(valid_label(name, 32), "invalid controller account name");
    let output = std::process::Command::new("/usr/bin/id")
        .args(["-u", name])
        .env_clear()
        .output()?;
    ensure!(output.status.success(), "controller account lookup failed");
    let uid = std::str::from_utf8(&output.stdout)?.trim().parse::<u32>()?;
    ensure!(uid > 0, "controller account must be unprivileged");
    Ok(uid)
}

/// Forward every SIGTERM and SIGINT. The first lets the in-flight step finish;
/// a second one stops the helper immediately.
fn stop_signals() -> Result<tokio::sync::mpsc::Receiver<()>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(()) = terminate.recv() => {}
                Some(()) = interrupt.recv() => {}
                else => break,
            }
            if sender.send(()).await.is_err() {
                break;
            }
        }
    });
    Ok(receiver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_command_requires_a_dedicated_unprivileged_account() {
        let mut args = vec![
            "hearth-host",
            "serve",
            "--state-dir",
            "/unused",
            "--socket",
            "/unused/sock",
            "--managed-config",
            "/unused/config.json",
        ];
        assert!(Cli::try_parse_from(&args).is_err());
        args.extend(["--controller-user", "hearth"]);
        assert!(Cli::try_parse_from(&args).is_ok());
        assert!(resolve_controller("root").is_err());
        assert!(resolve_controller("--help").is_err());
        assert!(resolve_controller("0").is_err());
    }
}
