use std::{
    env, fs,
    io::{ErrorKind, Read},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use hearth::control::{
    protocol::{MAX_RESPONSE, Request, Response},
    store::valid_name,
    transport::{self, Descriptor, Profile, ProfileBinding},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub(super) struct Destination {
    /// Write a private profile to a new file.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Save a named profile under $XDG_CONFIG_HOME/hearth/profiles or ~/.config/hearth/profiles.
    #[arg(long)]
    name: Option<String>,
}

fn directory() -> Result<PathBuf> {
    let root = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".config"))
        })
        .context("set HOME or XDG_CONFIG_HOME, or use an explicit profile path")?;
    Ok(root.join("hearth/profiles"))
}

fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}

fn named(name: &str) -> Result<PathBuf> {
    ensure!(
        valid_profile_name(name),
        "profile names must start with a letter or digit and contain at most 64 ASCII letters, digits, hyphens or underscores"
    );
    Ok(directory()?.join(format!("{name}.json")))
}

pub(super) fn list() -> Result<Value> {
    let entries = match fs::read_dir(directory()?) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(json!([])),
        Err(error) => return Err(error.into()),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && let Some(name) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.strip_suffix(".json"))
            && valid_profile_name(name)
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(json!(names))
}

fn read_document<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "expected a regular JSON file");
    let mut bytes = Vec::new();
    file.take(MAX_RESPONSE as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_RESPONSE,
        "JSON document exceeds size limit"
    );
    // Never echo input (including keys accidentally supplied as JSON) in diagnostics.
    serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid document in {}", path.display()))
}

pub(super) fn load(selection: Option<&Path>) -> Result<Profile> {
    let selection =
        selection.context("select a profile with --profile NAME_OR_PATH or HEARTH_PROFILE")?;
    // A file in the working directory must never shadow a configured name.
    match selection.to_str().filter(|s| valid_profile_name(s)) {
        Some(name) => read_document(&named(name)?),
        None => read_document(selection),
    }
}

// write_new also syncs the containing directory. A bare filename's parent
// would otherwise be the empty path instead of the current directory.
pub(super) fn file_path(path: &Path) -> PathBuf {
    Path::new(".").join(path)
}

fn create_profile(
    identity: &Path,
    server: Descriptor,
    pin: &str,
) -> Result<(Profile, ProfileBinding)> {
    ensure!(
        server.endpoint.id
            == pin
                .parse::<iroh::EndpointId>()
                .context("invalid server endpoint ID")?,
        "server identity does not match the explicitly trusted endpoint"
    );
    // Check the supplied path before canonicalizing so a symlink is refused.
    let key = transport::load_identity(identity)?;
    let profile = Profile {
        schema: 1,
        identity: identity.canonicalize()?,
        server,
    };
    let binding = transport::profile_binding(&profile)?;
    ensure!(
        key.public().to_string() == binding.device_id,
        "device identity changed"
    );
    Ok((profile, binding))
}

impl Destination {
    fn prepare(self) -> Result<PathBuf> {
        let path = if let Some(name) = self.name {
            let path = named(&name)?;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(directory()?)?;
            path
        } else {
            self.output.context("specify --output or --name")?
        };
        let output = file_path(&path);
        ensure!(
            output.parent().is_some_and(Path::is_dir),
            "profile directory does not exist"
        );
        ensure!(
            matches!(output.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound),
            "cannot create new profile {}: destination exists or is inaccessible",
            path.display()
        );
        Ok(path)
    }
}

fn save(path: &Path, profile: &Profile) -> Result<Value> {
    // Recheck with exclusive creation even after the local preflight.
    transport::write_new(&file_path(path), &serde_json::to_vec_pretty(profile)?)
        .with_context(|| format!("create new profile {}", path.display()))?;
    Ok(
        json!({"profile":path, "server_id":profile.server.endpoint.id.to_string(),
            "environment":profile.server.environment}),
    )
}

fn routed(mut server: Descriptor, direct: Option<SocketAddr>) -> Descriptor {
    if let Some(address) = direct {
        server.endpoint = iroh::EndpointAddr::new(server.endpoint.id).with_ip_addr(address);
    }
    server
}

pub(super) fn profile(
    identity: &Path,
    server: &Path,
    pin: &str,
    destination: Destination,
    direct: Option<SocketAddr>,
) -> Result<Value> {
    let server = routed(read_document(server)?, direct);
    let (profile, _) = create_profile(identity, server, pin)?;
    save(&destination.prepare()?, &profile)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invitation {
    schema: u32,
    server: Descriptor,
    endpoint_id: String,
    user_id: String,
}

pub(super) async fn invite(
    profile: &Profile,
    expected: Option<&ProfileBinding>,
    user_id: String,
    endpoint_id: iroh::EndpointId,
    label: String,
    output: &Path,
    direct: Option<SocketAddr>,
) -> Result<Response> {
    let path = file_path(output);
    ensure!(
        path.parent().is_some_and(Path::is_dir),
        "invitation directory does not exist"
    );
    ensure!(
        matches!(path.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound),
        "invitation output already exists or is inaccessible; no request was sent"
    );
    let invitation = Invitation {
        schema: 1,
        server: routed(profile.server.clone(), direct),
        endpoint_id: endpoint_id.to_string(),
        user_id,
    };
    let request = Request::EnrollDevice {
        user_id: invitation.user_id.clone(),
        endpoint_id: invitation.endpoint_id.clone(),
        label,
    };
    let response = transport::rpc_bound(profile, request, expected).await?;
    if !response.ok {
        return Ok(response);
    }
    ensure!(
        response
            .result
            .as_ref()
            .is_some_and(|result| result["updated"] == true),
        "unexpected enrollment reply; check devices before retrying"
    );
    transport::write_new(&path, &serde_json::to_vec_pretty(&invitation)?).context(
        "device enrolled but invitation could not be saved; check devices before retrying",
    )?;
    Ok(Response::from_result(Ok(json!({
        "invitation":output, "server_id":invitation.server.endpoint.id.to_string(),
        "environment":invitation.server.environment, "endpoint_id":invitation.endpoint_id, "user_id":invitation.user_id,
    }))))
}

pub(super) async fn join(
    identity: &Path,
    invitation: &Path,
    pin: &str,
    expected: Option<&ProfileBinding>,
    destination: Destination,
    direct: Option<SocketAddr>,
) -> Result<Response> {
    let invitation: Invitation = read_document(invitation)?;
    ensure!(
        invitation.schema == 1 && valid_name(&invitation.user_id),
        "invalid invitation schema or user"
    );
    let (profile, binding) = create_profile(identity, routed(invitation.server, direct), pin)?;
    ensure!(
        binding.device_id == invitation.endpoint_id,
        "invitation is for a different device"
    );
    ensure!(
        expected.is_none_or(|expected| *expected == binding),
        "profile identity changed; no request was sent"
    );
    let path = destination.prepare()?;
    // The invitation is public and unsigned. Only the pinned controller can
    // attest to the current user assignment for this exact device and environment.
    let response = transport::rpc_bound(&profile, Request::Whoami {}, Some(&binding)).await?;
    if !response.ok {
        return Ok(response);
    }
    ensure!(
        response
            .result
            .as_ref()
            .is_some_and(|result| result["user_id"] == invitation.user_id),
        "controller account does not match the invitation user"
    );
    ensure!(
        transport::profile_binding(&profile)? == binding,
        "device key changed during enrollment verification"
    );
    let mut saved = save(&path, &profile)?;
    saved["endpoint_id"] = json!(binding.device_id);
    saved["user_id"] = json!(invitation.user_id);
    Ok(Response::from_result(Ok(saved)))
}
