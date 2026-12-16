//! Exercise the actual binary against disposable identities and a loopback-only
//! controller. No running daemon, user profiles, or external services required.
use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output, Stdio},
    sync::Arc,
};

use hearth::control::{
    protocol::{OperationStatus, Request},
    store::{Binding, Store},
    transport::{self, Descriptor, Network, Profile},
};
use iroh::SecretKey;
use serde_json::{Value, json};
use tempfile::TempDir;

const ENVIRONMENT: &str = "0123456789abcdef0123456789abcdef";

fn cli(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hearth"));
    command
        .current_dir(dir)
        .env("XDG_CONFIG_HOME", dir)
        .env_remove("HEARTH_PROFILE");
    command
}

fn run(dir: &Path, args: &[&str]) -> Output {
    cli(dir).args(args).output().unwrap()
}

fn success(output: &Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn json_output(output: &Output) -> Value {
    serde_json::from_str(&success(output)).unwrap()
}

fn fails(output: Output, message: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "{output:?}"
    );
}

#[test]
fn help_completion_and_mutation_guards_are_local() {
    let dir = tempfile::tempdir().unwrap();
    let call = |args: &[&str]| run(dir.path(), args);
    let help = success(&call(&["--help"]));
    for text in [
        "HEARTH_PROFILE",
        "join",
        "invite",
        "--human",
        "--json",
        "operations wait",
    ] {
        assert!(help.contains(text), "{help}");
    }
    assert_eq!(
        success(&call(&["--version"])).trim(),
        concat!("hearth ", env!("CARGO_PKG_VERSION"))
    );
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        assert!(success(&call(&["completions", shell])).contains("hearth"));
    }
    fails(call(&["vm", "stop", "--vm-id", "9001"]), "--confirm-stop");
    fails(
        call(&[
            "delete-user",
            "--user-id",
            "alice",
            "--expected-revision",
            "0",
        ]),
        "--confirm-delete",
    );
    fails(
        call(&["revoke-device", "--endpoint-id", "example"]),
        "--confirm-revoke",
    );
    fails(call(&["--wait", "vm", "list"]), "--wait requires");
    fails(
        call(&["vm", "start", "--vm-id", "1", "--request-id", "bad id"]),
        "--request-id",
    );
    let before_connect = call(&["--profile", "./missing.json", "vm", "start", "--vm-id", "1"]);
    assert!(!String::from_utf8_lossy(&before_connect.stderr).contains("request_id:"));
    fails(before_connect, "missing.json");
    assert!(!call(&["--human", "--json", "profiles"]).status.success());
    assert!(
        !call(&[
            "operations",
            "wait",
            "--operation-id",
            "one",
            "--timeout-seconds",
            "0"
        ])
        .status
        .success()
    );
}

#[test]
fn named_profiles_preserve_pins_and_machine_output() {
    let dir = tempfile::tempdir().unwrap();
    let call = |args: &[&str]| run(dir.path(), args);
    let id = json_output(&call(&["identity", "new", "--path", "key"]))["endpoint_id"].clone();
    assert_eq!(
        json_output(&call(&["--json", "identity", "show", "--path", "key"])),
        json!({"endpoint_id":id})
    );
    let human = success(&call(&["--human", "identity", "show", "--path", "key"]));
    assert!(human.contains("endpoint ID") && human.contains(id.as_str().unwrap()));
    let pin = SecretKey::generate().public();
    let descriptor = Descriptor {
        schema: 1,
        endpoint: iroh::EndpointAddr::new(pin),
        environment: ENVIRONMENT.into(),
        network: Network::Loopback,
    };
    fs::write(
        dir.path().join("server.json"),
        serde_json::to_vec(&descriptor).unwrap(),
    )
    .unwrap();
    let pin = pin.to_string();
    let base = [
        "profile",
        "--identity",
        "key",
        "--server",
        "server.json",
        "--expected-server",
        &pin,
        "--name",
    ];
    let save = |name| call(&[&base[..], &[name]].concat());
    fails(save("../bad"), "profile names");
    let saved = json_output(&save("lab"));
    assert_eq!(saved["server_id"], pin);
    assert_private(dir.path().join("hearth/profiles/lab.json").as_path());
    fails(save("lab"), "create new profile");
    assert_eq!(json_output(&call(&["profiles"])), json!(["lab"]));
    // An unrelated current-directory file must not shadow a named profile.
    fs::write(dir.path().join("lab"), "other profile").unwrap();
    let expected = json!({"server_id":pin,"environment":ENVIRONMENT,"device_id":id});
    for (profile, args) in [
        ("lab", vec!["--human", "profile-info"]),
        ("missing", vec!["--profile", "lab", "profile-info"]),
        ("missing", vec!["profile-info", "--profile", "lab"]),
    ] {
        let output = cli(dir.path())
            .env("HEARTH_PROFILE", profile)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(json_output(&output), expected);
        assert!(output.stderr.is_empty());
    }
}

fn assert_private(path: &Path) {
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
}

struct Lab {
    directory: TempDir,
    store: Arc<Store>,
    admin: String,
    server: Descriptor,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Lab {
    async fn start() -> Self {
        Self::with_binding(Binding {
            environment: ENVIRONMENT.into(),
            backend: "simulated".into(),
            disk_capacity_mib: 2048,
            min_memory_capacity_mib: 1024,
            guest_images: vec![],
            physical_trial: None,
            managed: None,
        })
        .await
    }

    async fn with_binding(binding: Binding) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let endpoint = transport::endpoint(SecretKey::generate(), Network::Loopback, 0, true)
            .await
            .unwrap();
        let server = Descriptor {
            schema: 1,
            endpoint: endpoint.addr(),
            environment: ENVIRONMENT.into(),
            network: Network::Loopback,
        };
        let identity = directory.path().join("admin.key");
        let admin = transport::generate_identity(&identity)
            .unwrap()
            .public()
            .to_string();
        let profile = Profile {
            schema: 1,
            identity,
            server: server.clone(),
        };
        fs::write(
            directory.path().join("admin.json"),
            serde_json::to_vec(&profile).unwrap(),
        )
        .unwrap();
        let store =
            Arc::new(Store::create(&directory.path().join("store.redb"), binding, &admin).unwrap());
        Self::settle(&store);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(transport::serve(endpoint, store.clone(), async {
            let _ = stopped.await;
        }));
        Self {
            directory,
            store,
            admin,
            server,
            stop,
            task,
        }
    }

    fn settle(store: &Store) {
        for record in store.pending().unwrap() {
            store
                .progress(
                    &record.public.operation_id,
                    OperationStatus::Verified,
                    "ready",
                    None,
                )
                .unwrap();
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        cli(self.directory.path())
            .env("HEARTH_PROFILE", "admin.json")
            .args(args)
            .output()
            .unwrap()
    }

    async fn finish(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_member_uses_the_catalog_and_sees_their_guest_login() {
    use hearth::control::managed::ManagedConfig;
    let mut config: ManagedConfig =
        serde_json::from_str(include_str!("fixtures/managed-config.json")).unwrap();
    config.binding.admin_only_mutations = false;
    config.binding.imported_vms.clear();
    let image = config.binding.images[0].clone();
    let lab = Lab::with_binding(Binding {
        environment: config.environment,
        backend: "managed".into(),
        disk_capacity_mib: config.binding.scope.capacity_mib,
        min_memory_capacity_mib: config.binding.scope.min_memory_capacity_mib,
        guest_images: vec![image.image_sha256.clone()],
        physical_trial: None,
        managed: Some(config.binding),
    })
    .await;
    let account = json_output(&lab.run(&[
        "create-user",
        "--user-id",
        "frank",
        "--budget-mib",
        "8192",
        "--min-memory-budget-mib",
        "512",
        "--max-cores",
        "2",
        "--max-vms",
        "1",
    ]));
    assert_eq!(account["ok"], true, "{account}");
    Lab::settle(&lab.store);
    let key = json_output(&lab.run(&["identity", "new", "--path", "frank.key"]));
    json_output(&lab.run(&[
        "invite",
        "--user-id",
        "frank",
        "--endpoint-id",
        key["endpoint_id"].as_str().unwrap(),
        "--label",
        "laptop",
        "--output",
        "invite.json",
    ]));
    json_output(&lab.run(&[
        "join",
        "--identity",
        "frank.key",
        "--expected-server",
        &lab.server.endpoint.id.to_string(),
        "--invitation",
        "invite.json",
        "--name",
        "frank",
    ]));
    let member = |args: &[&str]| lab.run(&[&["--profile", "frank"][..], args].concat());
    let table = success(&member(&["--human", "image-catalog"]));
    for text in [
        "MIN MiB",
        "SHA-256",
        &image.label,
        &image.os_version,
        &image.default_user,
        &image.image_sha256,
    ] {
        assert!(table.contains(text), "{table}");
    }
    fs::write(
        lab.directory.path().join("ssh.pub"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGT3dRd3uA9zT/qLn2AsdPk+8AtrOaE1abxprqSEusfe",
    )
    .unwrap();
    let created = json_output(&member(&[
        "vm",
        "create",
        "--name",
        "member-vm",
        "--disk-mib",
        "4096",
        "--memory-mib",
        "1024",
        "--min-memory-mib",
        "512",
        "--cores",
        "1",
        "--guest-image-sha256",
        &image.image_sha256,
        "--ssh-public-key-file",
        "ssh.pub",
    ]));
    assert_eq!(created["result"]["vm_id"], 9201, "{created}");
    Lab::settle(&lab.store);
    let dashboard = success(&member(&["--human", "dashboard"]));
    for text in [
        "GUEST ACCESS",
        "ADDRESS",
        "LOGIN",
        "10.0.0.201",
        "ubuntu",
        "member-vm",
    ] {
        assert!(dashboard.contains(text), "{dashboard}");
    }
    assert_eq!(member(&["devices"]).status.code(), Some(2));
    lab.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invitations_bind_only_a_verified_user_server_and_device() {
    let lab = Lab::start().await;
    let dir = lab.directory.path();
    let id = json_output(&lab.run(&["identity", "new", "--path", "device.key"]))["endpoint_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let pin = lab.server.endpoint.id.to_string();
    let invite = |file| {
        lab.run(&[
            "--expected-server-id",
            &pin,
            "--expected-environment",
            ENVIRONMENT,
            "--expected-device-id",
            &lab.admin,
            "invite",
            "--user-id",
            "erin",
            "--endpoint-id",
            &id,
            "--label",
            "My laptop",
            "--output",
            file,
        ])
    };
    fails(invite("admin.json"), "already exists");
    assert!(!lab.store.authorized(&id));
    let receipt = json_output(&invite("invitation.json"));
    assert_eq!(
        receipt,
        json!({"server_id":pin,"environment":ENVIRONMENT,"endpoint_id":id,"user_id":"erin","invitation":"invitation.json"})
    );
    let invitation = dir.join("invitation.json");
    let document: Value = serde_json::from_slice(&fs::read(&invitation).unwrap()).unwrap();
    assert_eq!(
        document,
        json!({"schema":1,"server":lab.server,"user_id":"erin","endpoint_id":id})
    );
    assert_private(&invitation);
    let devices = json_output(&lab.run(&["devices"]));
    assert!(
        devices["result"].as_array().unwrap().contains(
            &json!({"user_id":"erin","endpoint_id":id,"label":"My laptop","revoked":false})
        )
    );
    let table = success(&lab.run(&["--human", "devices"]));
    assert!(table.contains("ENDPOINT ID") && table.contains(&id) && table.contains("My laptop"));
    let dashboard = success(&lab.run(&["--human", "dashboard"]));
    for text in [
        "erin (admin)",
        ENVIRONMENT,
        "MiB free",
        "OPERATIONS",
        "My laptop",
    ] {
        assert!(dashboard.contains(text), "{dashboard}");
    }

    let join = |key, pin| {
        lab.run(&[
            "join",
            "--identity",
            key,
            "--invitation",
            "invitation.json",
            "--expected-server",
            pin,
            "--output",
            "new.json",
        ])
    };
    fails(join("admin.key", &pin), "different device");
    fails(join("device.key", &lab.admin), "trusted endpoint");
    symlink("device.key", dir.join("alias")).unwrap();
    fails(join("alias", &pin), "not a symlink");
    let mutate = |key: &str, value: Value| {
        let mut copy = document.clone();
        copy[key] = value;
        fs::write(&invitation, serde_json::to_vec(&copy).unwrap()).unwrap();
        join("device.key", &pin)
    };
    fails(mutate("schema", json!(2)), "invalid invitation");
    let invalid = mutate("secret", json!("must-never-echo"));
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("must-never-echo"));
    fails(invalid, "invalid document");
    fails(
        mutate("user_id", json!("someone")),
        "account does not match",
    );
    let mut foreign = document["server"].clone();
    foreign["environment"] = json!("f".repeat(32));
    let mismatch = mutate("server", foreign);
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(!dir.join("new.json").exists());
    fs::write(&invitation, serde_json::to_vec(&document).unwrap()).unwrap();
    let saved = json_output(&join("device.key", &pin));
    assert_eq!(
        saved,
        json!({"server_id":pin,"environment":ENVIRONMENT,"endpoint_id":id,"user_id":"erin","profile":"new.json"})
    );
    let path = dir.join("new.json");
    assert_private(&path);
    let original = fs::read(&path).unwrap();
    fails(join("device.key", &pin), "create new profile");
    assert_eq!(fs::read(path).unwrap(), original);
    let info = json_output(&lab.run(&["--profile", "new.json", "profile-info"]));
    assert_eq!(
        info,
        json!({"device_id":id,"environment":ENVIRONMENT,"server_id":pin})
    );
    // Enrollment still uses the administrator's route. A recipient may need
    // a different direct route when joining from a second network.
    let routed = lab.run(&[
        "invite",
        "--user-id",
        "erin",
        "--endpoint-id",
        &id.to_uppercase(),
        "--label=",
        "--output",
        "routed.json",
        "--direct-address",
        "192.0.2.1:7777",
    ]);
    success(&routed);
    let routed: Value =
        serde_json::from_slice(&fs::read(dir.join("routed.json")).unwrap()).unwrap();
    let descriptor: Descriptor = serde_json::from_value(routed["server"].clone()).unwrap();
    assert_eq!(descriptor.endpoint.id, lab.server.endpoint.id);
    assert_eq!(
        descriptor.endpoint.ip_addrs().next().unwrap().to_string(),
        "192.0.2.1:7777"
    );
    let address = lab.server.endpoint.ip_addrs().next().unwrap().to_string();
    let route_join = |option, value| {
        lab.run(&[
            "join",
            "--identity",
            "device.key",
            "--invitation",
            "routed.json",
            "--direct-address",
            &address,
            "--expected-server",
            &pin,
            option,
            value,
        ])
    };
    success(&route_join("--output", "routed-profile.json"));
    let profile: Profile =
        serde_json::from_slice(&fs::read(dir.join("routed-profile.json")).unwrap()).unwrap();
    assert_eq!(
        profile
            .server
            .endpoint
            .ip_addrs()
            .next()
            .unwrap()
            .to_string(),
        address
    );
    let revoked = lab.run(&[
        "revoke-device",
        "--endpoint-id",
        &id.to_uppercase(),
        "--confirm-revoke",
    ]);
    assert_eq!(json_output(&revoked)["result"]["updated"], true);
    // Destination errors win over the controller's rejection of the revoked device.
    fails(route_join("--output", "new.json"), "create new profile");
    fails(
        route_join("--output", "absent/path.json"),
        "profile directory",
    );
    fails(route_join("--name", "../invalid"), "profile names");
    let rejected = route_join("--output", "after-revocation.json");
    assert_eq!(rejected.status.code(), Some(2), "{rejected:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&rejected.stdout).unwrap()["error"]["code"],
        "forbidden"
    );
    assert!(!dir.join("after-revocation.json").exists());
    let retry = invite("retry.json");
    assert_eq!(retry.status.code(), Some(2));
    assert!(!dir.join("retry.json").exists());
    lab.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_wait_and_rpc_keep_one_result_on_stdout() {
    let lab = Lab::start().await;
    let submit = lab.run(&["vm", "create", "--name", "test"]);
    let result = json_output(&submit)["result"].clone();
    let retry = result["request_id"].as_str().unwrap();
    assert_eq!(
        String::from_utf8(submit.stderr).unwrap(),
        format!("request_id: {retry}\n")
    );
    let id = result["operation_id"].as_str().unwrap();
    let expired = lab.run(&[
        "operations",
        "wait",
        "--operation-id",
        id,
        "--timeout-seconds",
        "1",
    ]);
    fails(expired, "Resume with operations wait");
    let store = lab.store.clone();
    let operation = id.to_owned();
    let worker = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        store
            .progress(&operation, OperationStatus::Verified, "done", None)
            .unwrap();
    });
    let repeated = lab.run(&[
        "vm",
        "create",
        "--name",
        "test",
        "--request-id",
        retry,
        "--wait",
        "--timeout-seconds",
        "10",
    ]);
    worker.await.unwrap();
    let repeated_value = json_output(&repeated);
    assert_eq!(repeated_value["result"]["operation_id"], id);
    assert_eq!(repeated_value["result"]["status"], "verified");
    assert!(String::from_utf8_lossy(&repeated.stderr).contains(&format!("request_id: {retry}")));
    let completed = lab.run(&["operations", "wait", "--operation-id", id]);
    assert_eq!(json_output(&completed), repeated_value);
    let vms = success(&lab.run(&["vm", "list", "--human"]));
    assert!(vms.contains("DISK MiB") && vms.contains("test"));
    let next = json_output(&lab.run(&["vm", "create", "--name", "other"]))["result"].clone();
    assert_ne!(result["request_id"], next["request_id"]);
    let next_id = next["operation_id"].as_str().unwrap();
    lab.store
        .progress(
            next_id,
            OperationStatus::Blocked,
            "check",
            Some("review".into()),
        )
        .unwrap();
    let blocked = lab.run(&["operations", "--operation-id", next_id, "--wait"]);
    assert_eq!(blocked.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&blocked.stdout).unwrap()["result"]["status"],
        "blocked"
    );

    let mut rpc = cli(lab.directory.path())
        .args(["--profile", "admin.json", "--human", "rpc"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    rpc.stdin
        .take()
        .unwrap()
        .write_all(br#"{"action":"whoami"}"#)
        .unwrap();
    let output = rpc.wait_with_output().unwrap();
    let user = lab.store.handle(&lab.admin, Request::Whoami {}).unwrap();
    assert_eq!(json_output(&output), json!({"ok":true,"result":user}));
    assert!(output.stderr.is_empty());
    lab.finish().await;
}

#[test]
fn release_tools_report_their_own_name_and_package_version() {
    for (tool, path) in [
        ("hearth", env!("CARGO_BIN_EXE_hearth")),
        ("hearth-inventory", env!("CARGO_BIN_EXE_hearth-inventory")),
        ("hearth-ops", env!("CARGO_BIN_EXE_hearth-ops")),
        ("hearth-host", env!("CARGO_BIN_EXE_hearth-host")),
        ("hearthd", env!("CARGO_BIN_EXE_hearthd")),
    ] {
        let output = Command::new(path).arg("--version").output().unwrap();
        assert_eq!(
            success(&output).trim(),
            format!("{tool} {}", env!("CARGO_PKG_VERSION"))
        );
    }
}
