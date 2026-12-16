//! Command-line boundaries are exercised without a server profile or connection.
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn reviewed_maintenance_subcommands_are_discoverable_without_connecting() {
    for (args, expected) in [
        (vec!["vm", "grow", "--help"], "--root-partition-uuid"),
        (vec!["vm", "enroll", "--help"], "--plan"),
        (vec!["operations", "inspect", "--help"], "--operation-id"),
        (vec!["operations", "recover", "--help"], "--inspection"),
        (
            vec!["operations", "recover", "--help"],
            "acknowledge-failed-start",
        ),
        (vec!["migration", "--help"], "authorize-destination"),
        (vec!["migration", "renew", "--help"], "--source-grant"),
        (vec!["migration", "abort", "--help"], "--source-abort"),
    ] {
        let output = cli(&args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains(expected));
    }
}

#[test]
fn unsafe_or_incomplete_maintenance_commands_never_reach_profile_loading() {
    for args in [
        vec![
            "vm",
            "grow",
            "--request-id",
            "one",
            "--vm-id",
            "9001",
            "--expected-disk-mib",
            "4096",
            "--target-disk-mib",
            "8192",
        ],
        vec![
            "vm",
            "enroll",
            "--request-id",
            "one",
            "--plan",
            "/missing-review.json",
        ],
        vec![
            "operations",
            "recover",
            "--request-id",
            "one",
            "--inspection",
            "/missing-review.json",
            "--kind",
            "abort-preparation",
        ],
        vec![
            "operations",
            "recover",
            "--request-id",
            "one",
            "--inspection",
            "/missing-review.json",
            "--kind",
            "acknowledge-failed-start",
        ],
        vec!["migration", "abort", "--migration-id", "one"],
        vec![
            "migration",
            "finish",
            "--migration-id",
            "one",
            "--confirm-guest-verified",
        ],
    ] {
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("requires --confirm"), "{error}");
        assert!(!error.contains("--profile is required"));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn unknown_force_actions_and_invalid_root_selectors_are_rejected_by_the_parser() {
    for args in [
        vec![
            "operations",
            "recover",
            "--request-id",
            "one",
            "--inspection",
            "review.json",
            "--kind",
            "force",
            "--confirm-recovery",
        ],
        vec![
            "vm",
            "grow-plan",
            "--vm-id",
            "9001",
            "--target-disk-mib",
            "8192",
            "--root-partition-uuid",
            "not-a-uuid",
        ],
        vec![
            "migration",
            "renew",
            "--request-id",
            "renew-once",
            "--migration-id",
            "one",
            "--expires-in-seconds",
            "86401",
        ],
    ] {
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

fn ops(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hearth-ops"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn offline_quarantine_preparation_is_a_pve_dev_ops_subcommand() {
    for (subcommand, expected) in [
        ("expand-compute", "--expected-config-sha256"),
        ("offline-shrink-reconcile", "--target-disk-mib"),
    ] {
        let output = ops(&[subcommand, "--help"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains(expected));
    }

    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing-bundle");
    let output_dir = root.path().join("quarantine");
    let common = [
        "--bundle",
        missing.to_str().unwrap(),
        "--output",
        output_dir.to_str().unwrap(),
        "--expected-bundle",
        "0",
        "--managed-config",
        "/missing-config.json",
        "--expected-config-sha256",
        "0",
        "--expected-environment",
        "lab",
        "--expected-server",
        "server",
        "--expected-pool-guid",
        "1",
    ];
    let shrink = [
        "--vm-id",
        "9001",
        "--expected-disk-mib",
        "8192",
        "--target-disk-mib",
        "4096",
    ];
    for args in [
        [&["expand-compute"][..], &common].concat(),
        [&["offline-shrink-reconcile"][..], &common, &shrink].concat(),
    ] {
        let output = ops(&args);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!output_dir.exists());
    }

    // Shrink parameters stay mandatory and typed.
    for args in [
        [&["offline-shrink-reconcile"][..], &common].concat(),
        [
            &["offline-shrink-reconcile"][..],
            &common,
            &[
                "--vm-id",
                "70000",
                "--expected-disk-mib",
                "8192",
                "--target-disk-mib",
                "4096",
            ],
        ]
        .concat(),
    ] {
        let output = ops(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn prune_requires_an_archive_or_an_explicit_dry_run() {
    let help = ops(&["prune", "--help"]);
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    for flag in [
        "--archive",
        "--dry-run",
        "--older-than-days",
        "[default: 180]",
    ] {
        assert!(text.contains(flag), "{flag} missing from {text}");
    }
    let pins = [
        "--controller-dir",
        "/missing/controller",
        "--helper-dir",
        "/missing/helper",
        "--expected-environment",
        "0123456789abcdef0123456789abcdef",
        "--expected-server",
        "server",
        "--expected-pool-guid",
        "1",
    ];
    for extra in [
        vec![],
        vec!["--dry-run", "--archive", "/tmp/archive.jsonl"],
        vec!["--dry-run", "--older-than-days", "0"],
    ] {
        let mut args = vec!["prune"];
        args.extend(pins);
        args.extend(extra.iter().copied());
        let output = ops(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn recovery_and_simulation_cannot_skip_required_evidence() {
    let source = [
        "--controller-dir",
        "/missing/controller",
        "--helper-dir",
        "/missing/helper",
        "--simulated-world",
        "/missing/world",
    ];
    let pins = [
        "--expected-environment",
        "0123456789abcdef0123456789abcdef",
        "--expected-server",
        "server",
        "--expected-pool-guid",
        "1",
    ];
    let snapshot = [
        "--bundle",
        "/missing/bundle",
        "--restored",
        "/missing/stage",
        "--expected-bundle",
        "receipt",
    ];
    let activation = [
        &["activate-simulation"][..],
        &snapshot,
        &pins,
        &source,
        &["--output", "/missing/output", "--expected-admin", "admin"],
    ]
    .concat();
    for args in [
        [
            &["recover-offline"][..],
            &source,
            &pins,
            &["--output", "/missing/output"],
        ]
        .concat(),
        [&["review-restore"][..], &snapshot, &pins, &source[..2]].concat(),
        [&["review-restore"][..], &snapshot, &pins, &source[2..4]].concat(),
        [&["review-restore"][..], &snapshot, &pins, &source[4..]].concat(),
        [&activation[..], &["--external-effects-quiesced"]].concat(),
        [&activation[..], &["--expected-review", "hash"]].concat(),
        [
            &["restore"][..],
            &snapshot[..2],
            &snapshot[4..],
            &pins,
            &["--output", "/missing/output", "--unquarantine"],
        ]
        .concat(),
    ] {
        let result = ops(&args);
        assert_eq!(result.status.code(), Some(2), "{args:?}");
        assert!(result.stdout.is_empty());
    }
}
