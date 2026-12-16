use super::*;
use hearth::control::maintenance::recovery::{RestoreReview, StoppedPair};

impl Fixture {
    fn current(&self) -> StoppedPair<'_> {
        StoppedPair {
            controller: &self.controller,
            helper: &self.helper,
            simulated_world: Some(&self.world),
        }
    }

    fn stage(&self) -> String {
        let receipt = self.backup("bundle");
        maintenance::restore(
            &self.root.join("bundle"),
            &self.root.join("stage"),
            &self.pins,
            &receipt.payload_sha256,
        )
        .unwrap();
        receipt.payload_sha256
    }

    fn assert_quarantine(&self) {
        for side in ["", "controller", "helper"] {
            assert!(
                self.root
                    .join("stage")
                    .join(side)
                    .join(QUARANTINE)
                    .is_file()
            );
        }
        assert!(transport::open(&self.root.join("stage/controller")).is_err());
    }

    fn enroll(&self) -> String {
        let (_, store, _) = transport::open(&self.controller).unwrap();
        let endpoint_id = SecretKey::generate().public().to_string();
        store
            .handle(
                &self.admin,
                Request::EnrollDevice {
                    user_id: "erin".into(),
                    endpoint_id: endpoint_id.clone(),
                    label: "sensitive name".into(),
                },
            )
            .unwrap();
        endpoint_id
    }

    fn revoke(&self, endpoint_id: &str) {
        let (_, store, _) = transport::open(&self.controller).unwrap();
        store
            .handle(
                &self.admin,
                Request::RevokeDevice {
                    endpoint_id: endpoint_id.into(),
                },
            )
            .unwrap();
    }
}

#[tokio::test]
async fn reviewed_loopback_copy_has_its_own_key_socket_and_preserved_revocations() {
    let f = Fixture::new().await;
    let revoked = f.enroll();
    f.revoke(&revoked);
    let review = RestoreReview {
        bundle: &f.root.join("bundle"),
        restored: &f.root.join("stage"),
        pins: &f.pins,
        expected_bundle: &f.stage(),
        current: Some(f.current()),
    };
    let report = review.review().unwrap();
    assert!(
        report.evidence["simulation_blocker"].is_null(),
        "{report:?}"
    );
    let text = serde_json::to_string(&report).unwrap();
    assert!(!text.contains("sensitive name") && !text.contains("\"identity\""));
    let digest = &report.review_sha256;
    assert_eq!(*digest, review.review().unwrap().review_sha256);
    let dest = f.root.join("sim");
    for (pin, admin, quiesced) in [
        ("wrong", &f.admin, true),
        (digest, &revoked, true),
        (digest, &f.admin, false),
    ] {
        assert!(
            review
                .activate_simulation(&dest, pin, admin, quiesced)
                .is_err()
        );
        assert!(!dest.exists());
    }
    let result = review
        .activate_simulation(&dest, digest, &f.admin, true)
        .unwrap();
    assert!(result.restored_quarantined && !result.activates_workers);
    assert_ne!(result.new_server_id, f.pins.server_id);
    assert!(
        review
            .activate_simulation(&dest, digest, &f.admin, true)
            .is_err()
    );
    f.assert_quarantine();
    let ready = dest.join("ready");
    let (config, store, key) = transport::open(&ready.join("controller")).unwrap();
    assert_eq!(config.host_socket, dest.join("host.sock"));
    assert_eq!(config.network, Network::Loopback);
    assert_eq!(key.public().to_string(), result.new_server_id);
    assert!(!store.authorized(&revoked) && store.authorized(&f.admin));
    assert!(store.pending().unwrap().is_empty());
    let host = Host::open(HostConfig::simulated(
        ready.join("helper"),
        ENV,
        ready.join("simulated-world.json"),
    ))
    .await
    .unwrap();
    assert!(
        host.journal()
            .unwrap()
            .jobs
            .values()
            .all(|j| j.status == OperationStatus::Verified)
    );
}

#[tokio::test]
async fn revocation_after_review_invalidates_even_an_internally_consistent_backup() {
    let f = Fixture::new().await;
    let device = f.enroll();
    let review = RestoreReview {
        bundle: &f.root.join("bundle"),
        restored: &f.root.join("stage"),
        pins: &f.pins,
        expected_bundle: &f.stage(),
        current: Some(f.current()),
    };
    let report = review.review().unwrap();
    let dest = f.root.join("sim");
    // Even at the same epoch one admin pin cannot attest two enabled devices.
    assert!(
        review
            .activate_simulation(&dest, &report.review_sha256, &f.admin, true)
            .is_err()
    );
    f.revoke(&device);
    let err = review
        .activate_simulation(&dest, &report.review_sha256, &f.admin, true)
        .unwrap_err();
    assert!(format!("{err:#}").contains("revocation"), "{err:#}");
    assert!(!dest.exists());
    let historical = RestoreReview {
        current: None,
        ..review
    };
    let report = historical.review().unwrap();
    assert!(report.evidence["compared_with"].is_null());
    assert!(
        historical
            .activate_simulation(&dest, &report.review_sha256, &f.admin, true)
            .is_err()
    );
    f.assert_quarantine();
}

#[tokio::test]
async fn same_revision_different_helper_receipt_or_staged_state_is_refused() {
    use hearth::control::persist;
    let f = Fixture::new().await;
    let review = RestoreReview {
        bundle: &f.root.join("bundle"),
        restored: &f.root.join("stage"),
        pins: &f.pins,
        expected_bundle: &f.stage(),
        current: Some(f.current()),
    };
    let digest = review.review().unwrap().review_sha256;
    let dest = f.root.join("sim");
    for helper in [&f.helper, &f.root.join("stage/helper")] {
        let db = redb::Database::open(helper.join("host-journal.redb")).unwrap();
        let original = persist::read_journal(&db).unwrap();
        let mut changed = original.clone();
        changed.jobs.values_mut().next().unwrap().steps[0].boot_id = Some("another-boot".into());
        persist::write_journal(&db, &changed).unwrap();
        drop(db);
        assert!(
            review
                .activate_simulation(&dest, &digest, &f.admin, true)
                .is_err()
        );
        assert!(!dest.exists());
        let db = redb::Database::open(helper.join("host-journal.redb")).unwrap();
        persist::write_journal(&db, &original).unwrap();
        drop(db);
    }
    let _ = review.review().unwrap();
    let marker = f.root.join("stage/helper").join(QUARANTINE);
    fs::remove_file(&marker).unwrap();
    assert!(review.review().is_err());
    symlink(f.root.join("stage").join(QUARANTINE), marker).unwrap();
    assert!(review.review().is_err());
}

#[tokio::test]
async fn current_world_must_be_independent_unchanged_and_free_of_extra_effects() {
    let f = Fixture::new().await;
    let mut review = RestoreReview {
        bundle: &f.root.join("bundle"),
        restored: &f.root.join("stage"),
        pins: &f.pins,
        expected_bundle: &f.stage(),
        current: Some(f.current()),
    };
    let digest = review.review().unwrap().review_sha256;
    let dest = f.root.join("sim");
    let staged_world = f.root.join("stage/simulated-world.json");
    let alias = f.root.join("world-link");
    symlink(&staged_world, &alias).unwrap();
    // Reach the real staged file without changing the test process's cwd.
    let mut relative = PathBuf::new();
    for _ in std::env::current_dir().unwrap().components().skip(1) {
        relative.push("..");
    }
    relative.push(staged_world.strip_prefix("/").unwrap());
    let paths = [
        staged_world.clone(),
        f.root.join("bundle/../stage/simulated-world.json"),
        relative,
        alias,
    ];
    for path in &paths {
        assert_eq!(fs::canonicalize(path).unwrap(), staged_world);
        review.current.as_mut().unwrap().simulated_world = Some(path);
        assert!(review.review().is_err(), "accepted {}", path.display());
    }
    let hardlink = f.root.join("hardlinked-world");
    fs::hard_link(&staged_world, &hardlink).unwrap();
    review.current.as_mut().unwrap().simulated_world = Some(&hardlink);
    assert!(review.review().is_err());
    fs::remove_file(&hardlink).unwrap();
    review.current = Some(f.current());
    assert_eq!(review.review().unwrap().review_sha256, digest);
    SimulatedWorld::new(f.world.clone())
        .edit(|world| {
            world
                .tasks
                .insert("unexpected".into(), serde_json::json!({"status":"running"}));
            Ok(())
        })
        .unwrap();
    assert!(
        review
            .activate_simulation(&dest, &digest, &f.admin, true)
            .is_err()
    );
    // Drift that already existed at backup time also fails the independent
    // model check, even with an exact current-pair match and quiescence flag.
    let snapshot = f.backup("drifted");
    let input = f.root.join("drifted");
    let stage = f.root.join("drifted-stage");
    maintenance::restore(&input, &stage, &f.pins, &snapshot.payload_sha256).unwrap();
    let review = RestoreReview {
        bundle: &input,
        restored: &stage,
        expected_bundle: &snapshot.payload_sha256,
        ..review
    };
    let report = review.review().unwrap();
    assert!(
        report.evidence["simulation_blocker"]
            .as_str()
            .unwrap()
            .contains("drift")
    );
    assert!(
        review
            .activate_simulation(&dest, &report.review_sha256, &f.admin, true)
            .is_err()
    );
    assert!(!dest.exists());
    f.assert_quarantine();
}

#[tokio::test]
async fn a_matching_pair_with_queued_work_can_only_be_reviewed() {
    let f = Fixture::new().await;
    let (_, store, _) = transport::open(&f.controller).unwrap();
    let accepted = store
        .handle(
            &f.admin,
            serde_json::from_value(serde_json::json!({
                "action":"create_vm","request_id":"queued","name":"pending","disk_mib":32,
                "memory_mib":128,"min_memory_mib":128,"cores":1,"owner":null
            }))
            .unwrap(),
        )
        .unwrap();
    drop(store);
    let review = RestoreReview {
        bundle: &f.root.join("bundle"),
        restored: &f.root.join("stage"),
        pins: &f.pins,
        expected_bundle: &f.stage(),
        current: Some(f.current()),
    };
    let report = review.review().unwrap();
    assert!(
        report.evidence["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["operation_id"] == accepted["operation_id"] && r["status"] == "queued")
    );
    let dest = f.root.join("sim");
    let err = review
        .activate_simulation(&dest, &report.review_sha256, &f.admin, true)
        .unwrap_err();
    assert!(err.to_string().contains("unsettled"));
    assert!(!dest.exists());
    f.assert_quarantine();
}

#[tokio::test]
async fn recovery_needs_both_exclusive_locks_and_never_changes_originals_or_reinitializes() {
    let f = Fixture::new().await;
    let target = f.root.join("working");
    let recover = || f.current().recover_offline(&target, &f.pins, true);
    assert!(
        f.current()
            .recover_offline(&target, &f.pins, false)
            .is_err()
    );
    let controller = f.controller.join("state.redb");
    let helper = f.helper.join("host-journal.redb");
    for db in [&controller, &helper] {
        let _lock = redb::Database::open(db).unwrap();
        assert!(recover().is_err());
        assert!(!target.exists());
    }
    let read = || [fs::read(&controller).unwrap(), fs::read(&helper).unwrap()];
    let originals = read();
    let receipt = recover().unwrap();
    maintenance::verify(&target, &f.pins, &receipt.payload_sha256).unwrap();
    assert_eq!(originals, read());
    assert!(target.join("native-recovery").join(QUARANTINE).exists());
    assert!(recover().is_err());
    fs::rename(&helper, f.root.join("lost")).unwrap();
    assert!(
        f.current()
            .recover_offline(&f.root.join("fresh"), &f.pins, true)
            .is_err()
    );
    assert!(!helper.exists());
}
