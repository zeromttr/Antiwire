//! The gRPC service end to end, over a temporary store.

use std::sync::Arc;

use antiwire_events::{
    ActiveApplicationSample, ActiveConnectionCounter, ActiveConnectionSample, ActiveTraffic,
};
use antiwire_ipc::TestService;
use antiwire_proto::antiwire_service_server::AntiwireService;
use parking_lot::Mutex;
use tonic::Request;

#[tokio::test]
async fn add_rule_round_trip_via_service() {
    let harness = TestService::new();
    let store = Arc::clone(&harness.store);
    let service = &harness;

    let request = Request::new(antiwire_proto::Rule {
        id: 0,
        target_type: "DNS".to_owned(),
        target_value: "blocked.example".to_owned(),
        action: "BLOCK".to_owned(),
        direction: "BOTH".to_owned(),
    });

    let response = service.add_rule(request).await.expect("add rule");
    assert!(response.into_inner().success);

    // A client that predates the direction field must still get outbound rules.
    let legacy_request = Request::new(antiwire_proto::Rule {
        id: 0,
        target_type: "DNS".to_owned(),
        target_value: "legacy.example".to_owned(),
        action: "BLOCK".to_owned(),
        direction: String::new(),
    });
    let legacy_response = service.add_rule(legacy_request).await.expect("add rule");
    assert!(legacy_response.into_inner().success);

    let rules = store.list_rules().expect("list");
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].target_value, "blocked.example");
    assert_eq!(rules[0].direction, antiwire_policy::RuleDirection::Both);
    assert_eq!(rules[1].direction, antiwire_policy::RuleDirection::Outbound);
}

#[tokio::test]
async fn get_stats_reports_active_connection_counter() {
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TestActiveConnectionCounter {
        count: Arc<AtomicU32>,
        thread: Arc<Mutex<Option<std::thread::ThreadId>>>,
    }

    impl ActiveConnectionCounter for TestActiveConnectionCounter {
        fn active_connections_count(&self) -> ActiveConnectionSample {
            *self.thread.lock() = Some(std::thread::current().id());
            ActiveConnectionSample::fresh(self.count.load(Ordering::Relaxed))
        }
    }

    let active_connections = Arc::new(AtomicU32::new(3));
    let active_connection_thread = Arc::new(Mutex::new(None));
    let harness = TestService::with_active_connections(Arc::new(TestActiveConnectionCounter {
        count: Arc::clone(&active_connections),
        thread: Arc::clone(&active_connection_thread),
    }));

    let runtime_thread = std::thread::current().id();
    let response = harness
        .get_stats(Request::new(antiwire_proto::Empty {}))
        .await
        .expect("get stats");
    let stats = response.into_inner();
    assert_eq!(stats.active_connections_count, 3);
    assert_eq!(stats.active_connections_available, Some(true));
    assert!(!stats.active_connections_stale);
    assert_ne!(
        *active_connection_thread.lock(),
        Some(runtime_thread),
        "stats queries must not run on the async worker"
    );

    active_connections.store(1, Ordering::Relaxed);
    let response = harness
        .get_stats(Request::new(antiwire_proto::Empty {}))
        .await
        .expect("get stats");
    let stats = response.into_inner();
    assert_eq!(stats.active_connections_count, 1);
    assert_eq!(stats.active_connections_available, Some(true));
    assert!(!stats.active_connections_stale);
}

#[tokio::test]
async fn get_active_applications_sorts_busiest_first() {
    struct TwoApps;

    impl ActiveConnectionCounter for TwoApps {
        fn active_connections_count(&self) -> ActiveConnectionSample {
            ActiveConnectionSample::fresh(3)
        }

        fn active_applications(&self) -> Option<Vec<ActiveApplicationSample>> {
            Some(vec![
                ActiveApplicationSample {
                    app_name: "Quiet.exe".to_owned(),
                    traffic: ActiveTraffic {
                        connection_count: 2,
                        download_rate: 10,
                        ..ActiveTraffic::default()
                    },
                    ..ActiveApplicationSample::default()
                },
                ActiveApplicationSample {
                    app_name: "Busy.exe".to_owned(),
                    traffic: ActiveTraffic {
                        connection_count: 1,
                        download_rate: 5_000,
                        upload_rate: 700,
                        top_destinations: vec!["cdn.example".to_owned()],
                        destination_count: 1,
                        newest_opened_at: 1_700_000_000,
                    },
                    ..ActiveApplicationSample::default()
                },
            ])
        }
    }

    let harness = TestService::with_active_connections(Arc::new(TwoApps));
    let response = harness
        .get_active_applications(Request::new(antiwire_proto::Empty {}))
        .await
        .expect("get active applications")
        .into_inner();
    assert!(response.available);
    let names: Vec<&str> = response
        .applications
        .iter()
        .map(|app| app.app_name.as_str())
        .collect();
    assert_eq!(names, ["Busy.exe", "Quiet.exe"]);
    let busy = &response.applications[0];
    assert_eq!((busy.download_rate, busy.upload_rate), (5_000, 700));
    assert_eq!(busy.top_destinations, ["cdn.example"]);
    assert_eq!(busy.newest_opened_at, 1_700_000_000);
}

#[tokio::test]
async fn get_active_applications_is_unavailable_without_attribution() {
    let harness = TestService::new();
    let response = harness
        .get_active_applications(Request::new(antiwire_proto::Empty {}))
        .await
        .expect("get active applications")
        .into_inner();
    assert!(
        !response.available,
        "a counter that cannot attribute must not look like an empty list"
    );
    assert_eq!(response.applications, []);
}

#[tokio::test]
async fn get_stats_preserves_unavailable_socket_counts() {
    struct UnavailableActiveConnectionCounter;

    impl ActiveConnectionCounter for UnavailableActiveConnectionCounter {
        fn active_connections_count(&self) -> ActiveConnectionSample {
            ActiveConnectionSample::default()
        }
    }

    let harness =
        TestService::with_active_connections(Arc::new(UnavailableActiveConnectionCounter));
    let response = harness
        .get_stats(Request::new(antiwire_proto::Empty {}))
        .await
        .expect("get stats");
    let stats = response.into_inner();
    assert_eq!(stats.active_connections_count, 0);
    assert_eq!(
        stats.active_connections_available,
        Some(false),
        "acquisition failure must not look like a valid zero"
    );
    assert!(!stats.active_connections_stale);
}

#[tokio::test]
async fn get_stats_reports_stale_last_known_socket_counts() {
    struct StaleActiveConnectionCounter;

    impl ActiveConnectionCounter for StaleActiveConnectionCounter {
        fn active_connections_count(&self) -> ActiveConnectionSample {
            ActiveConnectionSample::stale(7)
        }
    }

    let harness = TestService::with_active_connections(Arc::new(StaleActiveConnectionCounter));
    let response = harness
        .get_stats(Request::new(antiwire_proto::Empty {}))
        .await
        .expect("get stats");
    let stats = response.into_inner();
    assert_eq!(stats.active_connections_count, 7);
    assert_eq!(stats.active_connections_available, Some(true));
    assert!(
        stats.active_connections_stale,
        "last-known after a failed refresh must be marked stale"
    );
}

#[tokio::test]
async fn network_watch_validates_interval_and_round_trips_ip() {
    let service = TestService::new();
    let request = |interval_minutes| {
        Request::new(antiwire_proto::NetworkDeviceWatch {
            id: 0,
            ip_address: "192.168.1.7".to_owned(),
            mac_address: "00-1b-63-00-00-07".to_owned(),
            adapter_id: String::new(),
            cidr: String::new(),
            interval_minutes,
            enabled: true,
            present: false,
            last_checked: String::new(),
        })
    };

    let invalid = service
        .save_network_device_watch(request(2))
        .await
        .expect("an action reply")
        .into_inner();
    assert!(!invalid.success, "an unsupported interval is refused");

    let saved = service
        .save_network_device_watch(request(5))
        .await
        .expect("save watch")
        .into_inner();
    assert!(saved.success, "{}", saved.message);
    let state = service
        .get_network_mapping_state(Request::new(antiwire_proto::Empty {}))
        .await
        .expect("mapping state")
        .into_inner();
    assert_eq!(state.device_watches.len(), 1);
    assert_eq!(state.device_watches[0].ip_address, "192.168.1.7");
    assert_eq!(state.device_watches[0].mac_address, "00:1B:63:00:00:07");

    let duplicate = service
        .save_network_device_watch(request(10))
        .await
        .expect("an action reply")
        .into_inner();
    assert!(!duplicate.success);
    assert!(
        duplicate.message.contains("already watched"),
        "{}",
        duplicate.message
    );
}

#[tokio::test]
async fn network_scan_rejects_invalid_range_before_starting_worker() {
    let service = TestService::new();
    let error = service
        .scan_network(Request::new(antiwire_proto::NetworkMapRequest {
            cidr_ranges: vec!["not-a-cidr".to_owned()],
        }))
        .await
        .expect_err("invalid range");
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn application_capture_needs_connection_attribution() {
    let harness = TestService::new();
    let error = harness
        .start_capture(Request::new(antiwire_proto::StartCaptureRequest {
            app_path: r"C:\apps\vpn.exe".to_owned(),
            ..Default::default()
        }))
        .await
        .expect_err("attribution is unavailable without a tracker");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
}

#[tokio::test]
async fn the_history_of_an_application_has_its_locations_signatures_and_namesakes() {
    use antiwire_proto::SignatureStatus as Status;
    use antiwire_store::{RecordedSignature, SignatureStatus};
    use time::{Duration, OffsetDateTime};

    let harness = TestService::new();
    let start = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
    let sighting = |path: &str, minutes| {
        harness
            .store
            .record_application_sighting(
                &antiwire_policy::AppIdentity::program(path, "app.exe"),
                start + Duration::minutes(minutes),
            )
            .expect("sighting")
            .app_id
    };
    let (older, newer) = (r"C:\apps\app-1.0\app.exe", r"C:\apps\app-1.1\app.exe");
    let app_id = sighting(older, 0);
    assert_eq!(sighting(newer, 1), app_id);
    let copy = sighting(r"C:\Users\me\Downloads\app.exe", 2);
    for (path, status, signer_key, minutes) in [
        (older, SignatureStatus::Unsigned, None, 0),
        // Written by a version whose signers this one cannot read.
        (
            newer,
            SignatureStatus::Verified,
            Some("later".to_owned()),
            1,
        ),
    ] {
        let signature = RecordedSignature { status, signer_key };
        let seen_at = start + Duration::minutes(minutes);
        harness
            .store
            .record_application_signature(app_id, path, &signature, seen_at, |_| false)
            .expect("signature");
    }

    let history = |app_id| {
        let request = Request::new(antiwire_proto::ApplicationHistoryRequest { app_id });
        harness.get_application_history(request)
    };
    let reply = history(app_id).await.expect("history").into_inner();
    assert_eq!(reply.app_name, "app.exe");
    assert_eq!(reply.app_path, newer);
    assert_eq!(reply.first_seen, 1_800_000_000);
    let locations: Vec<_> = reply
        .locations
        .iter()
        .map(|location| (location.app_path.as_str(), location.last_seen))
        .collect();
    assert_eq!(locations, [(newer, 1_800_000_060), (older, 1_800_000_000)]);
    let signatures: Vec<_> = reply
        .signatures
        .iter()
        .map(|period| {
            (
                period.app_path.as_str(),
                period.status(),
                period.signer.as_str(),
            )
        })
        .collect();
    assert_eq!(
        signatures,
        [(newer, Status::Verified, ""), (older, Status::Unsigned, "")]
    );
    assert_eq!(reply.same_name.len(), 1);
    assert_eq!(reply.same_name[0].app_id, copy);

    let missing = history(copy + 1).await.expect_err("no such application");
    assert_eq!(missing.code(), tonic::Code::NotFound);
}

const CHANGED_PROGRAM: &str = if cfg!(windows) {
    r"C:\apps\app.exe"
} else {
    "/opt/apps/app.exe"
};

/// A daemon that found the program at [`CHANGED_PROGRAM`], which had a signer, without one.
struct ChangedProgram(TestService);

impl ChangedProgram {
    fn new() -> Self {
        use antiwire_store::{AcceptedBy, NewSignerChange, RecordedSignature, SignatureStatus};

        let harness = TestService::new();
        let start = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
        let app = antiwire_policy::AppIdentity::program(CHANGED_PROGRAM, "app.exe");
        let sighting = harness.store.record_application_sighting(&app, start);
        let app_id = sighting.expect("sighting").app_id;
        let signature = |status| RecordedSignature {
            status,
            signer_key: None,
        };
        let expected = signature(SignatureStatus::Verified);
        harness
            .store
            .accept_signature(app_id, 0, &expected, true, AcceptedBy::FirstSeen, start)
            .expect("accept");
        let change = NewSignerChange {
            app_id,
            app_path: CHANGED_PROGRAM.to_owned(),
            baseline_revision: 1,
            found: Some(signature(SignatureStatus::Unsigned)),
            sha256: Some("ab".repeat(32)),
            certain: true,
            block_due: false,
            seen_at: start,
        };
        harness
            .store
            .record_signer_change(&change, |_| false)
            .expect("record");
        Self(harness)
    }

    /// The only change there is.
    async fn change(&self) -> antiwire_proto::SignerChange {
        let reply = self
            .0
            .get_signer_changes(Request::new(antiwire_proto::Empty {}));
        let mut changes = reply.await.expect("list").into_inner().changes;
        assert_eq!(changes.len(), 1);
        changes.remove(0)
    }

    /// Decides on the change as it was at `revision`.
    async fn decide(
        &self,
        revision: i64,
        decision: antiwire_proto::SignerDecision,
    ) -> antiwire_proto::ActionResponse {
        let request = antiwire_proto::SignerDecisionRequest {
            id: 1,
            revision,
            decision: decision.into(),
            give_allow_rules: false,
        };
        let reply = self.0.decide_signer_change(Request::new(request));
        reply.await.expect("decide").into_inner()
    }
}

#[tokio::test]
async fn a_change_of_signer_is_listed_and_decided_on_once() {
    use antiwire_proto::{SignatureStatus as Status, SignerChangeState as State, SignerDecision};

    let program = ChangedProgram::new();
    let change = program.change().await;
    assert_eq!((change.id, change.revision), (1, 1));
    assert_eq!(change.app_name, "app.exe");
    assert_eq!(change.app_path, CHANGED_PROGRAM);
    assert_eq!(change.state(), State::Open);
    assert_eq!(change.previous_status(), Status::Verified);
    assert_eq!(change.found_status(), Status::Unsigned);
    assert_eq!(change.previous_accepted_at, 1_800_000_000);
    assert!(!change.previous_accepted_by_user);
    assert_eq!(change.sha256, "ab".repeat(32));

    for (revision, decision, reason) in [
        (1, SignerDecision::Unspecified, "names no decision"),
        (1, SignerDecision::TrustSigner, "does not fit"),
        (1, SignerDecision::AcceptUnsigned, "the program is now"),
        (7, SignerDecision::Acknowledge, "in the meantime"),
    ] {
        let reply = program.decide(revision, decision).await;
        assert!(!reply.success);
        assert!(reply.message.contains(reason), "{}", reply.message);
    }
    let decided = program.decide(1, SignerDecision::Acknowledge).await;
    assert!(decided.success);
    assert_eq!(program.change().await.state(), State::Acknowledged);
    let again = program.decide(1, SignerDecision::Acknowledge).await;
    assert!(!again.success);
}

#[tokio::test]
async fn a_changed_program_can_be_blocked_where_the_firewall_knows_programs() {
    use antiwire_proto::{ProgramBlockState as Block, SignerDecision};

    let program = ChangedProgram::new();
    let change = program.change().await;
    assert_eq!(change.block(), Block::Unspecified);
    assert!(change.can_block);
    for (decision, never_block) in [
        (SignerDecision::NeverBlock, true),
        (SignerDecision::MayBlock, false),
    ] {
        assert!(program.decide(1, decision).await.success);
        assert_eq!(program.change().await.never_block, never_block);
    }

    let blocked = program.decide(1, SignerDecision::Block).await;
    assert!(blocked.success, "{}", blocked.message);
    let change = program.change().await;
    assert_eq!(change.block(), Block::Installed);
    let lifted = program
        .decide(change.revision, SignerDecision::RemoveBlock)
        .await;
    assert!(lifted.success);
    assert_eq!(program.change().await.block(), Block::Unspecified);
}

#[tokio::test]
async fn no_program_is_blocked_where_the_firewall_cannot_tell_them_apart() {
    let program = ChangedProgram::new();
    let unsupported = async || {
        let rules = program.0.get_rules(Request::new(antiwire_proto::Empty {}));
        let rules = rules.await.expect("rules").into_inner();
        rules.application_rules_unsupported
    };
    assert!(!unsupported().await);

    program.0.firewall.take_application_rules_away();
    assert!(unsupported().await);
    assert!(!program.change().await.can_block);
    let blocked = program
        .decide(1, antiwire_proto::SignerDecision::Block)
        .await;
    assert!(!blocked.success);
}
