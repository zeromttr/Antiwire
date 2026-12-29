//! Fixtures shared by tests and benchmarks.
use antiwire_policy::{DomainBlockSource, DomainDecision, PolicyEngine, Verdict};
use hickory_proto::op::Edns;
use hickory_proto::rr::{Name, RData, Record, rdata};
pub(crate) fn a_record(name: &str, ttl: u32, ip: std::net::Ipv4Addr) -> Record {
    Record::from_rdata(
        Name::from_ascii(name).expect("answer name"),
        ttl,
        RData::A(rdata::A(ip)),
    )
}
pub(crate) fn edns_with(dnssec_ok: bool, max_payload: u16) -> Edns {
    let mut edns = Edns::new();
    edns.set_dnssec_ok(dnssec_ok);
    edns.set_max_payload(max_payload);
    edns
}
pub(crate) struct BlockAll;

impl PolicyEngine for BlockAll {
    fn evaluate_domain_with_source(&self, _: &str) -> Option<DomainDecision> {
        Some(DomainDecision {
            verdict: Verdict::Block,
            source: Some(DomainBlockSource::DnsRule),
        })
    }
}

#[cfg(test)]
pub(crate) use unit::*;
#[cfg(test)]
mod unit {
    //! Fixtures shared by the crate's unit tests.

    use std::path::Path;
    use std::sync::Arc;

    use antiwire_secrets::UnixSecureFileKeyProvider;
    use antiwire_store::{AiAction, AiCategory, AiCategorySettings, Store};
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};
    use tempfile::TempDir;

    use crate::ai::AiPolicySnapshot;
    use crate::ai::decision::AiDecisionMode;

    /// AI on in `mode`, which blocks a domain judged malicious or only records it. It records
    /// every other category.
    pub(crate) fn policy_with(mode: AiDecisionMode, block_malicious: bool) -> AiPolicySnapshot {
        let mut categories = AiCategorySettings::default();
        if block_malicious {
            categories[AiCategory::Malicious].action = AiAction::Block;
        }
        AiPolicySnapshot {
            enabled: true,
            mode,
            categories,
            generation: 1,
        }
    }

    /// A store in a fresh temporary directory. Keep the directory alive for as
    /// long as the store is used; dropping it deletes the database.
    pub(crate) fn temp_store() -> (TempDir, Arc<Store>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let keystore = UnixSecureFileKeyProvider::new(dir.path().join("key"));
        let store =
            Store::open_with_keystore(dir.path().join("db.sqlite"), &keystore).expect("store");
        (dir, Arc::new(store))
    }

    /// The directory `store` is in, which stands for the daemon's data directory.
    pub(crate) fn data_dir(store: &Store) -> &Path {
        store.path().parent().expect("data dir")
    }

    /// A store for fixtures that cannot hold its directory, such as a helper that
    /// returns only the service built on it. The directory is leaked so the
    /// database outlives the test body.
    pub(crate) fn leaked_store() -> Arc<Store> {
        let (dir, store) = temp_store();
        std::mem::forget(dir);
        store
    }

    /// An `A` query for `name`, which must already be fully qualified
    /// (`"example.test."`).
    pub(crate) fn a_query(id: u16, name: &str) -> Message {
        query(id, name, RecordType::A)
    }

    pub(crate) fn query(id: u16, name: &str, kind: RecordType) -> Message {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii(name).expect("query name"),
            kind,
        ));
        query
    }

    pub(crate) async fn wait_until(
        limit: std::time::Duration,
        interval: std::time::Duration,
        mut condition: impl FnMut() -> bool,
    ) -> bool {
        let started = std::time::Instant::now();
        while started.elapsed() < limit {
            if condition() {
                return true;
            }
            tokio::time::sleep(interval).await;
        }
        condition()
    }

    pub(crate) async fn udp_socket() -> (tokio::net::UdpSocket, std::net::SocketAddr) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind mock upstream");
        let addr = socket.local_addr().expect("address");
        (socket, addr)
    }
    use antiwire_policy::{DomainBlockSource, DomainDecision, PolicyEngine, Verdict};
    pub(crate) struct AllowAll;

    impl PolicyEngine for AllowAll {
        fn evaluate_domain_with_source(&self, _: &str) -> Option<DomainDecision> {
            None
        }
    }
    /// Policy that blocks a single domain.
    pub(crate) struct BlockOnePolicy {
        pub domain: &'static str,
    }

    impl PolicyEngine for BlockOnePolicy {
        fn evaluate_domain_with_source(&self, domain: &str) -> Option<DomainDecision> {
            (domain == self.domain).then_some(DomainDecision {
                verdict: Verdict::Block,
                source: Some(DomainBlockSource::DnsRule),
            })
        }
    }
    pub(crate) const BLOCK_EXAMPLE: BlockOnePolicy = BlockOnePolicy {
        domain: "blocked.example",
    };
    use antiwire_store::DomainDecision as StoredDecision;
    use time::OffsetDateTime;
    pub(crate) fn classified(domain: &str, malicious: f64, verdict: &str) -> StoredDecision {
        let seen = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("timestamp");
        StoredDecision {
            domain: domain.to_owned(),
            model: "test".to_owned(),
            rating_advertising: 0.1,
            rating_tracking: 0.1,
            rating_telemetry: 0.1,
            rating_analytics: 0.1,
            rating_malicious: malicious,
            rating_fraud: 0.1,
            rating_cryptomining: 0.1,
            rating_tunnel: 0.1,
            verdict: verdict.to_owned(),
            top_category: "malicious".to_owned(),
            top_score: malicious,
            rating_newly_registered: 0.0,
            rating_registry_hold: 0.0,
            rating_hidden_registrant: 0.0,
            rating_abusive_registrar: 0.0,
            scan_tier: "basic".to_owned(),
            first_seen: seen,
            updated_at: seen,
        }
    }

    /// Process each datagram in arrival order. A delayed reply can spawn its own task.
    pub(crate) fn serve_udp<F: Future<Output = ()> + Send + 'static>(
        socket: tokio::net::UdpSocket,
        mut handle: impl FnMut(Arc<tokio::net::UdpSocket>, std::net::SocketAddr, Vec<u8>) -> F
        + Send
        + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let socket = Arc::new(socket);
        tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                if let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                    handle(socket.clone(), peer, buf[..len].to_vec()).await;
                }
            }
        })
    }
}
