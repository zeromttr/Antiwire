use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use antiwire_events::{
    Alert, AlertKind, AlertPublisher, Severity, TrafficEvent, TrafficEventKind, TrafficStreamingHub,
};
use antiwire_geo::GeoIpLookup;
use antiwire_platform::SiemExporter;
use antiwire_policy::{DomainBlockSource, FIREWALL_RULE_LABEL, RuleEngine, Verdict};
use antiwire_store::NewConnectionLog;
use antiwire_tuning::{FLOW_FLUSH_INTERVAL, SEEN_DOMAINS_CAP};
use arc_swap::ArcSwap;
use lru::LruCache;
use netmetrics_core::{
    ByteDelta, FlowEvent, FlowKey, FlowMeta, Owner, ProcessInfo, Protocol, WINDOWS_SYSTEM_PID,
};
use parking_lot::{Mutex, RwLock};
use time::OffsetDateTime;

use crate::app_resolver::{AppIdResolver, ResolvedApplication};
use crate::correlator::DnsQueryCorrelator;
use crate::domain_stats::{DomainLookupSnapshot, DomainLookupStats, HintSource};
use crate::sanitize;
use crate::store::DomainStore;
use crate::system_services::SystemAttributor;
use crate::timestamps::unix_secs;

mod closed_names;
mod dns_answers;
mod dns_hints;
mod domain_names;
mod hint_scopes;
mod newly_named;
mod system_attribution;

use closed_names::{ClosedNames, ReadyUpgrade};
use dns_answers::DnsAnswerBuffer;
use domain_names::needs_dns_sanitization;
use hint_scopes::HintScopes;
pub(crate) use hint_scopes::Opening;
pub(crate) use newly_named::NewlyNamed;

/// How far the answer of one name lookup can be relied on.
///
/// A connection is named from the hints its process held when it opened. A
/// hint is stamped when its answer was given and can be delivered a second or
/// more later, so a lookup made just after a connection opened may not have
/// seen all of them. Its answer is provisional until they have had time to
/// arrive: evidence that turns up before then may be from before the opening,
/// and what a lookup then finds replaces the answer, confirmed or not.
///
/// Once the answer is complete it only gets stronger, and one that is
/// confirmed, or was left open because the process's own names competed, is
/// final. Nothing recorded after the connection opened changes either.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Naming {
    /// When every hint recorded before the connection opened will have
    /// arrived.
    pub(crate) complete_at: Instant,
    /// Whether the answer is final once it is complete.
    pub(crate) lasting: bool,
}

impl Naming {
    /// Whether evidence that arrives at `at` may be from before the
    /// connection opened, so that what is found then replaces the answer.
    pub(crate) fn provisional_at(self, at: Instant) -> bool {
        at < self.complete_at
    }

    /// Whether evidence that arrives at `at` could change the answer.
    pub(crate) fn open_at(self, at: Instant) -> bool {
        !self.lasting || self.provisional_at(at)
    }
}

/// What is asked of a connection's name as its row is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NameRequest {
    /// Keep the name as written: nothing new is known about its address.
    Keep,
    /// Look the name up as of the connection's opening.
    Judge {
        opening: Opening,
        /// The answer takes the place of the written name, even where it is
        /// weaker or there is none: the written one was provisional, or was
        /// judged for another owner. Otherwise the answer only strengthens
        /// the written name.
        replaces: bool,
    },
}

impl NameRequest {
    /// A lookup whose answer only strengthens the written name.
    #[cfg(test)]
    pub(crate) fn adding(opening: Opening) -> Self {
        Self::Judge {
            opening,
            replaces: false,
        }
    }

    /// A lookup whose answer takes the place of the written name.
    pub(crate) fn replacing(opening: Opening) -> Self {
        Self::Judge {
            opening,
            replaces: true,
        }
    }
}

/// Enriches flow events with policy, geo, DNS, and fan-out side effects.
pub struct FlowProcessor {
    app_resolver: Arc<AppIdResolver>,
    geo: Option<Arc<ArcSwap<GeoIpLookup>>>,
    rule_engine: Arc<RwLock<RuleEngine>>,
    store: Arc<dyn DomainStore>,
    traffic_hub: TrafficStreamingHub,
    alerts: AlertPublisher,
    siem: SiemExporter,
    correlator: Arc<DnsQueryCorrelator>,
    dns_hints: RwLock<HintScopes>,
    /// DNS answers not yet in the store, and the thread that saves them.
    dns_answers: DnsAnswerBuffer,
    /// Domains already recorded in `seen_domains`, so a repeated close does not
    /// compile and run an `INSERT OR IGNORE` for a domain it has already seen.
    /// A domain that falls out is announced again, which the store ignores.
    seen_domains: Mutex<LruCache<String, ()>>,
    /// Inferred-to-confirmed domain upgrades performed by enrichment.
    domain_upgrades: AtomicU64,
    /// Which lookup step named each connection, and where hints came from.
    domain_stats: Arc<DomainLookupStats>,
    /// Closed connections whose name could still change.
    closed_names: Mutex<ClosedNames>,
    /// Addresses DNS evidence has arrived for since the tracker last asked.
    newly_named: Mutex<NewlyNamed>,
    /// Names for closed connections' written or queued rows, oldest first,
    /// with write attempts left.
    ready_domain_upgrades: Mutex<Vec<ReadyUpgrade>>,
    /// Rate-limited impersonation alert gate for system-service signatures.
    system_attributor: SystemAttributor,
}

#[derive(Clone, Copy)]
pub(crate) struct EnrichContext<'a> {
    pub(crate) key: &'a FlowKey,
    pub(crate) flow_pid: u32,
    pub(crate) app_path: &'a str,
    pub(crate) app_name: &'a str,
    pub(crate) request: NameRequest,
    pub(crate) geo_resolved: bool,
}

impl FlowProcessor {
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is a distinct collaborator of the processor"
    )]
    pub fn with_correlator(
        app_resolver: Arc<AppIdResolver>,
        geo: Option<Arc<ArcSwap<GeoIpLookup>>>,
        rule_engine: Arc<RwLock<RuleEngine>>,
        store: Arc<impl DomainStore + 'static>,
        traffic_hub: TrafficStreamingHub,
        alerts: AlertPublisher,
        siem: SiemExporter,
        correlator: Arc<DnsQueryCorrelator>,
    ) -> Self {
        let store: Arc<dyn DomainStore> = store;
        let domain_stats = Arc::new(DomainLookupStats::default());
        Self {
            app_resolver,
            geo,
            rule_engine,
            dns_answers: DnsAnswerBuffer::start(
                Arc::clone(&store),
                Arc::clone(&domain_stats),
                FLOW_FLUSH_INTERVAL,
            ),
            store,
            traffic_hub,
            alerts,
            siem,
            correlator,
            dns_hints: RwLock::new(HintScopes::new()),
            seen_domains: Mutex::new(bounded(SEEN_DOMAINS_CAP)),
            domain_upgrades: AtomicU64::new(0),
            domain_stats,
            closed_names: Mutex::new(ClosedNames::default()),
            newly_named: Mutex::new(NewlyNamed::default()),
            ready_domain_upgrades: Mutex::new(Vec::new()),
            system_attributor: SystemAttributor::new(),
        }
    }

    /// Saves the DNS answers still buffered and stops their writer thread,
    /// waiting a bounded time for it.
    ///
    /// Call it once nothing records answers any more: after the resolver
    /// and the flow tracker have stopped.
    pub async fn shutdown(&self) {
        self.dns_answers.shutdown().await;
    }

    /// Number of inferred domains that process-scoped evidence upgraded.
    #[must_use]
    pub fn domain_upgrade_count(&self) -> u64 {
        self.domain_upgrades.load(Ordering::Relaxed)
    }

    /// Counters for how connection domains were named.
    #[must_use]
    pub(crate) fn domain_lookup_stats(&self) -> DomainLookupSnapshot {
        self.domain_stats.snapshot()
    }

    /// Takes in an event that is only evidence for naming others, and says
    /// whether it did: a process start, a DNS query's caller, or a DNS answer.
    ///
    /// Called on the collector thread, ahead of the events still queued for
    /// [`Self::handle_event`]. It takes locks held for one lookup or insert,
    /// and never waits for the store or asks the system anything. So an answer
    /// stays queued when naming its process means asking Windows what a
    /// service host runs, which the tracker then does. A process stop stays
    /// queued because it forgets the label that flows queued before it still
    /// need.
    pub(crate) fn take_evidence(&self, event: &FlowEvent) -> bool {
        match event {
            FlowEvent::DnsQuery(query) => {
                if needs_dns_sanitization(&query.name) {
                    let mut sanitized = query.clone();
                    sanitized.name = sanitize::trimmed(&query.name, sanitize::MAX_DOMAIN_CHARS);
                    self.correlator.record_query(&sanitized);
                } else {
                    self.correlator.record_query(query);
                }
            }
            FlowEvent::ProcessStarted { process, seen } => {
                self.app_resolver
                    .processes()
                    .process_started(process, *seen);
                // A reused PID must not inherit its predecessor's names as
                // confirmed. Hints recorded since the start are this process's.
                if let Some(started) = self.process_start(process.pid, process.identity.start_ts) {
                    self.dns_hints
                        .write()
                        .forget_before(process.pid, netmetrics::counting_sleep(started));
                }
            }
            #[cfg(windows)]
            FlowEvent::DnsResolvedWithMetadata {
                attribution,
                observed_at,
                ..
            } if self
                .app_resolver
                .processes()
                .must_ask(ReportedOwner::of(attribution).pid, *observed_at) =>
            {
                return false;
            }
            FlowEvent::DnsResolvedWithMetadata { .. } => self.handle_event(event),
            _ => return false,
        }
        true
    }

    /// Handles an event [`Self::take_evidence`] left, in the order the
    /// collector reported it.
    pub(crate) fn handle_event(&self, event: &FlowEvent) {
        match event {
            FlowEvent::DnsResolvedWithMetadata {
                attribution,
                answers,
                query,
                ttl_ms,
                observed_at,
            } => {
                let pid = ReportedOwner::of(attribution).pid;
                // Parsed once, which also canonicalizes IPv6 spellings and drops
                // what is not an address.
                let addresses: Vec<IpAddr> = answers
                    .iter()
                    .filter_map(|answer| answer.parse().ok())
                    .collect();
                self.record_hint(
                    HintSource::Etw,
                    pid,
                    query,
                    &addresses,
                    *ttl_ms,
                    *observed_at,
                );
            }
            FlowEvent::ProcessStopped { pid, stopped } => {
                self.app_resolver
                    .processes()
                    .process_stopped(*pid, *stopped);
            }
            _ => {}
        }
    }

    /// The application of the owner netmet names for a flow. netmet names the process
    /// that had the PID when the flow opened, never one that took the PID over since.
    pub(crate) fn resolve_app(&self, meta: &FlowMeta) -> ResolvedApplication {
        let identity = self.app_resolver.processes().identity_of(&meta.owner);
        self.app_resolver.application_for(identity)
    }

    /// When the process of `pid` that netmet dates `start_ts` started, if it reported it.
    pub(crate) fn process_start(&self, pid: u32, start_ts: u64) -> Option<Instant> {
        self.app_resolver.processes().start_of(pid, start_ts)
    }

    /// Canonical identity for a flow with no observed PID at persist time.
    pub(crate) fn unknown_no_owner(&self) -> (i32, String, String) {
        self.app_resolver.unknown_no_owner()
    }

    /// Enrich a log whose byte counters represent the flow's lifetime totals.
    /// Persistence deltas cannot establish whether traffic was actually blocked.
    ///
    /// `log.dst_domain` comes in as the name the row has now and leaves as
    /// the name it should have, which `request` says how to arrive at. Where
    /// the store would not take that name over its own, the log is marked as
    /// replacing it.
    ///
    /// Returns what the lookup said of its answer, or `None` when the name
    /// was kept as written.
    #[cfg(test)]
    pub(crate) fn enrich_connection_log(
        &self,
        key: &FlowKey,
        flow_pid: u32,
        app_path: &str,
        app_name: &str,
        request: NameRequest,
        log: &mut NewConnectionLog,
    ) -> Option<Naming> {
        self.enrich_connection_log_with_geo(
            EnrichContext {
                key,
                flow_pid,
                app_path,
                app_name,
                request,
                geo_resolved: false,
            },
            log,
        )
    }

    pub(crate) fn enrich_connection_log_with_geo(
        &self,
        ctx: EnrichContext<'_>,
        log: &mut NewConnectionLog,
    ) -> Option<Naming> {
        let EnrichContext {
            key,
            flow_pid,
            app_path,
            app_name,
            request,
            geo_resolved,
        } = ctx;
        if log.app_id <= 0 {
            if app_path.is_empty() {
                log.app_id = self.app_resolver.unknown_no_owner().0;
            } else {
                log.app_id = self.app_resolver.get_or_create_app_id(app_path, app_name);
            }
        }

        let naming = match request {
            NameRequest::Keep => None,
            NameRequest::Judge { opening, replaces } => {
                Some(self.name_log(key, flow_pid, app_path, opening, replaces, log))
            }
        };

        if !geo_resolved
            && (log.country_code.is_empty() || log.isp.is_empty())
            && let Some(geo) = &self.geo
            && let Ok(result) = geo.load().lookup(key.remote_addr)
        {
            if log.country_code.is_empty() {
                log.country_code = result.country_code;
            }
            if log.isp.is_empty() {
                log.isp = result.isp;
            }
        }

        let engine = self.rule_engine.read();
        let eval_domain = log.dst_domain.as_str();
        // Nothing reports which side opened a flow, so it is judged as an outbound one. The
        // verdict only decides for a flow that moved no bytes, and a refused one of those is
        // an attempt to connect out: a refused inbound connection never reaches a socket.
        let verdict = engine.evaluate_with_ip(app_path, key.remote_addr, eval_domain);
        if verdict == Some(Verdict::Block) {
            log.blocklist_names = antiwire_store::encode_blocklist_names(connection_block_labels(
                &engine,
                app_path,
                eval_domain,
            ));
        }

        // Policy evaluation alone is not an observed firewall enforcement result for
        // TCP/UDP flows. If bytes were transferred (bytes_sent > 0 || bytes_received > 0),
        // traffic physically traversed the network stack and cannot be marked BLOCKED.
        // Only mark BLOCKED when no bytes transferred (0 bytes) and policy verdict is Block.
        if log.bytes_sent > 0 || log.bytes_received > 0 {
            "ALLOWED".clone_into(&mut log.action_taken);
        } else {
            log.action_taken = verdict_to_action(verdict);
        }
        naming
    }

    pub(crate) fn record_byte_delta(&self, delta: &ByteDelta) {
        self.traffic_hub.record_bytes(delta.sent, delta.received);
    }

    pub(crate) fn wants_byte_updates(&self) -> bool {
        self.traffic_hub.has_subscribers()
    }

    pub(crate) fn byte_update_template(
        key: &FlowKey,
        app_name: &str,
        app_path: &str,
    ) -> Arc<TrafficEvent> {
        Arc::new(TrafficEvent {
            app_name: app_name.to_owned(),
            app_path: app_path.to_owned(),
            protocol: protocol_label(key.protocol).to_owned(),
            src_ip: key.local_addr.to_string(),
            src_port: u32::from(key.local_port),
            dst_ip: key.remote_addr.to_string(),
            dst_port: u32::from(key.remote_port),
            action: "UPDATE".to_owned(),
            is_active: true,
            ..TrafficEvent::default()
        })
    }

    pub(crate) fn publish_byte_update_shared(
        &self,
        delta: &ByteDelta,
        template: Arc<TrafficEvent>,
        now: OffsetDateTime,
    ) {
        if delta.is_zero() {
            return;
        }
        self.record_byte_delta(delta);
        self.traffic_hub
            .publish_byte_delta(template, delta.sent, delta.received, unix_secs(now));
    }

    /// Tells subscribers that rows were just given bytes published a while ago, naming
    /// the flow of one of them in `template`.
    ///
    /// Subscribers read the rows when bytes are published. On a quiet machine no other
    /// event would prompt them to read again once the last of those bytes are written.
    pub(crate) fn publish_late_save(&self, template: Arc<TrafficEvent>) {
        self.traffic_hub
            .publish_byte_delta(template, 0, 0, unix_secs(OffsetDateTime::now_utc()));
    }

    #[cfg(test)]
    pub(crate) fn publish_byte_update(
        &self,
        key: &FlowKey,
        delta: &ByteDelta,
        app_name: &str,
        app_path: &str,
        now: OffsetDateTime,
    ) {
        if self.wants_byte_updates() {
            self.publish_byte_update_shared(
                delta,
                Self::byte_update_template(key, app_name, app_path),
                now,
            );
        } else {
            self.record_byte_delta(delta);
        }
    }

    pub(crate) fn publish_closed_flow(
        &self,
        app_path: &str,
        app_name: &str,
        log: &NewConnectionLog,
    ) {
        self.traffic_hub
            .publish(traffic_event_from_log(app_name, app_path, log));
        self.maybe_notify_blocked_traffic(app_name, log);
        self.siem.queue_connection_event(log, app_name, app_path);
        self.maybe_queue_new_domain(log, app_name, app_path);
    }

    fn maybe_notify_blocked_traffic(&self, app_name: &str, log: &NewConnectionLog) {
        if !log.action_taken.eq_ignore_ascii_case("BLOCKED") {
            return;
        }
        let app_name = sanitize::trimmed(app_name, sanitize::MAX_NAME_CHARS);
        let domain = sanitize::text(&log.dst_domain.to_string(), sanitize::MAX_NAME_CHARS);
        let message = if domain.is_empty() {
            format!(
                "Blocked connection to {ip}:{port} from {app_name}.",
                ip = log.dst_ip,
                port = log.dst_port,
            )
        } else {
            format!(
                "Blocked connection to {domain} ({ip}:{port}) from {app_name}.",
                ip = log.dst_ip,
                port = log.dst_port,
            )
        };
        self.alerts.publish(
            Alert::new(
                AlertKind::MaliciousFlow,
                Severity::High,
                "Blocked Connection",
                message,
            )
            .at(unix_secs(log.last_seen)),
        );
    }
}

/// Which process netmet says owns a flow: its PID, zero for none, and the creation time
/// it gives. The kernel is the System process's PID on Windows and no owner elsewhere.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReportedOwner {
    pub(crate) pid: u32,
    pub(crate) start_ts: Option<u64>,
}

impl ReportedOwner {
    pub(crate) fn of(owner: &Owner) -> Self {
        let (pid, start_ts) = match owner {
            Owner::Process(ProcessInfo { pid, identity }) => (*pid, Some(identity.start_ts)),
            Owner::Partial { pid, start_ts, .. } => (*pid, Some(*start_ts)),
            Owner::Kernel if cfg!(windows) => (WINDOWS_SYSTEM_PID, None),
            _ => (0, None),
        };
        Self { pid, start_ts }
    }
}

/// The protocol name a connection log stores.
pub(crate) fn protocol_label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "TCP",
        Protocol::Udp => "UDP",
    }
}

/// An LRU holding at most `capacity` entries, and at least one.
fn bounded<K: std::hash::Hash + Eq, V>(capacity: usize) -> LruCache<K, V> {
    LruCache::new(NonZeroUsize::new(capacity).unwrap_or(NonZeroUsize::MIN))
}

fn connection_block_labels(engine: &RuleEngine, app_path: &str, dest_domain: &str) -> Vec<String> {
    if engine.evaluate(app_path, "", "") == Some(Verdict::Block) {
        return vec![FIREWALL_RULE_LABEL.to_owned()];
    }

    let Some(decision) = engine.evaluate_domain_with_source(dest_domain) else {
        return vec![FIREWALL_RULE_LABEL.to_owned()];
    };
    let matching_lists = if decision.source == Some(DomainBlockSource::Blocklist) {
        engine.matching_blocklists(dest_domain)
    } else {
        Vec::new()
    };
    decision.source.map_or_else(
        || vec![FIREWALL_RULE_LABEL.to_owned()],
        |source| source.reported_blocklist_names(matching_lists),
    )
}

fn verdict_to_action(verdict: Option<Verdict>) -> String {
    match verdict {
        Some(Verdict::Block) => "BLOCKED".to_owned(),
        Some(Verdict::Allow) | None => "ALLOWED".to_owned(),
    }
}

fn traffic_event_from_log(app_name: &str, app_path: &str, log: &NewConnectionLog) -> TrafficEvent {
    TrafficEvent {
        kind: TrafficEventKind::FlowRecord,
        timestamp: unix_secs(log.timestamp),
        app_name: app_name.to_owned(),
        app_path: app_path.to_owned(),
        protocol: log.protocol.clone(),
        src_ip: log.src_ip.clone(),
        src_port: i32_to_u32(log.src_port),
        dst_ip: log.dst_ip.clone(),
        dst_port: i32_to_u32(log.dst_port),
        dst_domain: log.dst_domain.as_str().to_owned(),
        dst_domain_inferred: log.dst_domain.is_inferred(),
        bytes_sent: i64_to_u64(log.bytes_sent),
        bytes_received: i64_to_u64(log.bytes_received),
        action: log.action_taken.clone(),
        last_seen: unix_secs(log.last_seen),
        country_code: log.country_code.clone(),
        isp: log.isp.clone(),
        blocklist_names: antiwire_store::decode_blocklist_names(&log.blocklist_names),
        // Realtime-only event: no database row exists for it yet.
        id: 0,
        closed_at: if log.is_close {
            unix_secs(log.last_seen)
        } else {
            0
        },
        // Close evidence wins: a closing realtime event is never active.
        is_active: !log.is_close,
    }
}

fn i32_to_u32(value: i32) -> u32 {
    u32::try_from(value.max(0)).unwrap_or(0)
}

fn i64_to_u64(value: i64) -> u64 {
    u64::try_from(value.max(0)).unwrap_or(0)
}

#[cfg(test)]
mod tests;
