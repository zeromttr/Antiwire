//! One transport tier: a Hickory pool, whether it is usable, and its
//! cold-start gate.
//!
//! A tier is down after [`DOH_ENDPOINT_FAILURE_THRESHOLD`] consecutive
//! transport failures. While down it is skipped, except by one recovery
//! attempt at a time, spaced [`DNS_UPSTREAM_RECOVERY_INTERVAL`] apart; the
//! first recovery attempt may start as soon as the tier goes down. Server
//! choice inside a tier is Hickory's.

use std::sync::Arc;
use std::time::Instant;

use hickory_proto::op::{DnsRequest, DnsRequestOptions, Message, MessageType};
use hickory_resolver::net::xfer::{DnsHandle, FirstAnswer};
use hickory_resolver::net::{NetError, RetryDnsHandle};
use hickory_resolver::{NameServerPool, PoolContext};
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit, watch};
use tracing::{debug, info, warn};

use antiwire_tuning::{
    DNS_TRANSPORT_TIMEOUT, DNS_UPSTREAM_RECOVERY_INTERVAL, DOH_ENDPOINT_FAILURE_THRESHOLD,
};

use super::endpoint::UpstreamEndpoint;
use super::error_kind::{
    empty_answer_for_error, is_benign_empty_answer, is_dns_level_error, upstream_error_kind,
};
use super::exchange::{Turn, UpstreamAnswer};
use super::runtime::UpstreamRuntime;
use super::{MAX_IN_FLIGHT_PER_TIER, resolve_error_msg, transport_tag};
use crate::settings::DnsProtocol;

pub(super) struct Tier {
    /// Transport and endpoints, for logs.
    pub(super) label: Arc<str>,
    handle: RetryDnsHandle<NameServerPool<UpstreamRuntime>>,
    request_options: DnsRequestOptions,
    pub(super) health: TierHealth,
    /// Bounds sends into Hickory's smaller per-connection queues. Once an
    /// attempt is sent, the permit stays with it even if its caller times out
    /// or a fallback wins.
    in_flight: Semaphore,
    /// `None` for UDP, which has no connection to stampede.
    cold_start: Option<ColdStart>,
    protocol: DnsProtocol,
}

/// Whether an attempt reached a server, for tier health.
#[derive(Clone, Copy)]
pub(super) enum Reach {
    /// A server answered, even with an error response.
    Reached,
    /// No server could be reached.
    Unreachable,
}

impl Tier {
    pub(super) fn new(
        endpoints: &[UpstreamEndpoint],
        pool_context: &Arc<PoolContext>,
        provider: &UpstreamRuntime,
        retry_attempts: usize,
        request_options: DnsRequestOptions,
    ) -> Self {
        let protocol = endpoints
            .first()
            .map_or(DnsProtocol::Udp, |endpoint| endpoint.protocol);
        let label = format!(
            "{} {}",
            transport_tag(protocol),
            endpoints
                .iter()
                .map(UpstreamEndpoint::label)
                .collect::<Vec<_>>()
                .join(", ")
        );
        let pool = NameServerPool::from_config(
            endpoints
                .iter()
                .map(UpstreamEndpoint::to_name_server_config),
            Arc::clone(pool_context),
            provider.clone(),
        );
        Self {
            label: Arc::from(label),
            handle: RetryDnsHandle::new(pool, retry_attempts),
            request_options,
            health: TierHealth::default(),
            in_flight: Semaphore::new(MAX_IN_FLIGHT_PER_TIER),
            cold_start: (protocol != DnsProtocol::Udp).then(ColdStart::new),
            protocol,
        }
    }

    /// Sends `request` through this tier's pool once it is `turn`'s turn.
    /// An unsent attempt releases its recovery claim without recording a failure.
    pub(super) async fn send(
        &self,
        request: &Message,
        turn: &Turn,
        recovery: Option<RecoveryClaim>,
    ) -> Result<UpstreamAnswer, NetError> {
        // The outer admission budget bounds exchanges across all tiers, not
        // requests on one pooled connection. Queue excess work here, and
        // refuse it locally once its wait runs out, before Hickory turns its
        // Busy into an ambiguous NoConnections failure.
        let Some((mut opening, _slot)) = self.wait_for(turn).await else {
            return Err(resolve_error_msg(crate::upstream::TIER_BUSY));
        };
        // The tier may have gone down during the wait. A down tier is asked
        // by its recovery attempt alone: anything else sent to it would be a
        // second, unspaced recovery attempt.
        if recovery.is_none() && self.health.is_down() {
            return Err(resolve_error_msg(crate::upstream::TIER_WENT_DOWN));
        }
        if !turn.claim_send() {
            return Err(resolve_error_msg(crate::upstream::NOT_SENT_IN_TIME));
        }

        let sending = self.send_request(request);
        let (result, reach) = if opening.is_some() {
            tokio::pin!(sending);
            // Hickory gives a TLS, HTTPS or QUIC handshake five seconds of its
            // own, past any client's deadline. Hold the gate for one transport
            // attempt at most, then let the next attempt open a connection of
            // its own: a handshake that slow is likely lost, and one stuck
            // behind a blackhole must not hold up every query to the tier.
            if let Ok(sent) = tokio::time::timeout(DNS_TRANSPORT_TIMEOUT, &mut sending).await {
                sent
            } else {
                drop(opening.take());
                sending.await
            }
        } else {
            sending.await
        };
        // Publish readiness before releasing the cold-start permit. Otherwise
        // the next waiter can take the gate for another full round trip.
        self.record(reach, recovery);
        drop(opening);
        result
    }

    async fn send_request(&self, request: &Message) -> (Result<UpstreamAnswer, NetError>, Reach) {
        let started = Instant::now();
        let mut query = request.clone();
        query.metadata.message_type = MessageType::Query;
        if self.protocol == DnsProtocol::Udp {
            // DnsRequest::new preserves the supplied ID. Use Hickory's random
            // ID for each upstream attempt, including zero-ID prefetches.
            query.metadata.id = Message::query().metadata.id;
        }
        // RFC 6840 §5.7: AD asks the upstream to report validation. Whether a
        // client sees it is decided per client when the answer is served, so
        // the cached answer keeps it for every client that asks.
        query.metadata.authentic_data = true;
        if let Some(edns) = query.edns.as_mut() {
            edns.options_mut()
                .options
                .retain(|(code, _)| crate::upstream::forwards_edns_option(*code));
        }
        let result = self
            .handle
            .send(DnsRequest::new(query, self.request_options))
            .first_answer()
            .await;
        let elapsed = started.elapsed();
        match result {
            Ok(response) => {
                let (mut message, wire) = response.into_parts();
                message.metadata.id = request.metadata.id;
                // Over plain UDP or TCP anyone on the path can set AD.
                message.metadata.authentic_data &= matches!(
                    self.protocol,
                    DnsProtocol::Tls | DnsProtocol::Quic | DnsProtocol::Https | DnsProtocol::H3
                );
                if let Some(edns) = message.edns.as_mut() {
                    edns.options_mut()
                        .options
                        .retain(|(code, _)| !crate::upstream::is_upstream_transport_option(*code));
                }
                (
                    Ok(UpstreamAnswer {
                        message,
                        encoded_len: Some(wire.len()),
                    }),
                    Reach::Reached,
                )
            }
            // Hickory reports NXDOMAIN and empty answers as errors.
            Err(error) if is_benign_empty_answer(&error) => (
                Ok(UpstreamAnswer {
                    message: empty_answer_for_error(request, &error),
                    encoded_len: None,
                }),
                Reach::Reached,
            ),
            Err(error) => {
                debug!(
                    tier = %self.label,
                    elapsed_ms = elapsed.as_millis(),
                    error_kind = upstream_error_kind(&error),
                    %error,
                    "dns upstream tier attempt failed"
                );
                let reach = if is_dns_level_error(&error) {
                    Reach::Reached
                } else {
                    Reach::Unreachable
                };
                (Err(error), reach)
            }
        }
    }

    /// Waits until an attempt may be sent: behind the attempt that is opening
    /// the tier's connection, if one is, and then for an in-flight slot.
    /// `None` when the turn does not come.
    ///
    /// Nothing has been sent while this waits, so it ends with `turn`'s
    /// exchange: an attempt nobody is waiting for is not worth a query, and
    /// must not go on holding what admitted its exchange. The wait behind a
    /// connection has no other limit, because the connection may be all that
    /// stands between a client and its answer; the attempt ahead gives up the
    /// gate after one transport timeout (see [`Self::send`]). The wait for a
    /// slot also ends at the turn's deadline.
    async fn wait_for(
        &self,
        turn: &Turn,
    ) -> Option<(Option<OwnedSemaphorePermit>, SemaphorePermit<'_>)> {
        let wait = async {
            let opening = match &self.cold_start {
                Some(gate) => gate.admit().await,
                None => None,
            };
            let slot = tokio::time::timeout_at(turn.slot_deadline, self.in_flight.acquire())
                .await
                .ok()?
                .ok()?;
            Some((opening, slot))
        };
        tokio::select! {
            biased;
            () = turn.exchange_over.cancelled() => None,
            waited = wait => waited,
        }
    }

    /// Whether another attempt is opening this tier's connection, so one
    /// started now would wait behind it.
    pub(super) fn is_opening(&self) -> bool {
        self.cold_start.as_ref().is_some_and(ColdStart::is_held)
    }

    /// Test hook: holds the cold-start gate, as an attempt whose handshake
    /// never finishes would. `None` for UDP, or when the gate is taken.
    #[cfg(test)]
    pub(super) fn hold_cold_start(&self) -> Option<OwnedSemaphorePermit> {
        self.cold_start.as_ref().and_then(ColdStart::hold)
    }

    /// Applies one attempt's outcome, settling `recovery` if it held one.
    pub(super) fn record(&self, reach: Reach, recovery: Option<RecoveryClaim>) {
        let mut state = self.health.state.lock();
        let recovery_owner = recovery.is_some();
        if let Some(mut claim) = recovery {
            state.recovering = false;
            claim.settled = true;
        }
        match reach {
            Reach::Reached => {
                if let Some(gate) = &self.cold_start {
                    gate.mark_ready();
                }
                state.failures = 0;
                if state.retry_at.take().is_some() {
                    drop(state);
                    info!(tier = %self.label, "dns upstream tier recovered");
                }
            }
            Reach::Unreachable => {
                if state.note_failure(recovery_owner) {
                    if let Some(gate) = &self.cold_start {
                        gate.rearm();
                    }
                    drop(state);
                    warn!(
                        tier = %self.label,
                        "dns upstream tier is down; skipping it until a recovery attempt succeeds"
                    );
                }
            }
        }
    }
}

/// Consecutive-failure tracking for one tier.
#[derive(Default)]
pub(super) struct TierHealth {
    state: Mutex<HealthState>,
}

#[derive(Default)]
struct HealthState {
    failures: u32,
    /// None while up, otherwise the earliest recovery attempt.
    retry_at: Option<Instant>,
    /// Only the owner releases this, even if another attempt succeeds first.
    recovering: bool,
}

/// Whether an exchange may use a tier.
pub(super) enum Admission {
    Up,
    /// Down, and this exchange owns the tier's one recovery attempt.
    Recovery(RecoveryClaim),
    Skip,
}

impl TierHealth {
    pub(super) fn is_down(&self) -> bool {
        self.state.lock().retry_at.is_some()
    }

    /// Whether the tier has failed since it last answered.
    pub(super) fn has_failed(&self) -> bool {
        self.state.lock().failures > 0
    }

    #[cfg(test)]
    pub(super) fn is_recovering(&self) -> bool {
        self.state.lock().recovering
    }

    #[cfg(test)]
    pub(super) fn consecutive_failures(&self) -> u32 {
        self.state.lock().failures
    }

    /// True when [`Self::admit`] would skip this tier right now: it is down,
    /// and its next recovery attempt is either not due or already running.
    pub(super) fn skips_now(&self) -> bool {
        self.state.lock().skips_now()
    }

    pub(super) fn admit(tier: &Arc<Tier>) -> Admission {
        let mut state = tier.health.state.lock();
        if state.retry_at.is_none() {
            return Admission::Up;
        }
        if state.skips_now() {
            return Admission::Skip;
        }
        state.recovering = true;
        Admission::Recovery(RecoveryClaim {
            tier: Arc::clone(tier),
            settled: false,
        })
    }

    #[cfg(test)]
    pub(super) fn force_down(&self) {
        self.state.lock().retry_at = Some(Instant::now());
    }
}

impl HealthState {
    fn skips_now(&self) -> bool {
        self.retry_at
            .is_some_and(|at| self.recovering || Instant::now() < at)
    }

    /// Returns true when this failure took the tier down.
    ///
    /// While the tier is down only the recovery owner's failure counts; an
    /// attempt admitted before the tier went down says nothing new.
    fn note_failure(&mut self, recovery_owner: bool) -> bool {
        let threshold = u32::try_from(DOH_ENDPOINT_FAILURE_THRESHOLD)
            .unwrap_or(3)
            .max(1);
        if self.retry_at.is_some() {
            if recovery_owner {
                // Wait out the interval before the next recovery attempt.
                self.retry_at = Some(Instant::now() + DNS_UPSTREAM_RECOVERY_INTERVAL);
            }
            return false;
        }
        self.failures += 1;
        if self.failures < threshold {
            return false;
        }
        // The first recovery attempt may start at once; the interval only
        // spaces out attempts that keep failing.
        self.retry_at = Some(Instant::now());
        true
    }
}

/// Ownership of a down tier's one recovery attempt.
///
/// Every exit releases the claim. Only a failed send spends the retry interval.
pub(super) struct RecoveryClaim {
    tier: Arc<Tier>,
    settled: bool,
}

impl Drop for RecoveryClaim {
    fn drop(&mut self) {
        if !self.settled {
            self.tier.health.state.lock().recovering = false;
        }
    }
}

/// Test hook holding every tier's recovery claim.
#[cfg(test)]
pub(crate) struct RecoveryHold {
    _claims: Vec<RecoveryClaim>,
}

#[cfg(test)]
impl RecoveryHold {
    pub(super) fn claim_all(tiers: &[Arc<Tier>]) -> Option<Self> {
        let claims = tiers
            .iter()
            .map(|tier| match TierHealth::admit(tier) {
                Admission::Recovery(claim) => Some(claim),
                Admission::Up | Admission::Skip => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self { _claims: claims })
    }
}

/// Lets one attempt at a time through a tier that has no connection yet.
///
/// Hickory 0.26 opens a new connection for every request that arrives while
/// none exists, so a burst after startup or a network change would otherwise
/// start one TLS or HTTP/2 handshake per query. Once an attempt reaches a
/// server the gate opens for everyone, including attempts already waiting
/// behind another; it closes again when the tier goes down.
struct ColdStart {
    ready: watch::Sender<bool>,
    slot: Arc<Semaphore>,
}

impl ColdStart {
    fn new() -> Self {
        Self {
            ready: watch::Sender::new(false),
            slot: Arc::new(Semaphore::new(1)),
        }
    }

    /// Waits for the gate. `None` means the tier is warm. The caller bounds
    /// the wait.
    async fn admit(&self) -> Option<OwnedSemaphorePermit> {
        let mut ready = self.ready.subscribe();
        if *ready.borrow_and_update() {
            return None;
        }
        tokio::select! {
            // Another attempt reached a server, perhaps one that gave up the
            // gate before its slow handshake finished.
            _ = ready.wait_for(|ready| *ready) => None,
            // The gate is never closed, so the wait only ends with a permit.
            permit = Arc::clone(&self.slot).acquire_owned() => {
                let permit = permit.ok()?;
                (!self.is_ready()).then_some(permit)
            }
        }
    }

    fn is_ready(&self) -> bool {
        *self.ready.borrow()
    }

    /// Whether the tier is cold and an attempt holds the gate.
    fn is_held(&self) -> bool {
        !self.is_ready() && self.slot.available_permits() == 0
    }

    fn mark_ready(&self) {
        // Every answer lands here; only the first after a cold start wakes
        // anyone.
        if !self.is_ready() {
            self.ready.send_replace(true);
        }
    }

    fn rearm(&self) {
        self.ready.send_replace(false);
    }

    /// Takes the gate as an attempt opening the connection would.
    #[cfg(test)]
    fn hold(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.slot).try_acquire_owned().ok()
    }
}
