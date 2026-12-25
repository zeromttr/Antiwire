//! Tries a query's tiers in order, starting the next one early when a tier is
//! slow to answer.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::Message;
use hickory_resolver::net::NetError;
use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use antiwire_tuning::{
    DNS_TRANSPORT_TIMEOUT, DNS_UPSTREAM_ADMISSION_TIMEOUT, DOH_FORWARD_TIMEOUT, DOH_HEDGE_DELAY,
};

use super::UpstreamDns;
use super::tier::{Admission, RecoveryClaim, Tier, TierHealth};
use crate::upstream::{NotSent, UpstreamError};

/// Parsed answer plus its original encoded size.
pub(crate) struct UpstreamAnswer {
    pub(crate) message: Message,
    pub(crate) encoded_len: Option<usize>,
}

/// What an attempt that has not been sent yet waits within.
#[derive(Clone)]
pub(super) struct Turn {
    /// The latest an attempt may queue for one of a tier's in-flight slots.
    pub(super) slot_deadline: Instant,
    /// Cancelled when the exchange ends: answered, failed, out of time, or
    /// dropped by its caller.
    pub(super) exchange_over: CancellationToken,
    /// Whether an attempt has been sent, shared by every attempt of the
    /// exchange: [`UNSENT`], [`SENT`] or [`CLOSED`].
    sending: Arc<AtomicU8>,
}

/// No attempt has been sent yet.
const UNSENT: u8 = 0;
/// At least one attempt has been sent.
const SENT: u8 = 1;
/// The exchange ran out of time before any attempt was sent, and has said
/// so; no attempt may be sent after that.
const CLOSED: u8 = 2;

impl Turn {
    pub(super) fn new(slot_deadline: Instant) -> Self {
        Self {
            slot_deadline,
            exchange_over: CancellationToken::new(),
            sending: Arc::new(AtomicU8::new(UNSENT)),
        }
    }

    /// Claims the right to send an attempt. False once the exchange has run
    /// out of time with nothing sent: it has already reported the query as
    /// never sent, so this attempt must stay unsent too.
    pub(super) fn claim_send(&self) -> bool {
        match self
            .sending
            .compare_exchange(UNSENT, SENT, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => true,
            Err(state) => state == SENT,
        }
    }

    /// Closes the turn when the exchange runs out of time. True when no
    /// attempt was sent, and so none ever will be.
    fn close_unsent(&self) -> bool {
        self.sending
            .compare_exchange(UNSENT, CLOSED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Held by every attempt an exchange starts, so it is released only when the
/// last of them finishes, including attempts that outlive the exchange.
pub(crate) type AttemptGuard = Arc<dyn std::any::Any + Send + Sync>;

impl UpstreamDns {
    /// Forwards `request` upstream.
    ///
    /// `budget` is the time left on the client query deadline, capped at
    /// [`DOH_FORWARD_TIMEOUT`], which `None` uses. With every tier down and
    /// its recovery already under way, this fails at once.
    pub(crate) async fn exchange(
        &self,
        request: &Message,
        budget: Option<Duration>,
    ) -> Result<UpstreamAnswer, UpstreamError> {
        self.exchange_guarded(request, budget, None).await
    }

    /// [`Self::exchange`], with `guard` kept alive by every attempt it starts.
    pub(crate) async fn exchange_guarded(
        &self,
        request: &Message,
        budget: Option<Duration>,
        guard: Option<AttemptGuard>,
    ) -> Result<UpstreamAnswer, UpstreamError> {
        let exchange_id = self.next_exchange_id.fetch_add(1, Ordering::Relaxed);
        let limit = budget
            .unwrap_or(DOH_FORWARD_TIMEOUT)
            .min(DOH_FORWARD_TIMEOUT);
        let turn = Turn::new(Instant::now() + slot_wait(budget));
        // However this exchange ends, its attempts still waiting to be sent
        // stop waiting.
        let _over = turn.exchange_over.clone().drop_guard();
        let attempts = race(&self.tiers, request, guard.as_ref(), &turn);
        let Ok(result) = tokio::time::timeout(limit, attempts).await else {
            // Out of time with every attempt still waiting its turn — behind
            // a tier's first connection, say — the query never left this
            // host, and its name must not be held as failing.
            let sent = !turn.close_unsent();
            debug!(
                protocol = self.protocol,
                exchange_id,
                limit_ms = limit.as_millis(),
                sent,
                "dns upstream exchange ran out of time"
            );
            return Err(if sent {
                NetError::Timeout.into()
            } else {
                NotSent::OutOfTime.into()
            });
        };
        if let Err(error) = &result {
            debug!(
                protocol = self.protocol,
                exchange_id,
                %error,
                "dns upstream exchange failed"
            );
        }
        result
    }
}

/// How long an exchange's attempts may queue for one of a tier's in-flight
/// slots.
///
/// With a client deadline, an attempt waits for as long as one transport
/// attempt still fits in what is left of it. A burst of uncached names that
/// outruns a tier is then answered a little late instead of refused: slots
/// turn over in one upstream round trip, far sooner than the deadline. Work
/// with no deadline is a refresh nobody is waiting for, so it gets only the
/// short wait and does not queue ahead of clients.
fn slot_wait(budget: Option<Duration>) -> Duration {
    budget.map_or(DNS_UPSTREAM_ADMISSION_TIMEOUT, |budget| {
        budget
            .min(DOH_FORWARD_TIMEOUT)
            .saturating_sub(DNS_TRANSPORT_TIMEOUT)
            .max(DNS_UPSTREAM_ADMISSION_TIMEOUT)
    })
}

/// Starts the first tier, then each next one when the tiers before it have
/// failed or none has answered within its [`head_start`]. The first answer
/// wins.
///
/// Attempts run on their own tasks, and one that has been sent is never
/// cancelled. If it loses the race, or outlives the caller's deadline, it
/// still finishes and records whether its tier was reachable. Without that, a
/// primary tier that always loses to its fallback — port 853 blocked, say —
/// would never be marked down, and every query would keep paying the hedge
/// delay for it. An attempt still waiting to be sent says nothing about its
/// tier, and stops when the exchange ends: see [`Turn`]. Each attempt holds
/// `guard`, so whatever admitted the exchange keeps counting it.
async fn race(
    candidates: &[Arc<Tier>],
    request: &Message,
    guard: Option<&AttemptGuard>,
    turn: &Turn,
) -> Result<UpstreamAnswer, UpstreamError> {
    let mut tiers = Tiers {
        waiting: candidates.iter(),
        running: FuturesUnordered::new(),
        request,
        guard,
        turn,
    };
    let hedge = tokio::time::sleep(DOH_HEDGE_DELAY);
    tokio::pin!(hedge);
    tiers.start_next(hedge.as_mut());
    if tiers.running.is_empty() {
        return Err(NotSent::EveryTierDown.into());
    }

    loop {
        tokio::select! {
            Some(joined) = tiers.running.next() => {
                let last_error = match joined {
                    Ok(Ok(answer)) => return Ok(answer),
                    Ok(Err(error)) => error,
                    Err(error) => {
                        NetError::Msg(format!("upstream attempt task failed: {error}")).into()
                    }
                };
                if tiers.running.is_empty() {
                    // Nothing left in flight: try the next tier now rather
                    // than wait out the hedge delay.
                    tiers.start_next(hedge.as_mut());
                    if tiers.running.is_empty() {
                        return Err(last_error);
                    }
                }
            }
            () = &mut hedge, if tiers.waiting.len() > 0 => tiers.start_next(hedge.as_mut()),
        }
    }
}

type Attempt = JoinHandle<Result<UpstreamAnswer, UpstreamError>>;

/// One exchange's tiers: those still to be asked, and the attempts running.
struct Tiers<'a> {
    waiting: std::slice::Iter<'a, Arc<Tier>>,
    running: FuturesUnordered<Attempt>,
    request: &'a Message,
    guard: Option<&'a AttemptGuard>,
    turn: &'a Turn,
}

impl Tiers<'_> {
    /// Starts the next tier, and each one after it at once while the tier
    /// before gets no [`head_start`]. Sets `hedge` to when the tier after the
    /// last one started is due.
    fn start_next(&mut self, mut hedge: Pin<&mut Sleep>) {
        for tier in self.waiting.by_ref() {
            // A fallback that may never be asked must not monopolize a
            // recovery attempt while the primary is still answering.
            let recovery = match TierHealth::admit(tier) {
                Admission::Up => None,
                Admission::Recovery(claim) => Some(claim),
                Admission::Skip => continue,
            };
            let head_start = head_start(tier);
            self.running.push(start(
                Arc::clone(tier),
                recovery,
                self.request,
                self.guard,
                self.turn,
            ));
            if !head_start.is_zero() {
                hedge.as_mut().reset(Instant::now() + head_start);
                return;
            }
        }
    }
}

/// Starts the attempt on `tier`.
fn start(
    tier: Arc<Tier>,
    recovery: Option<RecoveryClaim>,
    request: &Message,
    guard: Option<&AttemptGuard>,
    turn: &Turn,
) -> Attempt {
    let request = request.clone();
    let guard = guard.cloned();
    let turn = turn.clone();
    tokio::spawn(async move {
        let _guard = guard;
        tier.send(&request, &turn, recovery).await
    })
}

/// How long a tier has to answer before the tier after it is asked as well.
///
/// A tier whose connection another attempt is opening gets none. This
/// attempt would only wait behind that one, and behind a blocked port it
/// waits until that attempt gives up the gate: the delay would be spent on a
/// query that was never sent.
fn head_start(tier: &Tier) -> Duration {
    if tier.is_opening() {
        Duration::ZERO
    } else {
        DOH_HEDGE_DELAY
    }
}
