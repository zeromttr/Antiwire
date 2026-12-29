//! Confirms how far the TCPIP session has delivered, with one marker
//! ([`super::super::marker`]) per batch of requests. Its callback only acknowledges
//! delivery. The flush thread checks loss and publishes progress through the instant
//! *before* the write.

use super::super::flush::{SessionFlusher, flush_session};
use super::super::marker::TCPIP_MARKERS;
use super::super::session::{SessionLosses, session_losses};
use super::{EndpointOwnerFeed, TCPIP_EVENTS, TcpipOwners};
use ferrisetw::provider::Provider;
use netmetrics_core::{ATTRIBUTION, AttributionCounters};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};
use windows::core::GUID;

// Concurrent traces in this process enable the same provider.
static NEXT: AtomicU64 = AtomicU64::new(1);
// A connect or bind precedes the client's send. Coalesce nearby lookups,
// independently of the longer delay for DNS-Client and process events.
const BATCH: Duration = Duration::from_millis(5);
// Bound the flusher's wait even when the trace has stopped consuming.
const ACK_LIMIT: Duration = Duration::from_millis(50);

#[derive(Clone)]
pub(super) struct Reader {
    expected: Arc<AtomicU64>,
    ack: mpsc::SyncSender<GUID>,
}

pub(super) struct Writer {
    expected: Arc<AtomicU64>,
    acks: mpsc::Receiver<GUID>,
}

pub(super) fn channel() -> (Reader, Writer) {
    let (tx, rx) = mpsc::sync_channel(1);
    let expected = Arc::new(AtomicU64::new(0));
    (
        Reader {
            expected: expected.clone(),
            ack: tx,
        },
        Writer { expected, acks: rx },
    )
}

impl Reader {
    fn acknowledge(&self, activity: GUID) {
        if activity.to_u128() == u128::from(self.expected.load(Ordering::Acquire)) {
            let _ = self.ack.try_send(activity);
        }
    }

    pub(super) fn provider(&self) -> Provider {
        let reader = self.clone();
        // A full or disconnected channel can only delay confirmation.
        TCPIP_MARKERS.provider(move |marker| reader.acknowledge(marker.activity_id()))
    }
}

impl Writer {
    pub(super) fn start(self, name: &str, owners: Arc<TcpipOwners>) -> Option<SessionFlusher> {
        let session = name.to_owned();
        let markers = TCPIP_MARKERS.writer();
        let mut previous = SessionLosses::default();
        SessionFlusher::register(&TCPIP_EVENTS, BATCH, move || {
            let feed = owners.endpoints.load_full();
            let through = Instant::now();
            let batch = NEXT.fetch_add(1, Ordering::Relaxed);
            self.expected.store(batch, Ordering::Release);
            let activity = GUID::from_u128(u128::from(batch));
            let marked = owners.verified() && markers.as_ref().is_some_and(|m| m.write(activity));
            let flushed = flush_session(&session);
            AttributionCounters::count(&ATTRIBUTION.tcpip_flushes);
            if !flushed {
                AttributionCounters::count(&ATTRIBUTION.tcpip_flush_failures);
            }
            if owners.verified() {
                let delivered = marked && flushed && self.delivered(activity, through);
                if confirm(
                    &owners,
                    &feed,
                    delivered.then_some(through),
                    &mut previous,
                    session_losses(&session),
                ) {
                    AttributionCounters::count(&ATTRIBUTION.tcpip_markers);
                    let us = u64::try_from(through.elapsed().as_micros()).unwrap_or(u64::MAX);
                    ATTRIBUTION
                        .tcpip_marker_max_us
                        .fetch_max(us, Ordering::Relaxed);
                    return flushed;
                }
                AttributionCounters::count(&ATTRIBUTION.tcpip_marker_failures);
            }
            flushed
        })
    }

    fn delivered(&self, activity: GUID, started: Instant) -> bool {
        while let Some(left) = ACK_LIMIT.checked_sub(started.elapsed()) {
            match self.acks.recv_timeout(left) {
                Ok(id) if id == activity => return true,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        false
    }
}

// A successful write or flush says nothing about events lost before the
// marker. Check even if the marker failed, so stale claims cannot survive.
fn confirm(
    owners: &TcpipOwners,
    feed: &Arc<EndpointOwnerFeed>,
    delivered: Option<Instant>,
    previous: &mut SessionLosses,
    losses: Option<SessionLosses>,
) -> bool {
    let Some(current) = losses else { return false };
    if current != *previous {
        *previous = current;
        feed.forget();
        return false;
    }
    let Some(through) = delivered else {
        return false;
    };
    if !owners.verified() || !Arc::ptr_eq(feed, &owners.endpoints.load()) {
        return false;
    }
    feed.received(through, None, Instant::now());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_or_missing_ack_cannot_confirm_the_next_batch() {
        let (reader, writer) = channel();
        let id = GUID::from_u128(7);
        writer.expected.store(7, Ordering::Release);
        reader.acknowledge(GUID::from_u128(6));
        reader.acknowledge(id);
        assert!(writer.delivered(id, Instant::now()));
        reader.acknowledge(id);
        drop(reader);
        assert!(!writer.delivered(GUID::from_u128(8), Instant::now()));
    }

    #[test]
    fn only_received_markers_without_loss_confirm_their_own_batch() {
        use netmetrics_core::{EndpointOwner, LocalEndpoint, Protocol};
        let owners = TcpipOwners::default();
        owners.verified.store(true, Ordering::Release);
        let feed = owners.endpoints.load_full();
        let now = Instant::now();
        let mark = Some(now);
        let endpoint = LocalEndpoint {
            address: std::net::Ipv4Addr::LOCALHOST.into(),
            port: 50123,
        };
        let lookup = |at| feed.owner_now(Protocol::Udp, endpoint, at);
        let mut previous = SessionLosses::default();
        let clean = Some(previous);
        let mut finish =
            |delivered, losses| confirm(&owners, &feed, delivered, &mut previous, losses);
        assert!(!finish(mark, None));
        assert!(!finish(None, clean));
        assert_eq!(lookup(now), EndpointOwner::Behind);
        assert!(finish(mark, clean));
        assert_eq!(lookup(now), EndpointOwner::NotFound);
        assert_eq!(
            lookup(now + Duration::from_micros(1)),
            EndpointOwner::Behind
        );
        let loss = Some(SessionLosses {
            events: 0,
            buffers: 1,
        });
        assert!(!finish(mark, loss));
        assert_eq!(lookup(now), EndpointOwner::Behind);
        assert!(finish(mark, loss));
        owners.endpoints.store(Arc::default());
        assert!(
            !finish(mark, loss),
            "a replaced feed cannot confirm a batch"
        );
    }
}
