//! A private provider writes one empty event per batch into the TCPIP session.
//! Its callback only acknowledges delivery. The flush thread checks loss and
//! publishes progress through the instant *before* the write, never the event's
//! wall-clock timestamp. Neither a successful write nor a flush proves delivery.

use super::super::flush::{SessionFlusher, flush_session};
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
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_DESCRIPTOR, EventRegister, EventUnregister, EventWriteTransfer,
};
use windows::core::GUID;

const PROVIDER: GUID = GUID::from_u128(0xbc33_6aee_c447_4d9f_80b0_1742_c62f_9dc0);
const MARKER: u16 = 1;
// Concurrent traces in this process enable the same provider.
static NEXT: AtomicU64 = AtomicU64::new(1);
// A connect or bind precedes the client's send. Coalesce nearby lookups,
// independently of the longer delay for DNS-Client and process events.
const BATCH: Duration = Duration::from_millis(5);
// Bound the flusher's wait even when the trace has stopped consuming.
const ACK_LIMIT: Duration = Duration::from_millis(50);

struct Registration(u64);

impl Registration {
    /// <https://learn.microsoft.com/windows/win32/api/evntprov/nf-evntprov-eventregister>
    #[expect(unsafe_code, reason = "Register the private ETW marker provider")]
    fn new() -> Option<Self> {
        let mut handle = 0;
        // SAFETY: the GUID and output live through the call. No callback or
        // context is registered. Only a successfully registered handle is owned.
        let status = unsafe { EventRegister(&PROVIDER, None, None, &raw mut handle) };
        if status == 0 {
            Some(Self(handle))
        } else {
            None
        }
    }

    /// <https://learn.microsoft.com/windows/win32/api/evntprov/nf-evntprov-eventwritetransfer>
    #[expect(
        unsafe_code,
        reason = "Write an empty ETW event with a batch activity ID"
    )]
    fn write(&self, activity: GUID) -> bool {
        let event = EVENT_DESCRIPTOR {
            Id: MARKER,
            Level: 4,
            Keyword: 1,
            ..Default::default()
        };
        // SAFETY: self owns the registration. ETW copies the descriptor and
        // activity during this call. No related activity or payload is supplied.
        unsafe {
            EventWriteTransfer(
                self.0,
                &raw const event,
                Some(&raw const activity),
                None,
                None,
            ) == 0
        }
    }
}

impl Drop for Registration {
    /// <https://learn.microsoft.com/windows/win32/api/evntprov/nf-evntprov-eventunregister>
    #[expect(unsafe_code, reason = "Release the ETW marker registration")]
    fn drop(&mut self) {
        // SAFETY: this registration was created by EventRegister, was never
        // transferred, and the last write has returned.
        if unsafe { EventUnregister(self.0) } != 0 {
            AttributionCounters::count(&ATTRIBUTION.tcpip_marker_failures);
        }
    }
}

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
        Provider::by_guid(PROVIDER)
            .level(4)
            .any(1)
            .add_callback(move |event, _| {
                if event.process_id() == std::process::id()
                    && event.event_id() == MARKER
                    && event.version() == 0
                {
                    // A full or disconnected channel can only delay confirmation.
                    reader.acknowledge(event.activity_id());
                }
            })
            .build()
    }
}

impl Writer {
    pub(super) fn start(self, name: &str, owners: Arc<TcpipOwners>) -> Option<SessionFlusher> {
        let session = name.to_owned();
        let registration = Registration::new();
        let mut previous = SessionLosses::default();
        SessionFlusher::register(&TCPIP_EVENTS, BATCH, move || {
            let feed = owners.endpoints.load_full();
            let through = Instant::now();
            let batch = NEXT.fetch_add(1, Ordering::Relaxed);
            self.expected.store(batch, Ordering::Release);
            let activity = GUID::from_u128(u128::from(batch));
            let marked =
                owners.verified() && registration.as_ref().is_some_and(|r| r.write(activity));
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

    #[test]
    fn registration_can_emit_an_empty_marker() {
        let registration = Registration::new().expect("ETW registration");
        assert!(registration.write(GUID::from_u128(42)));
    }
}
