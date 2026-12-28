//! Progress markers: events a session is given so that it can say how far it has delivered.
//!
//! A flush delivers what a session logged, and a session whose provider logged nothing has
//! nothing to deliver. Its silence then looks the same as events still on their way. So
//! before a flush an empty event, a marker, is written into the session, by a provider only
//! this crate writes. The sessions share one buffer across processors (see
//! `etw_trace_properties`), so a marker received says that everything logged before it was
//! delivered. Only its being received does: `EventWriteTransfer` succeeds when no session
//! records the event
//! (<https://learn.microsoft.com/windows/win32/api/evntprov/nf-evntprov-eventwritetransfer>),
//! and a flush does not say what it delivered.

use ferrisetw::EventRecord;
use ferrisetw::provider::Provider;
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_DESCRIPTOR, EventRegister, EventUnregister, EventWriteTransfer,
};
use windows::core::GUID;

/// The event ID of a marker.
const MARKER: u16 = 1;
/// Informational, the level markers are written and enabled at.
const LEVEL: u8 = 4;
/// The one keyword markers have.
const KEYWORD: u64 = 1;

/// The provider of one kind of session's markers. Each kind has its own: Windows lets eight
/// sessions enable one provider
/// (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-enabletraceex2>),
/// so two kinds sharing one would halve how many collectors can run at once.
#[derive(Clone, Copy, Debug)]
pub(super) struct Markers(GUID);

/// The markers of the TCPIP sessions.
pub(super) const TCPIP_MARKERS: Markers =
    Markers(GUID::from_u128(0xbc33_6aee_c447_4d9f_80b0_1742_c62f_9dc0));
/// The markers of the process sessions.
pub(super) const PROCESS_MARKERS: Markers =
    Markers(GUID::from_u128(0x6ded_56c1_ac5d_4dd4_aaf8_73c4_4770_1f1d));

impl Markers {
    /// The provider to enable in a session, which gives `received` each marker this process
    /// wrote: those of its other sessions of the kind too, since a provider writes to every
    /// session that enabled it.
    pub(super) fn provider(
        self,
        mut received: impl FnMut(&EventRecord) + Send + Sync + 'static,
    ) -> Provider {
        Provider::by_guid(self.0)
            .level(LEVEL)
            .any(KEYWORD)
            .add_callback(move |record: &EventRecord, _| {
                if record.process_id() == std::process::id()
                    && record.event_id() == MARKER
                    && record.version() == 0
                {
                    received(record);
                }
            })
            .build()
    }

    /// Registers this process to write the markers. `None` when ETW refuses, and the
    /// sessions then say no more than their own events do.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/evntprov/nf-evntprov-eventregister>
    #[expect(unsafe_code, reason = "calls EventRegister")]
    pub(super) fn writer(self) -> Option<MarkerWriter> {
        let mut handle = 0;
        // SAFETY: the GUID and output live through the call. No callback or
        // context is registered. Only a successfully registered handle is owned.
        let status = unsafe { EventRegister(&raw const self.0, None, None, &raw mut handle) };
        (status == 0).then_some(MarkerWriter(handle))
    }
}

/// Writes markers, while it lives, into every session that enabled their provider.
#[derive(Debug)]
pub(super) struct MarkerWriter(u64);

impl MarkerWriter {
    /// Writes a marker that carries `activity`, and returns whether ETW took it.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/evntprov/nf-evntprov-eventwritetransfer>
    #[expect(unsafe_code, reason = "calls EventWriteTransfer")]
    pub(super) fn write(&self, activity: GUID) -> bool {
        let event = EVENT_DESCRIPTOR {
            Id: MARKER,
            Level: LEVEL,
            Keyword: KEYWORD,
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

impl Drop for MarkerWriter {
    /// <https://learn.microsoft.com/windows/win32/api/evntprov/nf-evntprov-eventunregister>
    #[expect(unsafe_code, reason = "calls EventUnregister")]
    fn drop(&mut self) {
        // SAFETY: this registration was created by EventRegister, was never
        // transferred, and the last write has returned.
        let status = unsafe { EventUnregister(self.0) };
        debug_assert_eq!(status, 0, "a registration of its own is released once");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registered_writer_can_write_an_empty_marker() {
        for markers in [TCPIP_MARKERS, PROCESS_MARKERS] {
            let writer = markers.writer().expect("ETW registration");
            assert!(writer.write(GUID::from_u128(42)));
        }
    }
}
