//! Progress markers: events the session is given so that it can say how far it has delivered.
//!
//! A flush delivers what the session logged, and what was logged can be nothing. Silence then
//! looks the same as events still on their way. So before a flush an empty event, a marker, is
//! written into the session, by a provider only this crate writes. The session has one buffer
//! across processors (see `etw_trace_properties`), so a marker received says that everything
//! logged before it was delivered. Only its being received does: `EventWriteTransfer` succeeds
//! when no session records the event
//! (<https://learn.microsoft.com/windows/win32/api/evntprov/nf-evntprov-eventwritetransfer>),
//! and a flush does not say what it delivered.

use super::session::ManifestProvider;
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

/// The provider of the markers.
pub(super) const MARKERS: ManifestProvider = ManifestProvider::new(
    GUID::from_u128(0xbc33_6aee_c447_4d9f_80b0_1742_c62f_9dc0),
    LEVEL,
    KEYWORD,
    &[MARKER],
);

/// The callback of [`MARKERS`], which gives `received` each marker this process wrote: those of
/// its other collectors too, since a provider writes to every session that enabled it.
pub(super) fn provider(mut received: impl FnMut(&EventRecord) + Send + Sync + 'static) -> Provider {
    Provider::by_guid(MARKERS.guid())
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

/// Writes markers, while it lives, into every session that enabled their provider.
#[derive(Debug)]
pub(super) struct MarkerWriter(u64);

impl MarkerWriter {
    /// Registers this process to write the markers. `None` when ETW refuses, and the session
    /// then says no more than its own events do.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/evntprov/nf-evntprov-eventregister>
    #[expect(unsafe_code, reason = "calls EventRegister")]
    pub(super) fn register() -> Option<Self> {
        let provider = MARKERS.guid();
        let mut handle = 0;
        // SAFETY: the GUID and output live through the call. No callback or
        // context is registered. Only a successfully registered handle is owned.
        let status = unsafe { EventRegister(&raw const provider, None, None, &raw mut handle) };
        (status == 0).then_some(Self(handle))
    }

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
        let writer = MarkerWriter::register().expect("ETW registration");
        assert!(writer.write(GUID::from_u128(42)));
    }
}
