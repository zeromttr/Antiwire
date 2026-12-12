//! Offline tests for Linux backend preference validation.

use firew_core::ErrorKind;
use firew_sys::BackendPreference;

#[test]
fn invalid_preference_for_linux_returns_error() {
    for foreign in [
        BackendPreference::InetFw,
        BackendPreference::Wfp,
        BackendPreference::Pf,
    ] {
        let err = firew_linux::detect::select_backend(foreign)
            .expect_err("foreign backend preference")
            .kind();
        assert_eq!(err, ErrorKind::BackendUnavailable);
    }
}
