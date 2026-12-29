//! Whether a tier's servers accept a query that has an OPT record.
//!
//! A server that does not know EDNS refuses such a query with FORMERR (RFC 6891
//! §7) or NOTIMP. Some drop it instead, or refuse it without repeating the
//! question, which Hickory ignores over UDP as a forgery. Either looks like a
//! server that cannot be reached.
//!
//! What was found is kept for as long as the tier, which is built again when the
//! network or the settings change.

use std::time::{Duration, Instant};

use hickory_proto::op::ResponseCode;
use parking_lot::Mutex;

use antiwire_tuning::DNS_EDNS_RETRY;

use crate::upstream::UpstreamError;

/// How to send a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Plan {
    /// With EDNS, which the server has answered before.
    With,
    /// With EDNS, to find out whether the server answers.
    Try,
    Without,
}

#[derive(Default)]
pub(super) struct EdnsSupport {
    state: Mutex<State>,
}

#[derive(Default)]
enum State {
    #[default]
    Unknown,
    Accepted,
    /// The server answers only without EDNS. One query tries EDNS again at
    /// `retry_at`, and the next one `wait` after it.
    Rejected {
        retry_at: Instant,
        wait: Duration,
    },
}

impl EdnsSupport {
    /// How to send a query at `now`.
    pub(super) fn plan(&self, now: Instant) -> Plan {
        match &mut *self.state.lock() {
            State::Unknown => Plan::Try,
            State::Accepted => Plan::With,
            State::Rejected { retry_at, .. } if now < *retry_at => Plan::Without,
            State::Rejected { retry_at, wait } => {
                *wait = DNS_EDNS_RETRY.after(*wait);
                *retry_at = now + *wait;
                Plan::Try
            }
        }
    }

    /// The server answered a query that had EDNS.
    pub(super) fn accepted(&self) {
        *self.state.lock() = State::Accepted;
    }

    /// The server answered a query only once it was sent again without EDNS:
    /// it had `refused` the first one, or not answered it. True when this is
    /// news.
    pub(super) fn rejected(&self, refused: bool, now: Instant) -> bool {
        let mut state = self.state.lock();
        let news = match *state {
            State::Unknown => true,
            // It has answered others, so this one was only lost or slow.
            State::Accepted => refused,
            State::Rejected { .. } => false,
        };
        if news {
            let wait = DNS_EDNS_RETRY.base;
            *state = State::Rejected {
                retry_at: now + wait,
                wait,
            };
        }
        news
    }
}

/// Whether `error` is how a server refuses EDNS. It may also refuse the query
/// itself, which it then does without EDNS too.
pub(super) fn may_refuse_edns(error: &UpstreamError) -> bool {
    matches!(
        error,
        UpstreamError::Answered(failure)
            if matches!(failure.code, ResponseCode::FormErr | ResponseCode::NotImp)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_query_at_a_time_tries_edns_again_and_ever_less_often() {
        let edns = EdnsSupport::default();
        let mut now = Instant::now();
        assert_eq!(edns.plan(now), Plan::Try);
        assert!(edns.rejected(true, now));

        let mut wait = DNS_EDNS_RETRY.base;
        for _ in 0..20 {
            assert_eq!(edns.plan(now), Plan::Without);
            now += wait;
            assert_eq!(edns.plan(now), Plan::Try, "after {wait:?}");
            assert!(!edns.rejected(false, now), "already known");
            wait = DNS_EDNS_RETRY.after(wait);
        }
        assert_eq!(wait, DNS_EDNS_RETRY.cap);

        now += wait;
        assert_eq!(edns.plan(now), Plan::Try);
        edns.accepted();
        assert_eq!(edns.plan(now), Plan::With);
    }

    #[test]
    fn a_server_that_has_answered_edns_loses_it_only_by_refusing() {
        let edns = EdnsSupport::default();
        let now = Instant::now();
        edns.accepted();
        assert!(!edns.rejected(false, now));
        assert_eq!(edns.plan(now), Plan::With);
        assert!(edns.rejected(true, now));
        assert_eq!(edns.plan(now), Plan::Without);
    }
}
