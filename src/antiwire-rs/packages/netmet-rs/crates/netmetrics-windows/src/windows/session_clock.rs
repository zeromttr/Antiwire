//! When the events of an ETW session happened, on the clocks everything else goes by.
//!
//! ETW stamps an event with the performance counter (`ferrisetw` 1.2.0 sets
//! `Wnode.ClientContext` to 1), which nothing sets, and hands it over as a `FILETIME` it
//! converts from one reference, the time the session started: "the QPC time stamps in the
//! trace will continue to reflect time as if no update had occurred"
//! (<https://learn.microsoft.com/windows/win32/etw/wnode-header>, which gives the formula).
//! So those `FILETIME`s are a clock of the session's own. The time service sets the system
//! clock by a second or more on some hosts most days, and each time the two are that much
//! further apart, for as long as the session runs, and by another amount for each session.
//! Compared as they are with process creation times, socket tables or what the application
//! stamps itself, all on the system clock, they name the wrong process, or none.
//!
//! [`SessionClock`] pairs the session's reference with `Instant` as the session starts.
//! `Instant` reads the performance counter too, which is "completely independent of the
//! system time and UTC"
//! (<https://learn.microsoft.com/windows/win32/sysinfo/acquiring-high-resolution-time-stamps>),
//! so the pair holds however the system clock is set. It places each event on `Instant`, and
//! from there on the system clock as it reads now. Every time a session's event gives goes
//! through it: no raw timestamp of a record is compared with anything.

use crate::filetime::{filetime_ticks, filetime_to_unix_ms, unix_filetime};
use netmetrics_core::Timestamp;
use netmetrics_sys::endpoint_owner::ClockSample;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

/// How long one reading of the system clock serves the events decoded after it, in
/// `FILETIME` ticks: 10 ms. A session can deliver hundreds of thousands of events a second,
/// and a time set in between reaches their times this much later.
const SYSTEM_READING: i64 = 100_000;
/// The furthest an event stamped later than it was decoded moves the session's reference, in
/// `FILETIME` ticks: a day, more than the time zone a hardware clock can be off by at boot,
/// when it is set once the network answers.
const MAX_LEAD: i64 = 24 * 60 * 60 * 10_000_000;

/// When an ETW event happened.
#[derive(Clone, Copy, Debug)]
pub(super) struct EventTime {
    /// On the monotonic clock, which orders events.
    pub(super) at: Instant,
    /// When it was decoded, on the same clock.
    pub(super) decoded: Instant,
    /// On the system clock as it read when the event was decoded, as a `FILETIME`, which
    /// socket tables go by.
    pub(super) filetime: i64,
}

impl EventTime {
    /// The event's time as the collector takes it.
    pub(super) fn timestamp(&self) -> Timestamp {
        Timestamp {
            at: self.at,
            unix_ms: u64::try_from(self.filetime)
                .ok()
                .and_then(filetime_to_unix_ms)
                .unwrap_or(0),
        }
    }

    /// An event of `ms` milliseconds before now.
    #[cfg(test)]
    pub(super) fn ago(ms: u64) -> Self {
        let decoded = Instant::now();
        let at = decoded
            .checked_sub(Duration::from_millis(ms))
            .expect("the system has been up for longer");
        Self {
            at,
            decoded,
            filetime: system_filetime_at(at),
        }
    }
}

/// The clock one ETW session stamps its events by. Its events are decoded on one thread, so
/// its values are read and written in turn.
#[derive(Debug)]
pub(super) struct SessionClock {
    /// Before the session started. The times below are counted from it.
    epoch: Instant,
    /// What the session stamps, or would have stamped, an event at `epoch` with.
    session: AtomicI64,
    /// What the system clock, when last read, gave for `epoch`.
    system: AtomicI64,
    /// When it was last read, in `FILETIME` ticks after `epoch`.
    system_read: AtomicI64,
}

impl SessionClock {
    /// The clock of a session that is about to start.
    pub(super) fn starting() -> Self {
        let epoch = Instant::now();
        Self::new(epoch, system_filetime_at(epoch))
    }

    fn new(epoch: Instant, system: i64) -> Self {
        Self {
            epoch,
            session: AtomicI64::new(system),
            system: AtomicI64::new(system),
            system_read: AtomicI64::new(0),
        }
    }

    /// The clock of a session that started `age` ago, before the system clock was set by
    /// `set_by_ms`.
    #[cfg(test)]
    pub(super) fn before_a_step(age: Duration, set_by_ms: i64) -> Self {
        let epoch = Instant::now()
            .checked_sub(age)
            .expect("the system has been up for longer");
        Self::new(epoch, system_filetime_at(epoch) - set_by_ms * 10_000)
    }

    /// Notes that the session has started. Call it before the session's first event is
    /// decoded.
    pub(super) fn started(&self) {
        self.started_with(system_filetime_at(self.epoch));
    }

    /// [`Self::started`], where the system clock gives `system` for `epoch`. The two readings
    /// agree unless the clock was set in between, and then either can be the one the session
    /// took. The one that places its events later is kept: an event placed too late shows, as
    /// it is stamped after it was decoded ([`Self::place`]), and one too early does not.
    fn started_with(&self, system: i64) {
        self.session.fetch_min(system, Ordering::Relaxed);
    }

    /// When the event the session stamped `stamp` happened. Call it as the event is decoded.
    pub(super) fn event_time(&self, stamp: i64) -> EventTime {
        self.event_time_by(stamp, Instant::now(), system_filetime_at)
    }

    /// [`Self::event_time`] of an event decoded at `decoded`, where `system_at` reads the
    /// system clock and says what it gives for an instant.
    fn event_time_by(
        &self,
        stamp: i64,
        decoded: Instant,
        system_at: impl FnOnce(Instant) -> i64,
    ) -> EventTime {
        let now = filetime_ticks(decoded.saturating_duration_since(self.epoch));
        let happened = self.place(stamp, now);
        let system =
            if now.saturating_sub(self.system_read.load(Ordering::Relaxed)) < SYSTEM_READING {
                self.system.load(Ordering::Relaxed)
            } else {
                let system = system_at(self.epoch);
                self.system.store(system, Ordering::Relaxed);
                self.system_read.store(now, Ordering::Relaxed);
                system
            };
        EventTime {
            at: self.epoch + Duration::from_nanos(happened.unsigned_abs().saturating_mul(100)),
            decoded,
            filetime: system.saturating_add(happened),
        }
    }

    /// How long after `epoch` the event stamped `stamp` and decoded at `now` happened: all in
    /// `FILETIME` ticks. No event is decoded before it happens, so one stamped later than now
    /// says the session's reference was taken for earlier than it is, by that much at least,
    /// and it is moved. A stamp further ahead than [`MAX_LEAD`] is no clock's, and moves
    /// nothing. An event is taken for no earlier than the session, and no later than now.
    fn place(&self, stamp: i64, now: i64) -> i64 {
        let mut session = self.session.load(Ordering::Relaxed);
        let lead = stamp.saturating_sub(session).saturating_sub(now);
        if (1..=MAX_LEAD).contains(&lead) {
            session = session.saturating_add(lead);
            self.session.store(session, Ordering::Relaxed);
        }
        stamp.saturating_sub(session).clamp(0, now)
    }
}

/// What the system clock, as it reads now, gives for `at`, as a `FILETIME`.
fn system_filetime_at(at: Instant) -> i64 {
    let since_unix_epoch =
        ClockSample::realtime().map_or(Duration::ZERO, |sample| sample.reading_at(at));
    unix_filetime(since_unix_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::PROCESS_CLOCK_SKEW;

    const TICKS_PER_MS: i64 = 10_000;
    /// What the system clock read when the simulated session started.
    const STARTED: i64 = 134_000_000_000_000_000;

    /// A session that started when the system clock read [`STARTED`], and a system clock
    /// that is set while it runs.
    struct Simulated {
        clock: SessionClock,
        epoch: Instant,
        set_by_ms: i64,
    }

    impl Simulated {
        fn started() -> Self {
            let epoch = Instant::now();
            let clock = SessionClock::new(epoch, STARTED);
            clock.started_with(STARTED);
            Self {
                clock,
                epoch,
                set_by_ms: 0,
            }
        }

        fn at(&self, ms: u64) -> Instant {
            self.epoch + Duration::from_millis(ms)
        }

        /// The time of the event of `happened` ms after the start, decoded at `decoded` ms.
        fn event(&self, happened: i64, decoded: u64) -> EventTime {
            let system = STARTED + self.set_by_ms * TICKS_PER_MS;
            self.clock
                .event_time_by(STARTED + happened * TICKS_PER_MS, self.at(decoded), |_| {
                    system
                })
        }

        /// What the system clock reads `ms` after the start.
        fn system(&self, ms: i64) -> i64 {
            STARTED + (ms + self.set_by_ms) * TICKS_PER_MS
        }
    }

    /// Whatever the system clock is set by, an event keeps the instant it happened at, to
    /// the tick, and is given the time the system clock now has for that instant. The steps
    /// are ones measured on a host whose time service sets the clock daily, and a time zone.
    #[test]
    fn an_event_is_placed_the_same_however_the_system_clock_is_set() {
        let mut simulated = Simulated::started();
        let hour = 60 * 60 * 1_000;
        for (round, set_by_ms) in [0, 390, 1_613, -400, -770, -1_946, 8 * hour, -8 * hour]
            .into_iter()
            .enumerate()
        {
            simulated.set_by_ms = set_by_ms;
            let decoded = 10_000 * (u64::try_from(round).unwrap() + 1);
            let happened = decoded - 700;
            let stamped = i64::try_from(happened).unwrap();
            let time = simulated.event(stamped, decoded);
            assert_eq!(time.at, simulated.at(happened), "{set_by_ms}");
            assert_eq!(time.decoded, simulated.at(decoded), "{set_by_ms}");
            assert_eq!(time.filetime, simulated.system(stamped), "{set_by_ms}");
        }
    }

    /// Two sessions that started on either side of a step stamp one moment with times that
    /// far apart, and both give it the same time.
    #[test]
    fn sessions_started_on_either_side_of_a_step_agree() {
        let mut before = Simulated::started();
        before.set_by_ms = -1_946;
        let old = before.event(50_000, 50_300);
        let restarted = SessionClock::new(before.at(40_000), before.system(40_000));
        let new = restarted.event_time_by(before.system(50_000), before.at(50_300), |_| {
            before.system(40_000)
        });
        assert_eq!((new.at, new.filetime), (old.at, old.filetime));
        let skew = filetime_ticks(PROCESS_CLOCK_SKEW);
        let raw = STARTED + 50_000 * TICKS_PER_MS - before.system(50_000);
        assert!(
            raw > skew,
            "as stamped they were further apart than is allowed for"
        );
    }

    /// A clock set while the session starts leaves it unknown which reading the session took.
    /// Either way its events are placed right: from the first one when it took the reading
    /// that places them later, and otherwise from the first that shows it did not.
    #[test]
    fn a_step_during_the_start_is_resolved_by_the_events() {
        for step in [1_613, -1_946] {
            let (before, after) = (STARTED, STARTED + step * TICKS_PER_MS);
            for taken in [before, after] {
                let epoch = Instant::now();
                let clock = SessionClock::new(epoch, before);
                clock.started_with(after);
                let at = |ms| epoch + Duration::from_millis(ms);
                let event = |happened: u64, decoded| {
                    let stamp = taken + i64::try_from(happened).unwrap() * TICKS_PER_MS;
                    clock.event_time_by(stamp, at(decoded), |_| after).at
                };
                // Decoded as it happened, which is what a reading taken too early cannot be.
                event(5_000, 5_000);
                assert_eq!(event(6_000, 6_900), at(6_000), "{step} {taken}");
            }
        }
    }

    /// No event is taken for later than it was decoded, or for earlier than its session, and
    /// a stamp no clock gives moves no other event.
    #[test]
    fn an_event_happens_while_its_session_runs() {
        let simulated = Simulated::started();
        assert_eq!(simulated.event(-20, 100).at, simulated.at(0));
        assert_eq!(
            simulated
                .clock
                .event_time_by(i64::MAX, simulated.at(200), |_| STARTED)
                .at,
            simulated.at(200)
        );
        assert_eq!(
            simulated
                .clock
                .event_time_by(i64::MIN, simulated.at(200), |_| STARTED)
                .at,
            simulated.at(0)
        );
        assert_eq!(simulated.event(150, 300).at, simulated.at(150));
    }

    /// The system clock is read again only once a reading has served its time.
    #[test]
    fn a_reading_of_the_system_clock_serves_the_events_after_it() {
        let mut simulated = Simulated::started();
        simulated.event(1_000, 1_000);
        simulated.set_by_ms = 500;
        let served = simulated.event(1_005, 1_005);
        assert_eq!(served.filetime, STARTED + 1_005 * TICKS_PER_MS);
        let read_again = simulated.event(1_010, 1_010);
        assert_eq!(read_again.filetime, simulated.system(1_010));
    }

    /// The real clocks, unset: an event stamped by the system clock as it reads now happened
    /// now, by each.
    #[test]
    fn the_real_clocks_agree_while_nothing_sets_them() {
        let clock = SessionClock::starting();
        clock.started();
        std::thread::sleep(Duration::from_millis(20));
        let before = Instant::now();
        let stamp = crate::filetime::filetime_now();
        let after = Instant::now();
        let time = clock.event_time(stamp);
        let slack = Duration::from_millis(2);
        assert!(time.at + slack >= before && time.at <= after + slack);
        assert!(time.filetime.abs_diff(stamp) < 2 * TICKS_PER_MS.unsigned_abs());
        let dated = time.timestamp().unix_ms;
        assert!(dated.abs_diff(netmetrics_core::unix_now_ms()) < 60_000);
    }
}
