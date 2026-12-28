//! Closed connections whose name may still change, and the row updates that
//! follow.
//!
//! No log is written for a connection after the one that closes it, so a name
//! judged afterwards reaches the row from here, through the
//! [`HistoryWriter`](crate::HistoryWriter). Two things can change it.
//!
//! A hint recorded before the connection opened can arrive after it closed.
//! Until every such hint has had time to arrive the name is provisional, and
//! what a lookup then finds replaces it (see [`Naming`]).
//!
//! After that, a name that is not confirmed waits a while longer for a hint
//! that confirms it. ETW DNS events reach the processor in batches about a
//! second apart, so a short connection often closes first.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use antiwire_events::TrafficEvent;
use antiwire_policy::AppIdentity;
use antiwire_store::{DomainEvidence, NewConnectionLog, RemoteName};
use netmetrics_core::canonicalize_ip;

use super::hint_scopes::Opening;
use super::hint_scopes::executable_key;
use super::{FlowProcessor, Naming, NewlyNamed};

/// How long a closed connection whose name is not final is held.
const LATE_NAME_WINDOW: Duration = Duration::from_secs(10);

/// Bound on the closed connections held, however many addresses they went to.
pub(super) const CLOSED_NAMES_CAP: usize = 4_096;

impl FlowProcessor {
    /// Holds a closed connection whose name could still change, so that what
    /// arrives for `remote` afterwards still reaches its row. `naming` is what
    /// the lookup made as it closed said of the name in `log`, or `None` when
    /// the name was final already. `app` is the connection's
    /// application, for the record republished when the name changes.
    pub(crate) fn await_final_name(
        &self,
        pid: u32,
        remote: IpAddr,
        app: &AppIdentity,
        opening: Opening,
        naming: Option<Naming>,
        log: &NewConnectionLog,
    ) {
        let now = Instant::now();
        let Some(naming) = naming.filter(|naming| naming.open_at(now)) else {
            return;
        };
        // Without a process no hint is the connection's own.
        if pid == 0 {
            return;
        }
        let mut closed = self.closed_names.lock();
        if !closed.has_room(now) {
            drop(closed);
            self.domain_stats.record_closed_name_shed();
            return;
        }
        closed.hold(
            canonicalize_ip(remote),
            ClosedName {
                pid,
                executable: app.executable().map_or(0, executable_key),
                opening,
                id: log.id,
                written: log.dst_domain.clone(),
                naming,
                deadline: now + LATE_NAME_WINDOW,
                record: super::traffic_event_from_log(app, log),
            },
        );
    }

    /// Judges again the closed connections to the addresses in `named`, and
    /// has the names that changed written. Called on the flush tick with the
    /// addresses evidence arrived for since the last one.
    ///
    /// Each row that takes a name is published again with it. Subscribers
    /// last saw the row as it closed, and on a quiet machine no other event
    /// would prompt them to read it again.
    pub(crate) fn settle_closed_names(&self, named: &NewlyNamed) {
        let now = Instant::now();
        let due = self.closed_names.lock().take_due(named, now);
        // The lookups read the hints and the store, so the held connections
        // are judged with nothing locked.
        for (remote, arrived, rows) in due {
            let still_open: Vec<ClosedName> = rows
                .into_iter()
                .filter_map(|row| self.judge_closed(remote, row, arrived))
                .filter(|row| row.awaited_at(now))
                .collect();
            self.closed_names.lock().put_back(remote, still_open);
        }
    }

    /// Looks up the closed connection `row`, to `remote`, again for evidence
    /// that arrived at `arrived`. A name that differs from the one written
    /// takes its place. Returns the row unless its name was already
    /// past changing when the evidence arrived.
    fn judge_closed(
        &self,
        remote: IpAddr,
        mut row: ClosedName,
        arrived: Instant,
    ) -> Option<ClosedName> {
        if !row.naming.open_at(arrived) {
            return None;
        }
        let replaces = row.naming.provisional_at(arrived);
        let judged = self.name_connection(row.pid, row.executable, &remote, row.opening);
        let confirmed = judged.domain.evidence() == DomainEvidence::Confirmed;
        // Evidence from after a connection closed says little about it, so
        // once the name is complete only a confirmation changes it.
        if replaces || confirmed {
            let chosen = judged.over(&row.written, replaces);
            if chosen != row.written {
                self.domain_stats.record_late_upgrade();
                let record = TrafficEvent {
                    dst_domain: chosen.as_str().to_owned(),
                    dst_domain_inferred: chosen.is_inferred(),
                    ..row.record.clone()
                };
                let traffic_hub = self.traffic_hub.clone();
                self.history.rename(
                    row.id,
                    chosen.clone(),
                    Box::new(move || traffic_hub.publish(record)),
                );
                row.written = chosen;
            }
        }
        row.naming = judged.naming;
        Some(row)
    }
}

/// A closed connection whose name could still change.
#[derive(Debug)]
struct ClosedName {
    /// The connection's process.
    pid: u32,
    /// [`executable_key`] of the connection's application.
    executable: u64,
    /// When the connection opened, which is when its name is judged.
    opening: Opening,
    /// The connection's row ([`NewConnectionLog::id`]).
    id: i64,
    /// The name its row was last given.
    written: RemoteName,
    /// What the last lookup said of that name.
    naming: Naming,
    deadline: Instant,
    /// The connection's record as published when it closed.
    record: TrafficEvent,
}

impl ClosedName {
    /// Whether the connection is still worth holding at `now`: it has not been
    /// held for as long as any is, and evidence arriving from now on could
    /// change its name.
    fn awaited_at(&self, now: Instant) -> bool {
        self.deadline > now && self.naming.open_at(now)
    }
}

/// Closed connections whose name could still change, by canonical remote
/// address.
///
/// The bound is on connections, not addresses: any number of connections can
/// close to one address, and each is held with a copy of its record.
#[derive(Debug, Default)]
pub(super) struct ClosedNames {
    by_address: HashMap<IpAddr, Vec<ClosedName>>,
    /// Connections held, across every address.
    rows: usize,
}

impl ClosedNames {
    /// Whether one more connection can be held, after dropping those whose
    /// wait is over if that is what it takes.
    fn has_room(&mut self, now: Instant) -> bool {
        if self.rows >= CLOSED_NAMES_CAP {
            self.expire(now);
        }
        self.rows < CLOSED_NAMES_CAP
    }

    /// Holds `row`, a connection to `remote`. Ask [`Self::has_room`] first.
    fn hold(&mut self, remote: IpAddr, row: ClosedName) {
        self.by_address.entry(remote).or_default().push(row);
        self.rows += 1;
    }

    /// Takes the connections to every address in `named`, oldest first, with
    /// when the evidence for the address arrived, and drops those left whose
    /// wait is over at `now`.
    ///
    /// The named ones are taken first, whether or not their wait is over.
    /// Evidence is asked about a flush tick after it arrived, or later, and
    /// what arrived while a name could still change counts though that time
    /// has since run out.
    fn take_due(
        &mut self,
        named: &NewlyNamed,
        now: Instant,
    ) -> Vec<(IpAddr, Instant, Vec<ClosedName>)> {
        let addresses: Vec<(IpAddr, Instant)> = if named.is_empty() {
            Vec::new()
        } else {
            self.by_address
                .keys()
                .filter_map(|address| Some((*address, named.arrived_at(*address)?)))
                .collect()
        };
        let due = addresses
            .into_iter()
            .filter_map(|(address, arrived)| {
                let rows = self.by_address.remove(&address)?;
                Some((address, arrived, rows))
            })
            .collect();
        self.expire(now);
        due
    }

    /// Returns connections [`Self::take_due`] gave out that are still held.
    fn put_back(&mut self, remote: IpAddr, rows: Vec<ClosedName>) {
        if rows.is_empty() {
            return;
        }
        self.rows += rows.len();
        let held = self.by_address.entry(remote).or_default();
        // Any held since the take are newer.
        let newer = std::mem::replace(held, rows);
        held.extend(newer);
    }

    /// Drops the connections whose wait is over: held for as long as any is,
    /// or with a name nothing arriving now could change.
    fn expire(&mut self, now: Instant) {
        let mut rows = 0;
        self.by_address.retain(|_, held| {
            held.retain(|row| row.awaited_at(now));
            rows += held.len();
            !held.is_empty()
        });
        self.rows = rows;
    }

    /// Connections held, across every address.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A connection that closed at `closed_at`, whose name is final from
    /// `complete_at`.
    fn confirmed_until(complete_at: Instant, closed_at: Instant) -> ClosedName {
        ClosedName {
            pid: 1234,
            executable: 0,
            opening: Opening::at(Instant::now()),
            id: 7,
            written: RemoteName::confirmed("earlier.example"),
            naming: Naming {
                complete_at,
                lasting: true,
            },
            deadline: closed_at + LATE_NAME_WINDOW,
            record: TrafficEvent::default(),
        }
    }

    /// The regression this guards: connections whose wait was over were
    /// dropped before the evidence was looked at. Evidence is asked about on
    /// the flush after it arrived, so a hint that came just inside a name's
    /// time and was asked about just outside it never reached the row.
    #[test]
    fn a_connection_named_in_time_is_taken_though_its_wait_has_since_ended() {
        let named_address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let quiet_address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let closed_at = Instant::now();
        let after = |ms| closed_at + Duration::from_millis(ms);
        let mut closed = ClosedNames::default();
        closed.hold(named_address, confirmed_until(after(1_000), closed_at));
        closed.hold(quiet_address, confirmed_until(after(1_000), closed_at));
        let mut named = NewlyNamed::default();
        named.note(named_address, after(900));

        let due = closed.take_due(&named, after(1_100));
        assert_eq!(due.len(), 1);
        let (address, arrived, rows) = &due[0];
        assert_eq!(
            (*address, *arrived, rows.len()),
            (named_address, after(900), 1)
        );
        assert_eq!(
            closed.len(),
            0,
            "the connection nothing arrived for is no longer waited on"
        );
    }
}
