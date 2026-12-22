use crate::expiring_map::ExpiringMap;
use crate::{ByteDelta, FlowKey};
use std::time::{Duration, Instant};

/// Per-flow byte accumulator with timer and size-based flushing.
///
/// Deadlines use elapsed monotonic time. Event timestamps stay on the public
/// [`ByteDelta`] path and are never used to schedule flushes.
#[derive(Debug)]
pub struct IngressCoalescer {
    /// Each flow's bytes, due when the first of them has waited one interval. Nothing is
    /// ever evicted: a flow's bytes leave when they are due or when the flow goes.
    pending: ExpiringMap<FlowKey, ByteDelta>,
    interval: Duration,
    byte_threshold: u64,
}

impl IngressCoalescer {
    /// Creates a coalescer. A threshold of zero disables size-based flushes.
    ///
    /// # Panics
    ///
    /// Panics when `interval_ms` is zero.
    pub fn new(interval_ms: u64, byte_threshold: u64) -> Self {
        assert!(interval_ms > 0, "coalescing interval must be non-zero");
        Self {
            pending: ExpiringMap::new(usize::MAX),
            interval: Duration::from_millis(interval_ms),
            byte_threshold,
        }
    }

    /// Adds a delta and returns it immediately when the byte threshold is reached.
    pub fn push(
        &mut self,
        key: FlowKey,
        delta: ByteDelta,
        now: Instant,
    ) -> Option<(FlowKey, ByteDelta)> {
        if delta.is_zero() {
            return None;
        }
        let total = if let Some(pending) = self.pending.get_mut(&key) {
            pending.saturating_add_assign(delta);
            pending.total()
        } else {
            let deadline = now.checked_add(self.interval).unwrap_or(now);
            self.pending.insert(key, delta, deadline);
            delta.total()
        };
        if self.byte_threshold > 0 && total >= self.byte_threshold {
            return self.take(&key).map(|bytes| (key, bytes));
        }
        None
    }

    /// Removes a flow's pending delta.
    pub fn take(&mut self, key: &FlowKey) -> Option<ByteDelta> {
        self.pending.remove(key)
    }

    /// Flushes all deltas whose monotonic deadline has been reached, in key order.
    pub fn drain_due(&mut self, now: Instant) -> Vec<(FlowKey, ByteDelta)> {
        Self::in_key_order(self.pending.pop_expired(now))
    }

    /// Flushes every pending delta in deterministic key order.
    pub fn drain_all(&mut self) -> Vec<(FlowKey, ByteDelta)> {
        Self::in_key_order(self.pending.drain())
    }

    fn in_key_order(
        deltas: impl Iterator<Item = (FlowKey, ByteDelta)>,
    ) -> Vec<(FlowKey, ByteDelta)> {
        let mut deltas: Vec<_> = deltas.collect();
        deltas.sort_unstable_by_key(|(key, _)| *key);
        deltas
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Protocol;
    use std::net::{IpAddr, Ipv4Addr};

    fn key(port: u16) -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: port,
            remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4)),
            remote_port: 443,
            sharer: 0,
        }
    }

    #[test]
    fn coalesces_exact_totals_until_timer() {
        let mut coalescer = IngressCoalescer::new(250, 10_000);
        let start = Instant::now();
        assert!(
            coalescer
                .push(
                    key(1),
                    ByteDelta {
                        sent: 2,
                        received: 3,
                    },
                    start,
                )
                .is_none()
        );
        coalescer.push(
            key(1),
            ByteDelta {
                sent: 5,
                received: 7,
            },
            start + Duration::from_millis(100),
        );
        assert!(
            coalescer
                .drain_due(start + Duration::from_millis(249))
                .is_empty()
        );
        assert_eq!(
            coalescer.drain_due(start + Duration::from_millis(250)),
            vec![(
                key(1),
                ByteDelta {
                    sent: 7,
                    received: 10
                }
            )]
        );
    }

    #[test]
    fn threshold_flushes_without_losing_bytes() {
        let mut coalescer = IngressCoalescer::new(250, 10);
        let start = Instant::now();
        coalescer.push(
            key(1),
            ByteDelta {
                sent: 4,
                received: 0,
            },
            start,
        );
        let flushed = coalescer
            .push(
                key(1),
                ByteDelta {
                    sent: 3,
                    received: 3,
                },
                start + Duration::from_millis(1),
            )
            .expect("threshold flush");
        assert_eq!(flushed.1.total(), 10);
        assert!(coalescer.pending.is_empty());
    }

    #[test]
    fn drains_come_in_key_order_whatever_order_the_deltas_were_due_in() {
        let mut coalescer = IngressCoalescer::new(100, 0);
        let start = Instant::now();
        let delta = ByteDelta {
            sent: 1,
            received: 0,
        };
        for (port, offset) in [(3, 0), (2, 10), (1, 20)] {
            coalescer.push(key(port), delta, start + Duration::from_millis(offset));
        }
        assert_eq!(
            coalescer.drain_due(start + Duration::from_millis(110)),
            vec![(key(2), delta), (key(3), delta)]
        );
        coalescer.push(key(4), delta, start + Duration::from_millis(110));
        assert_eq!(
            coalescer.drain_all(),
            vec![(key(1), delta), (key(4), delta)]
        );
        assert_eq!(coalescer.drain_all(), vec![]);
        assert_eq!(coalescer.drain_due(start + Duration::from_secs(1)), vec![]);
    }

    #[test]
    fn a_delta_of_no_bytes_is_not_kept() {
        let mut coalescer = IngressCoalescer::new(100, 1);
        assert!(
            coalescer
                .push(key(1), ByteDelta::default(), Instant::now())
                .is_none()
        );
        assert_eq!(coalescer.drain_all(), vec![]);
    }

    #[test]
    fn bytes_pushed_after_a_take_wait_a_whole_interval_of_their_own() {
        let mut coalescer = IngressCoalescer::new(100, 0);
        let start = Instant::now();
        coalescer.push(
            key(1),
            ByteDelta {
                sent: 10,
                received: 0,
            },
            start,
        );
        assert!(coalescer.take(&key(1)).is_some());
        coalescer.push(
            key(1),
            ByteDelta {
                sent: 1,
                received: 0,
            },
            start + Duration::from_millis(40),
        );
        assert!(
            coalescer
                .drain_due(start + Duration::from_millis(100))
                .is_empty()
        );
        assert_eq!(
            coalescer
                .drain_due(start + Duration::from_millis(140))
                .len(),
            1
        );
    }
}
