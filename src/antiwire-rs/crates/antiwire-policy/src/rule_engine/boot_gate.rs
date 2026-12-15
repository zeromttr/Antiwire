use std::sync::Arc;

use ahash::AHashSet;

/// Fail-closed gate while hosts blocklists are enabled but not yet loaded/synced.
///
/// Changed only through `&mut RuleEngine`, so an arm and a clear are ordered by the
/// engine's lock and a later clear can never be overwritten by an earlier arm.
pub(super) struct BlocklistBootGate {
    state: Arc<BlocklistBootGateSnapshot>,
}

pub(super) struct BlocklistBootGateSnapshot {
    pub(super) active: bool,
    pub(super) allow_hosts: AHashSet<String>,
}

impl BlocklistBootGate {
    pub(super) fn new() -> Self {
        Self {
            state: Arc::new(BlocklistBootGateSnapshot::open()),
        }
    }

    pub(super) fn arm(&mut self, hosts: AHashSet<String>) {
        self.state = Arc::new(BlocklistBootGateSnapshot {
            active: true,
            allow_hosts: hosts,
        });
    }

    pub(super) fn clear(&mut self) {
        self.state = Arc::new(BlocklistBootGateSnapshot::open());
    }

    pub(super) fn is_active(&self) -> bool {
        self.state.active
    }

    pub(super) fn blocks_normalized(&self, domain: &str) -> bool {
        self.state.blocks_normalized(domain)
    }

    /// The current state, for a published DNS view to keep.
    pub(super) fn snapshot(&self) -> Arc<BlocklistBootGateSnapshot> {
        Arc::clone(&self.state)
    }
}

impl BlocklistBootGateSnapshot {
    pub(super) fn open() -> Self {
        Self {
            active: false,
            allow_hosts: AHashSet::new(),
        }
    }

    pub(super) fn blocks_normalized(&self, domain: &str) -> bool {
        self.active && !self.allow_hosts.contains(domain)
    }
}
