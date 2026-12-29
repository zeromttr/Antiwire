//! Process lifecycle for the Antiwire daemon.
//!
//! [`AntiwireRuntime`] starts DNS redirection, firewall rules, flow collection,
//! and background schedulers. Stop cancels everything at once, then reverts
//! host DNS and firewall state (under a hard revert budget) while the workers
//! drain beside it. The runtime is single-use: it cannot be started again
//! after stop or a failed start.

mod application_recorder;
mod context;
mod host_revert;
mod rule_retarget;
mod runtime;
mod worker;

pub use host_revert::{
    OrphanedPending, OrphanedRevert, PendingDns, restore_adapter_dns, restore_stopped_dns,
    retry_orphaned_host_state, revert_orphaned_host_state,
};
pub use runtime::AntiwireRuntime;
