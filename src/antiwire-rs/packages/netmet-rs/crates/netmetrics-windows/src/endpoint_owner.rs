//! Windows ownership policy; history and lookup live in the shared core.

use netmetrics_core::LocalEndpoint;
pub(crate) use netmetrics_core::endpoint_owner::{
    EndpointOwnerFeed, current_endpoint_owner_at, publish, withdraw,
};

pub(crate) use netmetrics_core::WINDOWS_SYSTEM_PID as SYSTEM_PID;

pub(crate) fn trusted_owner(endpoint: LocalEndpoint, pid: u32) -> u32 {
    if pid == SYSTEM_PID && endpoint.address.is_loopback() {
        0
    } else {
        pid
    }
}

#[cfg(test)]
pub(crate) mod tests;
