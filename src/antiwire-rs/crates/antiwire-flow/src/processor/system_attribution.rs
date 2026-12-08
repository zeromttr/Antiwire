//! Folding OS-originated flows into the `System` application, and the
//! impersonation alerts raised when another program uses a system service's
//! wire shape.

use antiwire_events::{Alert, AlertKind, Severity};
use antiwire_tuning::SYSTEM_ATTRIBUTION_ENABLED;
use netmetrics_core::{FlowKey, FlowMeta};

use super::{FlowProcessor, ReportedOwner};
use crate::app_resolver::ResolvedApplication;
use crate::sanitize;
use crate::system_services::{
    self, AttributionOutcome, FoldEvidence, Impersonation, OwnerEvidence, SystemAttributionStats,
    SystemService,
};

/// Maximum executable-path characters kept in an impersonation alert. The
/// service, address, and explanatory tail are the security-critical content
/// and must survive the message cap even for maximal paths.
const MAX_ALERT_PATH_CHARS: usize = 512;

/// Upper bound on the fixed (non-path, non-name) characters of an
/// impersonation alert: template text plus the longest service label plus a
/// bracketed IPv6 endpoint.
const MAX_ALERT_FIXED_CHARS: usize = 202;

const _: () = assert!(
    MAX_ALERT_PATH_CHARS + sanitize::MAX_NAME_CHARS + MAX_ALERT_FIXED_CHARS
        <= sanitize::MAX_MESSAGE_CHARS
);

impl FlowProcessor {
    /// System-service attribution totals since this processor was built.
    #[must_use]
    pub fn system_attribution_stats(&self) -> SystemAttributionStats {
        self.system_attributor.stats()
    }

    /// Resolves an application and its process creation time, folding recognized
    /// OS-originated traffic into the canonical `System` identity first.
    ///
    /// Ownerless system-service signatures are matched by flow key alone. A named,
    /// non-allowlisted owner is never replaced; at most an impersonation signal is
    /// raised. The daemon's own PID is always resolved normally.
    pub(crate) fn resolve_flow_app(&self, key: &FlowKey, meta: &FlowMeta) -> ResolvedApplication {
        self.resolve_flow_app_identity_inner(
            SYSTEM_ATTRIBUTION_ENABLED,
            system_services::current(),
            key,
            meta,
        )
    }

    /// Shared implementation so tests can exercise both the enabled and the
    /// audit-only mode, and any OS profile, without rebuilding.
    pub(super) fn resolve_flow_app_identity_inner(
        &self,
        enabled: bool,
        profile: &system_services::SystemProfile,
        key: &FlowKey,
        meta: &FlowMeta,
    ) -> ResolvedApplication {
        if profile.match_signature(key).is_none() {
            return self.resolve_app(meta);
        }
        let note = |outcome| self.system_attributor.note(outcome);
        note(AttributionOutcome::Matched);
        if !enabled {
            // Audit mode: count the match, change nothing.
            note(AttributionOutcome::NoRule);
            return self.resolve_app(meta);
        }
        if !system_services::has_owner_evidence(meta) {
            // Ownerless fast path: no resolution work at all. A socket cookie
            // without a PID is preserved on the flow for session splitting but
            // cannot attribute: the collector only attaches cookies alongside a
            // resolved owner.
            return if let system_services::SystemVerdict::FoldSystem { .. } =
                profile.classify(key, OwnerEvidence::None)
            {
                note(AttributionOutcome::FoldedOwnerless);
                self.app_resolver.resolved_system_identity(0)
            } else {
                note(AttributionOutcome::NoRule);
                self.resolve_app(meta)
            };
        }
        if ReportedOwner::of(&meta.owner).pid == std::process::id() {
            // The daemon's own sockets keep daemon attribution, always.
            note(AttributionOutcome::NoRule);
            return self.resolve_app(meta);
        }
        // Classify before the application row is made: a verified fold must not
        // mint the service's row (or its NEW_APP alert) on the way to `System`.
        let identity = self.app_resolver.processes().identity_of(&meta.owner);
        let verdict = profile.classify(
            key,
            OwnerEvidence::from_identity(&identity.path, &identity.name),
        );
        if matches!(
            verdict,
            system_services::SystemVerdict::FoldSystem {
                evidence: FoldEvidence::VerifiedService,
                ..
            }
        ) {
            note(AttributionOutcome::FoldedVerified);
            return self
                .app_resolver
                .resolved_system_identity(identity.start_ts);
        }
        let resolved = self.app_resolver.application_for(identity);
        if system_services::is_system_identity(&resolved.app_path, &resolved.app_name) {
            // Already the System identity (e.g. PID 4): nothing to fold and no
            // rule to apply. Counted as matched above, nothing further.
            note(AttributionOutcome::NoRule);
            return resolved;
        }
        match verdict {
            system_services::SystemVerdict::KeepOwner {
                service,
                impersonation: Impersonation::Alert,
            } => {
                if self.maybe_publish_impersonation(service, &resolved, key) {
                    note(AttributionOutcome::ImpersonationAlert);
                }
            }
            system_services::SystemVerdict::KeepOwner {
                impersonation: Impersonation::Watch,
                ..
            } => note(AttributionOutcome::ImpersonationWatch),
            _ => note(AttributionOutcome::NoRule),
        }
        resolved
    }

    #[cfg(test)]
    pub(super) fn resolve_flow_app_inner(
        &self,
        enabled: bool,
        profile: &system_services::SystemProfile,
        key: &FlowKey,
        meta: &FlowMeta,
    ) -> (i32, String, String) {
        self.resolve_flow_app_identity_inner(enabled, profile, key, meta)
            .into_parts()
    }

    /// Publishes one impersonation alert per application and service, returning
    /// whether this call actually published. The record keeps its real
    /// attribution; the alert only makes the misuse visible.
    fn maybe_publish_impersonation(
        &self,
        service: SystemService,
        resolved: &ResolvedApplication,
        key: &FlowKey,
    ) -> bool {
        let app_path = &resolved.app_path;
        let app_name = &resolved.app_name;
        if !self
            .system_attributor
            .claim_impersonation_alert(app_path, app_name, service)
        {
            return false;
        }
        // Trim the path aggressively: the service, address, and explanatory tail
        // are the security-critical content and must survive the message cap.
        let app_name = sanitize::trimmed(app_name, sanitize::MAX_NAME_CHARS);
        let app_path = sanitize::trimmed(app_path, MAX_ALERT_PATH_CHARS);
        // `SocketAddr` brackets an IPv6 address: `[::1]:53`.
        let endpoint = std::net::SocketAddr::new(key.local_addr, key.local_port);
        let message = format!(
            "Program '{app_name}' at '{app_path}' is acting as {service} on {endpoint}. Only operating-system services are expected in this role; the connection keeps its real attribution.",
            service = service.label(),
        );
        self.alerts.publish(Alert::new(
            AlertKind::SystemServiceImpersonation,
            Severity::High,
            "Possible System Service Impersonation",
            message,
        ));
        tracing::warn!(
            service = service.label(),
            app_name = %app_name,
            app_path = %app_path,
            local_addr = %key.local_addr,
            local_port = key.local_port,
            "possible system service impersonation"
        );
        true
    }
}
