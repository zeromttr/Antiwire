use crate::collector::{BackendFactory, Collector};
use netmetrics_core::MetricsError;

/// What one collector is built with.
///
/// Only [`CollectorBuilder`]'s setters and this crate's tests change a field; the bounds
/// nothing sets are constants beside the code that uses them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CollectorConfig {
    /// ETW session name or eBPF pin namespace.
    pub session_name: String,
    /// Ignore flows that stay on this host: either endpoint is loopback, or both are the
    /// same address. See [`netmetrics_core::FlowKey::stays_on_host`].
    pub ignore_loopback: bool,
    /// Retain exited process identity for deferred attribution.
    pub process_grace_ms: u64,
    /// Enable the platform DNS side channel.
    pub dns_hints: bool,
    /// Maximum delay before pending byte deltas are published.
    pub coalesce_interval_ms: u64,
    /// Native fallback polling interval.
    pub poll_interval_ms: u64,
    /// Delay before restarting a failed native session.
    pub watchdog_backoff_ms: u64,
    /// Cadence for process maintenance and drop reporting.
    pub maintenance_interval_ms: u64,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            session_name: "netmetrics".to_owned(),
            ignore_loopback: true,
            // Antiwire overrides this with antiwire-tuning `PROCESS_STOP_RETENTION_MS`.
            process_grace_ms: 120_000,
            dns_hints: true,
            coalesce_interval_ms: 250,
            poll_interval_ms: 1_000,
            watchdog_backoff_ms: 500,
            maintenance_interval_ms: 250,
        }
    }
}

impl CollectorConfig {
    pub(crate) fn validate(&self) -> Result<(), MetricsError> {
        if self.session_name.trim().is_empty() {
            return Err(MetricsError::InvalidConfig(
                "session_name must not be empty".to_owned(),
            ));
        }
        if self.session_name.encode_utf16().count() > 240 {
            return Err(MetricsError::InvalidConfig(
                "session_name must be at most 240 UTF-16 code units".to_owned(),
            ));
        }
        #[cfg(windows)]
        validate_windows_session_name(&self.session_name, self.dns_hints)?;
        for (name, value) in [
            ("coalesce_interval_ms", self.coalesce_interval_ms),
            ("poll_interval_ms", self.poll_interval_ms),
        ] {
            if value == 0 {
                return Err(MetricsError::InvalidConfig(format!(
                    "{name} must be non-zero"
                )));
            }
        }
        Ok(())
    }
}

/// Fluent collector configuration.
#[must_use = "a collector builder has no effect until build() is called"]
pub struct CollectorBuilder {
    pub(crate) config: CollectorConfig,
    pub(crate) backend_factory: Option<BackendFactory>,
}

impl std::fmt::Debug for CollectorBuilder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CollectorBuilder")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl CollectorBuilder {
    /// Starts a builder with production defaults.
    pub(crate) fn new() -> Self {
        Self {
            config: CollectorConfig::default(),
            backend_factory: None,
        }
    }

    /// Sets the native session name.
    pub fn session_name(mut self, value: impl Into<String>) -> Self {
        self.config.session_name = value.into();
        self
    }

    /// Enables or disables the filtering of flows that stay on this host.
    #[cfg(feature = "test-support")]
    pub fn ignore_loopback(mut self, value: bool) -> Self {
        self.config.ignore_loopback = value;
        self
    }

    /// Sets the process attribution grace period.
    pub fn process_grace_ms(mut self, value: u64) -> Self {
        self.config.process_grace_ms = value;
        self
    }

    /// Enables or disables DNS hint collection, which is on by default. Turn it off for a
    /// consumer that wants no DNS capture: it starts no DNS session, thread or socket.
    pub fn dns_hints(mut self, value: bool) -> Self {
        self.config.dns_hints = value;
        self
    }

    /// Sets the timer-driven byte flush interval.
    #[cfg(feature = "test-support")]
    pub fn coalesce_interval_ms(mut self, value: u64) -> Self {
        self.config.coalesce_interval_ms = value;
        self
    }

    /// Sets fallback polling cadence.
    #[cfg(feature = "test-support")]
    pub fn poll_interval_ms(mut self, value: u64) -> Self {
        self.config.poll_interval_ms = value;
        self
    }

    /// Validates configuration and constructs a stopped collector.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError::InvalidConfig`] when the session name is invalid or an
    /// interval is zero.
    pub fn build(self) -> Result<Collector, MetricsError> {
        self.config.validate()?;
        Ok(Collector::new(self.config, self.backend_factory))
    }
}

#[cfg(windows)]
fn validate_windows_session_name(name: &str, dns_enabled: bool) -> Result<(), MetricsError> {
    netmetrics_core::EtwLoggerNames::derive(name, dns_enabled)
        .map(drop)
        .map_err(MetricsError::InvalidConfig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        CollectorBuilder::new().build().expect("default collector");
        let config = CollectorConfig::default();
        assert!(config.dns_hints);
        assert_eq!(config.process_grace_ms, 120_000);
        assert_eq!(config.maintenance_interval_ms, 250);
    }

    #[test]
    fn rejects_zero_intervals() {
        for config in [
            CollectorConfig {
                coalesce_interval_ms: 0,
                ..CollectorConfig::default()
            },
            CollectorConfig {
                poll_interval_ms: 0,
                ..CollectorConfig::default()
            },
        ] {
            let mut builder = CollectorBuilder::new();
            builder.config = config;
            assert!(matches!(
                builder.build(),
                Err(MetricsError::InvalidConfig(_))
            ));
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_session_names_that_overflow_derived_etw_names() {
        assert!(matches!(
            CollectorBuilder::new()
                .session_name("a".repeat(190))
                .build(),
            Err(MetricsError::InvalidConfig(_))
        ));
        assert!(matches!(
            CollectorBuilder::new()
                .session_name("valid\0invalid")
                .build(),
            Err(MetricsError::InvalidConfig(_))
        ));
    }
}
