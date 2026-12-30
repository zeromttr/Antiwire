//! Connection history: its rows, their updates and the queries on them.

use std::sync::Arc;

use time::OffsetDateTime;

use super::{Origin, RecordedOrigin};
use crate::remote_name::RemoteName;

/// Persisted connection / flow log row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionLog {
    pub id: i32,
    pub timestamp: OffsetDateTime,
    pub app_id: i32,
    /// Executable path this connection ran from, fixed when the row was first
    /// written. Empty for rows the migration could not place and for
    /// unattributed connections; readers fall back to the application's
    /// current path for those.
    pub app_path: String,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: i32,
    pub dst_ip: String,
    pub dst_port: i32,
    pub dst_domain: RemoteName,
    pub bytes_sent: i64,
    pub bytes_received: i64,
    pub action_taken: String,
    pub last_seen: OffsetDateTime,
    pub country_code: String,
    pub isp: String,
    /// Newline-separated blocklist ids the connection matched, if any. A row
    /// can carry them while `action_taken` is `ALLOWED`: policy said block, but
    /// bytes were transferred, so the block was not observed to take effect.
    pub blocklist_names: String,
    /// When the connection ended. `None` means no close was observed; this does not
    /// establish that a historical connection is live.
    pub closed_at: Option<OffsetDateTime>,
    /// Not closed, and opened since the daemon started. An unclosed row of an earlier run
    /// says only that nothing recorded its end.
    pub is_active: bool,
    /// What the connection came from, as far as more than its program is known.
    pub origin: Option<Arc<RecordedOrigin>>,
}

/// What one write says of a connection: its row, the first time, and what to add to and
/// change in that row after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewConnectionLog {
    /// The connection's row, reserved as it opened ([`crate::Store::reserve_connection_row`]).
    pub id: i64,
    pub timestamp: OffsetDateTime,
    /// The application that owns the connection, as far as is known now.
    pub app_id: i32,
    /// Executable path the connection ran from, captured as its owner was resolved. It is
    /// not the application's current path, so an update does not relabel history.
    pub app_path: String,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: i32,
    pub dst_ip: String,
    pub dst_port: i32,
    pub dst_domain: RemoteName,
    pub bytes_sent: i64,
    pub bytes_received: i64,
    pub action_taken: String,
    pub last_seen: OffsetDateTime,
    pub country_code: String,
    pub isp: String,
    /// Newline-separated blocklist ids that produced this block, if any.
    pub blocklist_names: String,
    /// The connection ended, at `last_seen`.
    pub is_close: bool,
    /// Updates to the connection that this one write stands for, which is what its
    /// activity bucket counts. More than one where earlier updates were put off.
    pub updates: u32,
    /// What the connection came from, as far as more than its program is known.
    pub origin: Option<Arc<Origin>>,
}

impl NewConnectionLog {
    /// The row of a DNS query for `domain` that was blocked at `at`, by the lists of
    /// `blocklist_names` ([`encode_blocklist_names`]). The path is captured as the query
    /// is blocked, so the record keeps the version it ran from after an update.
    #[must_use]
    pub fn blocked_query(
        id: i64,
        app_id: i32,
        app_path: String,
        domain: String,
        at: OffsetDateTime,
        blocklist_names: String,
        origin: Option<Arc<Origin>>,
    ) -> Self {
        Self {
            id,
            timestamp: at,
            app_id,
            app_path,
            protocol: "DNS".to_owned(),
            src_ip: String::new(),
            src_port: 0,
            dst_ip: String::new(),
            dst_port: 0,
            dst_domain: RemoteName::confirmed(domain),
            bytes_sent: 0,
            bytes_received: 0,
            action_taken: "BLOCKED".to_owned(),
            last_seen: at,
            country_code: String::new(),
            isp: String::new(),
            blocklist_names,
            is_close: true,
            updates: 1,
            origin,
        }
    }

    /// Who made the connection, as a message names it: the script and the application
    /// `app_name` it ran through, or the application alone.
    #[must_use]
    pub fn made_by(&self, app_name: &str) -> String {
        match self
            .origin
            .as_deref()
            .and_then(|origin| origin.script.as_ref())
        {
            None => app_name.to_owned(),
            Some(script) if script.name.is_empty() => {
                format!("inline {} code ({app_name})", script.runtime)
            }
            Some(script) => format!("{} ({app_name})", script.name),
        }
    }
}

/// Serializes named blocklist ids for `connection_logs.blocklist_names`.
///
/// Labels are joined with a newline, and [`decode_blocklist_names`] splits on
/// it, so a label containing a control character could forge extra catalog ids
/// or inject log lines. Control characters are stripped and each label is
/// capped before encoding.
#[must_use]
pub fn encode_blocklist_names<I, S>(names: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    const MAX_LABEL_CHARS: usize = 128;
    let mut encoded = String::new();
    for name in names {
        let clean: String = name
            .as_ref()
            .trim()
            .chars()
            .filter(|character| !character.is_control())
            .take(MAX_LABEL_CHARS)
            .collect();
        if clean.is_empty() {
            continue;
        }
        if !encoded.is_empty() {
            encoded.push('\n');
        }
        encoded.push_str(&clean);
    }
    encoded
}

/// Splits a persisted `blocklist_names` column into catalog ids.
#[must_use]
pub fn decode_blocklist_names(raw: &str) -> Vec<String> {
    raw.split('\n')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Filters for paginated connection-log queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionLogQuery {
    pub offset: u32,
    pub limit: u32,
    /// When zero, no time filter is applied.
    pub time_filter_seconds: u32,
    /// Absolute window start (UTC). When either bound is set, overrides
    /// `time_filter_seconds`.
    pub time_window_start: Option<OffsetDateTime>,
    /// Absolute window end (UTC, exclusive).
    pub time_window_end: Option<OffsetDateTime>,
    pub action_filter: Option<String>,
    pub order_by: Option<String>,
    pub sort_descending: bool,
    pub app_name: Option<String>,
    /// Exact application row id. When set, it narrows (not replaces) the
    /// `app_name` match so one install path can be selected out of several
    /// sharing a name. Absent preserves the legacy name-only match.
    pub app_id: Option<i32>,
    pub search_query: Option<String>,
    pub protocol_filter: Option<String>,
    pub country_code: Option<String>,
    /// Exact destination port.
    pub port: Option<u16>,
    /// Exact destination host: the domain (case-insensitive) or the IP.
    pub host: Option<String>,
}

impl Default for ConnectionLogQuery {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: antiwire_tuning::DEFAULT_LOG_PAGE_SIZE as u32,
            time_filter_seconds: 0,
            time_window_start: None,
            time_window_end: None,
            action_filter: None,
            order_by: None,
            sort_descending: true,
            app_name: None,
            app_id: None,
            search_query: None,
            protocol_filter: None,
            country_code: None,
            port: None,
            host: None,
        }
    }
}

/// Paginated connection-log query result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionLogPage {
    pub logs: Vec<ConnectionLog>,
    pub total_count: u64,
    pub blocked_count: u64,
}

/// Country counts across every retained connection record, independent of paging.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CountryStatistics {
    pub country_counts: std::collections::BTreeMap<String, u64>,
    pub total_count: u64,
    pub unknown_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Script, ScriptKind};

    #[test]
    fn a_connection_is_named_by_its_script_and_what_that_ran_through() {
        let made_by = |script_name: Option<&str>| {
            let origin = Origin {
                program: String::new(),
                script: script_name.map(|name| Script {
                    runtime: "bun".to_owned(),
                    kind: ScriptKind::File,
                    name: name.to_owned(),
                    path: String::new(),
                }),
                parents: Vec::new(),
            };
            let (path, names) = (String::new(), String::new());
            NewConnectionLog::blocked_query(
                1,
                1,
                path,
                String::new(),
                OffsetDateTime::UNIX_EPOCH,
                names,
                Some(Arc::new(origin)),
            )
            .made_by("bun.exe")
        };
        assert_eq!(made_by(None), "bun.exe");
        assert_eq!(made_by(Some("test.mjs")), "test.mjs (bun.exe)");
        assert_eq!(made_by(Some("")), "inline bun code (bun.exe)");
    }

    #[test]
    fn blocklist_name_encoding_round_trips_and_skips_blanks() {
        let encoded = encode_blocklist_names(["hagezi_light", "  ", "hagezi_tif"]);
        assert_eq!(encoded, "hagezi_light\nhagezi_tif");
        assert_eq!(
            decode_blocklist_names(&encoded),
            vec!["hagezi_light".to_owned(), "hagezi_tif".to_owned()]
        );
        assert_eq!(decode_blocklist_names(""), [] as [String; 0]);
        assert_eq!(encode_blocklist_names(Vec::<String>::new()), "");
    }

    #[test]
    fn blocklist_name_encoding_cannot_forge_extra_ids() {
        let encoded = encode_blocklist_names(["evil\ninjected", "good"]);
        assert_eq!(encoded, "evilinjected\ngood");
        assert_eq!(
            decode_blocklist_names(&encoded),
            vec!["evilinjected".to_owned(), "good".to_owned()]
        );
    }

    #[test]
    fn blocklist_name_encoding_caps_label_length() {
        let long = "x".repeat(500);
        let encoded = encode_blocklist_names([long.as_str()]);
        assert_eq!(encoded.chars().count(), 128);
    }
}
