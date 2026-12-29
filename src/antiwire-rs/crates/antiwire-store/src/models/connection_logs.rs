//! Connection history: its rows, their updates and the queries on them.

use time::OffsetDateTime;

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
    pub dst_domain: String,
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
    /// Tracker-assigned per-connection session id. Together with `conn_pid`
    /// and the connection start (`timestamp`) it identifies the connection a
    /// repeat flush accumulates onto; 0 means legacy/unattributed and never
    /// matches another row.
    pub conn_id: i64,
    /// Pid observed when the connection opened, pinned for the row's lifetime.
    /// The live pid may resolve after the first persist, so the current pid
    /// must not be used: identity has to stay stable across every flush.
    pub conn_pid: i32,
    /// When the connection ended. `None` means no close was observed; this does not
    /// establish that a historical connection is live. A closed row never accumulates further flushes.
    pub closed_at: Option<OffsetDateTime>,
    /// Confirmed open by a tracked-flow write in this store session; never persisted across restart.
    pub is_active: bool,
}

/// A DNS query that was blocked, to be saved as its own history row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBlock {
    pub app_id: i32,
    /// Executable path at block time, so the row keeps the version it ran
    /// from after an update.
    pub app_path: String,
    pub domain: String,
    pub timestamp: OffsetDateTime,
    /// Newline-separated ids of the blocklists that matched, if any.
    pub blocklist_names: String,
}

/// Input for inserting a connection log without a database-assigned id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewConnectionLog {
    pub timestamp: OffsetDateTime,
    pub app_id: i32,
    /// Executable path the connection ran from, captured at flow resolution.
    /// Written once with the row; later flushes never rewrite it.
    pub app_path: String,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: i32,
    pub dst_ip: String,
    pub dst_port: i32,
    pub dst_domain: String,
    pub bytes_sent: i64,
    pub bytes_received: i64,
    pub action_taken: String,
    pub last_seen: OffsetDateTime,
    pub country_code: String,
    pub isp: String,
    /// Newline-separated blocklist ids that produced this block, if any.
    pub blocklist_names: String,
    /// Per-connection session id from the tracker. Non-zero values upsert
    /// onto the owning row when `conn_pid` and the connection start match;
    /// 0 always inserts a fresh row.
    pub conn_id: i64,
    /// Pid observed when the connection opened. Must be the pinned open-time
    /// value, not the current pid, so the triple stays stable across flushes.
    pub conn_pid: i32,
    /// Marks this flush as the connection's end. The store records the close
    /// time and the row stops accumulating further flushes.
    pub is_close: bool,
    /// Sets the row's domain to `dst_domain` outright, even where it is
    /// weaker than the row's own or empty. Without it the stronger of the two
    /// is kept, so a confirmed domain is never replaced.
    ///
    /// For a connection whose name was judged again with more known of the
    /// moment it opened, where the earlier answer no longer stands.
    pub replace_domain: bool,
    /// Updates to the connection that this one write stands for, which is what its
    /// activity bucket counts. More than one where earlier updates were put off.
    pub updates: u32,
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

/// Identifies a persisted flow whose owning application was resolved after insertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionLogAttribution {
    pub from_app_id: i32,
    pub to_app_id: i32,
    /// Owning connection session id; never 0.
    pub conn_id: i64,
    /// Pid observed when the connection opened (pinned identity component).
    pub conn_pid: i32,
    /// Connection start instant (pinned identity component).
    pub conn_start: OffsetDateTime,
}

/// A domain for a connection whose row is already written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionDomainUpgrade {
    /// Owning connection session id; never 0.
    pub conn_id: i64,
    /// Pid observed when the connection opened (pinned identity component).
    pub conn_pid: i32,
    /// Connection start instant (pinned identity component).
    pub conn_start: OffsetDateTime,
    /// The domain to prefer over the row's current one.
    pub dst_domain: String,
    /// Sets the row's domain to `dst_domain` outright, as
    /// [`NewConnectionLog::replace_domain`] does, where the row's own would
    /// otherwise be kept.
    pub replace: bool,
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
