//! Traffic a rule leaves alone although its matchers cover it.

/// Whose traffic a rule does not apply to.
///
/// Unix backends can match a socket owner. Only nftables can also match
/// the socket mark directly. Windows backends reject sender exemptions.
#[derive(Clone, Debug, Eq, PartialEq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Exemption {
    /// Sockets a Unix user opened, as the user's numeric id.
    UnixUser(u32),
    /// Linux sockets with this `SO_MARK` value, independent of the packet mark.
    SocketMark(u32),
}
