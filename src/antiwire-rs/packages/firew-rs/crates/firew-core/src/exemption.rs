//! Traffic a rule leaves alone although its matchers cover it.

/// Whose traffic a rule does not apply to.
///
/// Every native firewall names the owner of a connection differently, so each
/// variant belongs to one of them, and the other backends refuse a rule that
/// has it.
///
/// It is part of the rule, not a second one that allows the traffic, because a
/// second rule does not work everywhere. Windows Defender Firewall lets an
/// explicit block rule win over any allow rule that conflicts with it:
/// <https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules>
#[derive(Clone, Debug, Eq, PartialEq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Exemption {
    /// Programs a Windows account runs, as the account's SID in `S-1-...` notation.
    WindowsAccount(String),
    /// Sockets a Unix user opened, as the user's numeric id.
    UnixUser(u32),
    /// Packets with this Linux firewall mark, which a socket sets with `SO_MARK`.
    SocketMark(u32),
}
