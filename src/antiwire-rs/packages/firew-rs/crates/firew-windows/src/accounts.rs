//! The account list of a rule that leaves one Windows account alone.
//!
//! Neither Windows API has a "not this account" matcher. Both have a security
//! descriptor instead, and match a connection whose account the descriptor
//! grants access. So the exempt account is denied, and every other is granted:
//! for a denied account the condition is false, and the rule does not apply.
//!
//! - `INetFw` takes it as the rule's local user list. [MS-FASP] `FW_RULE`
//!   allows allow and deny entries, each with the filter match right:
//!   <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fasp/8c008258-166d-46d4-9090-f2ffaa01be4b>
//! - WFP takes it as `FWPM_CONDITION_ALE_USER_ID`:
//!   <https://learn.microsoft.com/en-us/windows/win32/fwp/permitting-and-blocking-applications-and-users>
//!
//! The filter match right is `FWP_ACTRL_MATCH_FILTER`, bit 0, which SDDL writes
//! as `CC`.

use firew_core::{Exemption, Rule};

const BEFORE_ACCOUNT: &str = "D:(D;;CC;;;";

/// Grants every other account. `WD` (Everyone) is not enough for a program in
/// an app container: Windows also wants an entry that names the container or a
/// group it is in. `AC` is the group of all of them but the less privileged
/// ones, and `S-1-15-2-2` the group of those. On Windows 11 a sandboxed program
/// got past a block whose list left its group out.
/// <https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer>
const AFTER_ACCOUNT: &str = ")(A;;CC;;;WD)(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)";

/// The account list for `rule`, when it exempts a Windows account.
pub(crate) fn account_list(rule: &Rule) -> Option<String> {
    match rule.exemption() {
        Some(Exemption::WindowsAccount(sid)) => {
            Some(format!("{BEFORE_ACCOUNT}{sid}{AFTER_ACCOUNT}"))
        }
        _ => None,
    }
}

/// The exemption behind a listed account list, or `None` for a list no rule of
/// this crate has.
pub(crate) fn listed_exemption(list: &str) -> Option<Exemption> {
    list.strip_prefix(BEFORE_ACCOUNT)?
        .strip_suffix(AFTER_ACCOUNT)
        .map(|sid| Exemption::WindowsAccount(sid.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use firew_core::{Action, Direction};

    #[test]
    fn an_account_list_denies_the_exempt_account_and_grants_every_other() {
        let rule = Rule::builder("accounts", Action::Block, Direction::Outbound)
            .remote_address("192.0.2.1/32".parse().expect("net"))
            .exempt(Exemption::WindowsAccount("S-1-5-18".to_owned()))
            .build()
            .expect("rule");
        let list = account_list(&rule).expect("an exempt account");
        assert_eq!(
            list,
            "D:(D;;CC;;;S-1-5-18)(A;;CC;;;WD)(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)"
        );
        assert_eq!(listed_exemption(&list).as_ref(), rule.exemption());
    }

    #[test]
    fn a_list_edited_by_another_program_is_not_an_exemption() {
        for list in [
            "",
            "D:(A;;CC;;;S-1-5-18)",
            "D:(D;;CC;;;S-1-5-18)(A;;CC;;;WD)",
            "O:SYD:(D;;CC;;;S-1-5-18)(A;;CC;;;WD)(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)",
        ] {
            assert_eq!(listed_exemption(list), None, "{list}");
        }
        // Another entry before the rest reads as an account no rule can have.
        let widened = listed_exemption(
            "D:(D;;CC;;;S-1-5-18)(D;;CC;;;BU)(A;;CC;;;WD)(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)",
        );
        let rule = Rule::builder("accounts", Action::Block, Direction::Outbound)
            .remote_address("192.0.2.1/32".parse().expect("net"))
            .exempt(widened.expect("the text between the fixed parts"))
            .build();
        assert!(rule.is_err());
    }
}
