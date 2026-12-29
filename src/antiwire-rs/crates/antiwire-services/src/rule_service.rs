//! The user's firewall rules: saved, evaluated, and enforced in agreement.

mod change;
mod classify;
mod country;
mod doh;
mod error;
mod load;
mod program_block;
mod request;
mod retarget;
mod rules;
mod service;
mod signer;
#[cfg(test)]
mod tests;

pub(crate) use doh::doh_block_wanted;
pub use error::RuleServiceError;
pub use program_block::ProgramBlockState;
pub use request::{
    CountryRuleSummary, CountrySelector, NewCountryBlock, NewRule, RuleListing, RuleSelector,
};
pub use retarget::RetargetOutcome;
pub use rules::DomainBlock;
pub use service::RuleService;
pub use signer::HeldAllow;
pub(crate) use signer::ProgramAllows;
