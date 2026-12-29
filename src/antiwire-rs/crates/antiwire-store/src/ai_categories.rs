//! What the user wants done with a domain, for each thing one can be rated for.

use std::ops::{Index, IndexMut};

/// Something a domain can be rated for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiCategory {
    Advertising,
    Tracking,
    Telemetry,
    Analytics,
    Malicious,
    Fraud,
    Cryptomining,
    Tunnel,
}

impl AiCategory {
    /// Every category, in the order their scores are listed. The first of two
    /// that score the same is the one named.
    pub const ALL: [Self; 8] = [
        Self::Advertising,
        Self::Tracking,
        Self::Telemetry,
        Self::Analytics,
        Self::Malicious,
        Self::Fraud,
        Self::Cryptomining,
        Self::Tunnel,
    ];

    /// The name it is saved and sent under.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Advertising => "advertising",
            Self::Tracking => "tracking",
            Self::Telemetry => "telemetry",
            Self::Analytics => "analytics",
            Self::Malicious => "malicious",
            Self::Fraud => "fraud",
            Self::Cryptomining => "cryptomining",
            Self::Tunnel => "tunnel",
        }
    }
}

/// What becomes of a domain whose score reaches a category's confidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AiAction {
    /// It is blocked.
    Block,
    /// It is only noted.
    #[default]
    Record,
}

impl AiAction {
    /// The name it is saved and sent under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Record => "record",
        }
    }

    /// The action saved or sent as `name`, if it names one.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Block, Self::Record]
            .into_iter()
            .find(|action| action.as_str() == name)
    }
}

/// The lowest score, in percent, that counts for a category.
///
/// Never under 60: a classification less certain than that is no ground for a
/// decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiConfidence(u32);

impl AiConfidence {
    /// `percent`, moved into the range a score can be required to reach.
    #[must_use]
    pub fn from_percent(percent: u32) -> Self {
        Self(percent.clamp(60, 100))
    }

    #[must_use]
    pub const fn percent(self) -> u32 {
        self.0
    }
}

impl Default for AiConfidence {
    fn default() -> Self {
        Self(80)
    }
}

/// What the user wants done with a domain rated for one category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiCategorySetting {
    /// Whether the category is considered at all.
    pub enabled: bool,
    pub confidence: AiConfidence,
    pub action: AiAction,
}

/// Considered, and only recorded: turning classification on never starts
/// blocking by surprise.
impl Default for AiCategorySetting {
    fn default() -> Self {
        Self {
            enabled: true,
            confidence: AiConfidence::default(),
            action: AiAction::default(),
        }
    }
}

/// The setting of every [`AiCategory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AiCategorySettings([AiCategorySetting; AiCategory::ALL.len()]);

impl Index<AiCategory> for AiCategorySettings {
    type Output = AiCategorySetting;

    fn index(&self, category: AiCategory) -> &AiCategorySetting {
        &self.0[category as usize]
    }
}

impl IndexMut<AiCategory> for AiCategorySettings {
    fn index_mut(&mut self, category: AiCategory) -> &mut AiCategorySetting {
        &mut self.0[category as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_confidence_stays_within_what_a_score_can_be_asked_to_reach() {
        let percents =
            [0, 40, 60, 85, 100, 140].map(|percent| AiConfidence::from_percent(percent).percent());

        assert_eq!(percents, [60, 60, 60, 85, 100, 100]);
    }

    #[test]
    fn only_the_two_actions_have_names() {
        for action in [AiAction::Block, AiAction::Record] {
            assert_eq!(AiAction::from_name(action.as_str()), Some(action));
        }
        assert_eq!(AiAction::from_name(""), None);
        assert_eq!(AiAction::from_name("nonsense"), None);
    }

    /// Settings are held by position, so each category has to be where its own number says.
    #[test]
    fn every_category_has_a_setting_of_its_own() {
        for (position, category) in AiCategory::ALL.into_iter().enumerate() {
            assert_eq!(category as usize, position);
        }
    }
}
