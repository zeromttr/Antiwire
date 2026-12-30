//! Telling the user of a change.

use antiwire_events::{Alert, AlertKind, Severity};
use antiwire_policy::display_text;
use antiwire_store::{SignatureStatus, SignerChange};

use crate::recorded_signature::finding_on_record;
use crate::rule_service::{ProgramAllows, ProgramBlockState};

/// Most characters of the path that are shown, so that what comes after it is never cut off.
pub(super) const MAX_PATH_CHARS: usize = 512;

/// What a change means for the traffic of its program.
#[derive(Debug, Clone, Copy)]
pub(super) struct Consequences {
    /// The allow rules that matter to the program.
    pub(super) allows: ProgramAllows,
    /// The block on the program, if there is one.
    pub(super) block: Option<ProgramBlockState>,
    /// Why the program was not blocked although the settings ask for that.
    pub(super) spared: Option<&'static str>,
}

/// The alert for `change`.
pub(super) fn alert(change: &SignerChange, consequences: Consequences) -> Alert {
    let status = change.found.as_ref().map(|found| found.status);
    let title = match status {
        None => "Application Signature Could Not Be Checked",
        Some(SignatureStatus::Verified | SignatureStatus::Expired) if change.certain => {
            "Application Signed by a Different Publisher"
        }
        Some(SignatureStatus::Verified | SignatureStatus::Expired) => {
            "Application Publisher Needs Review"
        }
        Some(SignatureStatus::Unsigned | SignatureStatus::AdHoc) => "Application Signature Missing",
        Some(SignatureStatus::Invalid) => "Application Signature Invalid",
        Some(SignatureStatus::Untrusted | SignatureStatus::Distrusted) => {
            "Application Certificate Not Trusted"
        }
    };
    let severity = if change.certain {
        Severity::High
    } else {
        Severity::Warning
    };

    let path = display_text(&change.app_path, MAX_PATH_CHARS);
    let mut message = vec![match &change.found {
        Some(found) => format!("'{path}' is {}.", finding_on_record(found)),
        None => format!("'{path}' could not be checked for some time."),
    }];
    if let Some(previous) = &change.previous {
        message.push(format!(
            "Until now this application was {}.",
            finding_on_record(previous)
        ));
        // Both sentences may name the same publisher.
        if status == Some(SignatureStatus::Verified) && !change.certain {
            message.push("It could not be confirmed that this is the same publisher.".to_owned());
        }
    }
    let Consequences {
        allows,
        block,
        spared,
    } = consequences;
    match block {
        Some(ProgramBlockState::Installed) => {
            message.push("It is blocked until you lift that.".to_owned());
        }
        Some(ProgramBlockState::Failed) => {
            message.push("It could not be blocked. Antiwire will try again.".to_owned());
        }
        Some(ProgramBlockState::Inactive) => message
            .push("Its block is not in effect while Private Relay compatibility is on.".to_owned()),
        None if allows.here > 0 => {
            message.push("An allow rule on this path stays in place.".to_owned());
        }
        None => {}
    }
    if let Some(reason) = spared {
        message.push(format!("It was not blocked, because {reason}."));
    }
    if allows.held > 0 {
        message.push("Allow rules given to another version were not moved to it.".to_owned());
    }
    let seen_at = u64::try_from(change.first_seen.unix_timestamp()).unwrap_or_default();
    Alert::new(
        AlertKind::ApplicationSignerChanged,
        severity,
        title,
        message.join(" "),
    )
    .at(seen_at)
}
