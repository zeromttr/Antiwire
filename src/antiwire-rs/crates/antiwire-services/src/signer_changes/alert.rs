//! Telling the user of a change.

use antiwire_events::{Alert, AlertKind, Severity};
use antiwire_policy::display_text;
use antiwire_store::{SignatureStatus, SignerChange};

use crate::recorded_signature::finding_on_record;
use crate::rule_service::ProgramAllows;

/// Most characters of the path that are shown, so that what comes after it is never cut off.
const MAX_PATH_CHARS: usize = 512;

/// The alert for `change`, about a program that `allows` matter to.
pub(super) fn alert(change: &SignerChange, allows: &ProgramAllows) -> Alert {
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
    if !allows.here.is_empty() {
        message.push("An allow rule on this path stays in place.".to_owned());
    }
    if !allows.held.is_empty() {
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
