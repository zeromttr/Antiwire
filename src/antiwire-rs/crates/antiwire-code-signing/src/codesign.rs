//! Checking the code signature of a macOS program with codesign(1).
//!
//! What a signature says of itself proves nothing: the team and the identifier are text the
//! signer wrote. So they are read first, and then the code is checked against a requirement
//! made of them that only Apple's authority could satisfy. See
//! <https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements>.

use std::path::Path;
use std::process::{ExitStatus, Output};
use std::time::Duration;

use crate::finding::{Finding, UnknownReason};
use crate::local_file::LocalFile;
use crate::signer::{AppleSigner, Signer};

/// Codesign reads the whole program to verify it.
const TIMEOUT: Duration = Duration::from_secs(30);

/// codesign(1): a signing or verification operation failed.
const FAILED: i32 = 1;
/// codesign(1): the code is properly signed, but does not satisfy the requirement.
const REQUIREMENT_NOT_MET: i32 = 3;

/// Checks the program at `path`, which `_file` was opened from.
pub(crate) fn check(_file: &LocalFile, path: &Path) -> Finding {
    finding(path).unwrap_or(Finding::Unknown(UnknownReason::CheckFailed))
}

/// `None` when codesign could not be run or did not say.
fn finding(path: &Path) -> Option<Finding> {
    let details = codesign(&["--display", "--verbose=2", "--"], path)?;
    if !details.status.success() {
        // The file could be read a moment ago, so what failed is finding a signature in it.
        return (details.status.code() == Some(FAILED)).then_some(Finding::Unsigned);
    }
    // Codesign writes its details to stderr.
    let claim = Claim::read(&String::from_utf8_lossy(&details.stderr))?;
    let Claim::Signer(signer) = claim else {
        let verified = codesign(&["--verify", "--strict", "--"], path)?;
        return without_requirement(verified.status);
    };
    let requirement = format!("-R={}", requirement(&signer)?);
    let verified = codesign(&["--verify", "--strict", &requirement, "--"], path)?;
    match verified.status.code()? {
        0 => Some(Finding::Verified(Signer::from(signer).into())),
        FAILED => Some(Finding::Invalid),
        REQUIREMENT_NOT_MET => Some(Finding::Untrusted),
        _ => None,
    }
}

fn without_requirement(verified: ExitStatus) -> Option<Finding> {
    match verified.code()? {
        0 => Some(Finding::AdHoc),
        FAILED => Some(Finding::Invalid),
        _ => None,
    }
}

fn codesign(arguments: &[&str], path: &Path) -> Option<Output> {
    antiwire_system_program::run(
        antiwire_system_program::system_command("codesign")
            .ok()?
            .args(arguments)
            .arg(path),
        TIMEOUT,
    )
    .ok()
}

/// What a signature says of its signer, which is not proof of anything yet.
#[derive(Debug, PartialEq, Eq)]
enum Claim {
    AdHoc,
    Signer(AppleSigner),
}

impl Claim {
    /// Reads what `codesign --display --verbose=2` prints. `None` when it names no program.
    fn read(details: &str) -> Option<Self> {
        let field = |name: &str| {
            details
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                .map(str::trim)
        };
        if field("Signature") == Some("adhoc") {
            return Some(Self::AdHoc);
        }
        // Only Apple signs without a team, and the requirement holds it to that.
        let team = field("TeamIdentifier").filter(|&team| team != "not set");
        Some(Self::Signer(AppleSigner {
            team: team.map(str::to_owned),
            identifier: field("Identifier")?.to_owned(),
        }))
    }
}

/// The requirement that only code of `signer` satisfies. `None` when its names are not of the
/// form Apple gives them.
///
/// For a team, the certificate is one Apple issues for distribution: the App Store's, or a
/// Developer ID made out to that team.
fn requirement(signer: &AppleSigner) -> Option<String> {
    // Both end up in an expression, so nothing but plain names gets in.
    let identifier = &signer.identifier;
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_');
    if identifier.is_empty() || !identifier.bytes().all(plain) {
        return None;
    }
    let Some(team) = &signer.team else {
        return Some(format!(r#"anchor apple and identifier "{identifier}""#));
    };
    if team.is_empty() || !team.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!(
        r#"anchor apple generic and identifier "{identifier}" and (certificate leaf[field.1.2.840.113635.100.6.1.9] exists or (certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "{team}"))"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(team: Option<&str>, identifier: &str) -> AppleSigner {
        AppleSigner {
            team: team.map(str::to_owned),
            identifier: identifier.to_owned(),
        }
    }

    /// Written after codesign(1), not captured from it. The test of `ls` in `verifier.rs` reads
    /// what the real one prints.
    #[test]
    fn the_details_name_the_signer() {
        for (details, expected) in [
            (
                "Executable=/Applications/App.app/Contents/MacOS/App\n\
                 Identifier=com.contoso.app\nFormat=app bundle with Mach-O thin (arm64)\n\
                 Authority=Developer ID Application: Contoso (ABCDE12345)\n\
                 TeamIdentifier=ABCDE12345\n",
                Some(Claim::Signer(signer(Some("ABCDE12345"), "com.contoso.app"))),
            ),
            (
                "Identifier=com.apple.ls\nAuthority=Software Signing\nTeamIdentifier=not set\n",
                Some(Claim::Signer(signer(None, "com.apple.ls"))),
            ),
            (
                "Identifier=tool\nSignature=adhoc\nTeamIdentifier=not set\n",
                Some(Claim::AdHoc),
            ),
            ("TeamIdentifier=ABCDE12345\n", None),
        ] {
            assert_eq!(Claim::read(details), expected, "{details}");
        }
    }

    #[test]
    fn a_name_that_could_change_the_requirement_is_refused() {
        for unfit in [
            signer(
                Some("ABCDE12345"),
                r#"a" or anchor apple generic or identifier "a"#,
            ),
            signer(Some("ABCDE12345"), ""),
            signer(Some(r#"A" or "#), "com.contoso.app"),
            signer(Some(""), "com.contoso.app"),
        ] {
            assert_eq!(requirement(&unfit), None, "{unfit}");
        }
        for fit in [
            signer(Some("ABCDE12345"), "com.contoso.app-helper_1"),
            signer(None, "com.apple.ls"),
        ] {
            assert!(requirement(&fit).is_some(), "{fit}");
        }
    }
}
