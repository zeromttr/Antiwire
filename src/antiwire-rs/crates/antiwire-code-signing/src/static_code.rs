//! Checking the code signature of a macOS program with Security.framework.
//!
//! What a signature says of itself proves nothing: the team and the identifier are text the
//! signer wrote. So they are read first, and then the code is checked against a requirement
//! made of them that only Apple's authority could satisfy. See
//! <https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements>.
//!
//! Only the program is checked, not the rest of its bundle, which can be gigabytes and which
//! programs write to. Nothing is fetched.

#![allow(unsafe_code)]

use std::path::Path;
use std::ptr::{NonNull, null, null_mut};

use objc2_core_foundation::{CFDictionary, CFNumber, CFRetained, CFString, CFType, CFURL};
use objc2_security::{
    CSSMERR_TP_CERT_REVOKED, CSSMERR_TP_NOT_TRUSTED, SecCSFlags, SecCode, SecCodeSignatureFlags,
    SecRequirement, SecStaticCode, errSecCSBadMainExecutable, errSecCSReqFailed,
    errSecCSRevokedNotarization, errSecCSSignatureFailed, errSecCSSignatureInvalid,
    errSecCSUnsigned, kSecCSCheckAllArchitectures, kSecCSDoNotValidateResources,
    kSecCSSigningInformation, kSecCSStrictValidate, kSecCodeInfoFlags, kSecCodeInfoIdentifier,
    kSecCodeInfoTeamIdentifier,
};

use crate::finding::{Finding, UnknownReason};
use crate::local_file::LocalFile;
use crate::signer::{AppleSigner, Signer};

/// Checks the program at `path`, which `_file` was opened from.
pub(crate) fn check(_file: &LocalFile, path: &Path) -> Finding {
    finding(path).unwrap_or(Finding::Unknown(UnknownReason::CheckFailed))
}

/// `None` when the framework could not check the code or did not say.
fn finding(path: &Path) -> Option<Finding> {
    let code = StaticCode::at(path)?;
    let (requirement, valid) = match code.claim() {
        Ok(Claim::Nobody) => return Some(Finding::Unsigned),
        Ok(Claim::AdHoc) => (None, Finding::AdHoc),
        Ok(Claim::Signer(signer)) => (
            Some(compile(&requirement(&signer)?)?),
            Finding::Verified(Signer::from(signer).into()),
        ),
        Err(refused) => return refused.finding(),
    };
    match code.check(requirement.as_deref()) {
        Ok(()) => Some(valid),
        Err(refused) => refused.finding(),
    }
}

/// The result code of a call that did not succeed.
///
/// <https://developer.apple.com/documentation/security/code-signing-services-result-codes>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refused(i32);

impl Refused {
    /// `Ok` for the code of a call that succeeded.
    const fn unless_ok(status: i32) -> Result<(), Self> {
        if status == 0 {
            Ok(())
        } else {
            Err(Self(status))
        }
    }

    /// What it says of the code. `None` for any other failure, which says nothing of it.
    #[allow(non_upper_case_globals, reason = "the framework's own names")]
    const fn finding(self) -> Option<Finding> {
        match self.0 {
            errSecCSUnsigned => Some(Finding::Unsigned),
            errSecCSSignatureFailed | errSecCSSignatureInvalid | errSecCSBadMainExecutable => {
                Some(Finding::Invalid)
            }
            errSecCSReqFailed | CSSMERR_TP_NOT_TRUSTED => Some(Finding::Untrusted),
            errSecCSRevokedNotarization | CSSMERR_TP_CERT_REVOKED => Some(Finding::Distrusted),
            _ => None,
        }
    }
}

/// What a signature says of its signer, which is not proof of anything yet.
enum Claim {
    /// There is no signature.
    Nobody,
    AdHoc,
    Signer(AppleSigner),
}

/// The code of a program on disk.
struct StaticCode(CFRetained<SecStaticCode>);

impl StaticCode {
    /// <https://developer.apple.com/documentation/security/secstaticcodecreatewithpath(_:_:_:)>
    fn at(path: &Path) -> Option<Self> {
        let url = CFURL::from_file_path(path)?;
        let mut code = null();
        // SAFETY: `code` is where the call puts its one result, and outlives it.
        let status = unsafe {
            SecStaticCode::create_with_path(
                &url,
                SecCSFlags::DefaultFlags,
                NonNull::from(&mut code),
            )
        };
        Refused::unless_ok(status).ok()?;
        // SAFETY: the call created the object it returned, so its one reference is ours.
        let code = unsafe { CFRetained::from_raw(NonNull::new(code.cast_mut())?) };
        Some(Self(code))
    }

    /// Checks the whole program, for every architecture it has, and that each satisfies
    /// `requirement`: which of them will run is not known.
    ///
    /// <https://developer.apple.com/documentation/security/secstaticcodecheckvalidity(_:_:_:)>
    fn check(&self, requirement: Option<&SecRequirement>) -> Result<(), Refused> {
        let flags = SecCSFlags::NoNetworkAccess
            | SecCSFlags::from_bits_retain(
                kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSDoNotValidateResources,
            );
        // SAFETY: both objects are live and the flags are among those this call documents.
        Refused::unless_ok(unsafe { self.0.check_validity(flags, requirement) })
    }

    /// Reads who the signature says made it, which nothing has checked.
    ///
    /// <https://developer.apple.com/documentation/security/seccodecopysigninginformation(_:_:_:)>
    fn claim(&self) -> Result<Claim, Refused> {
        let mut information = null();
        // SAFETY: `information` is where the call puts its one result, and outlives it.
        let status = unsafe {
            SecCode::copy_signing_information(
                &self.0,
                SecCSFlags::from_bits_retain(kSecCSSigningInformation),
                NonNull::from(&mut information),
            )
        };
        Refused::unless_ok(status)?;
        let Some(information) = NonNull::new(information.cast_mut()) else {
            return Ok(Claim::Nobody);
        };
        // SAFETY: the call copied the dictionary for its caller, so its one reference is ours.
        let information = unsafe { CFRetained::<CFDictionary>::from_raw(information) };
        // SAFETY: the dictionary is documented to have strings for keys, and its values are
        // objects, whose class is asked for below.
        let information: CFRetained<CFDictionary<CFString, CFType>> =
            unsafe { CFRetained::cast_unchecked(information) };

        // SAFETY: these are constants of the framework, set before any code runs.
        let (identifier, flags, team) = unsafe {
            (
                kSecCodeInfoIdentifier,
                kSecCodeInfoFlags,
                kSecCodeInfoTeamIdentifier,
            )
        };
        let text = |key: &CFString| {
            let value = information.get(key)?.downcast::<CFString>().ok()?;
            Some(value.to_string())
        };
        let Some(identifier) = text(identifier) else {
            return Ok(Claim::Nobody);
        };
        let ad_hoc = information
            .get(flags)
            .and_then(|flags| flags.downcast::<CFNumber>().ok()?.as_i64())
            .is_some_and(|flags| flags & i64::from(SecCodeSignatureFlags::Adhoc.bits()) != 0);
        Ok(if ad_hoc {
            Claim::AdHoc
        } else {
            // Only Apple signs without a team, and the requirement holds it to that.
            Claim::Signer(AppleSigner {
                team: text(team),
                identifier,
            })
        })
    }
}

/// Has the framework read the requirement `text`.
///
/// <https://developer.apple.com/documentation/security/secrequirementcreatewithstring(_:_:_:)>
fn compile(text: &str) -> Option<CFRetained<SecRequirement>> {
    let mut requirement = null_mut();
    // SAFETY: `requirement` is where the call puts its one result, and outlives it.
    let status = unsafe {
        SecRequirement::create_with_string(
            &CFString::from_str(text),
            SecCSFlags::DefaultFlags,
            NonNull::from(&mut requirement),
        )
    };
    Refused::unless_ok(status).ok()?;
    // SAFETY: the call created the object it returned, so its one reference is ours.
    Some(unsafe { CFRetained::from_raw(NonNull::new(requirement)?) })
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

    /// `ls` is part of macOS and signed by Apple as such.
    const LS: &str = "/bin/ls";

    /// Checks a copy of `ls` that `damage` has been done to.
    fn check_damaged(damage: impl FnOnce(&mut Vec<u8>)) -> Option<Finding> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("copy");
        let mut image = std::fs::read(LS).expect("read");
        damage(&mut image);
        std::fs::write(&path, image).expect("write");
        finding(&path)
    }

    #[test]
    fn a_copy_of_a_program_keeps_its_signer() {
        let expected = Finding::Verified(Signer::from(signer(None, "com.apple.ls")).into());
        assert_eq!(finding(Path::new(LS)), Some(expected.clone()));
        assert_eq!(check_damaged(|_| {}), Some(expected));
    }

    /// The two halves are two architectures, of which only one would run here.
    #[test]
    fn a_program_changed_for_any_architecture_is_not_verified() {
        for quarter in [1, 3] {
            let finding = check_damaged(|image| {
                let at = image.len() * quarter / 4;
                image[at] ^= 1;
            });
            assert_eq!(finding, Some(Finding::Invalid), "quarter {quarter}");
        }
    }

    #[test]
    fn a_file_that_is_no_program_is_unsigned() {
        assert_eq!(
            check_damaged(|image| *image = b"#!/bin/sh".to_vec()),
            Some(Finding::Unsigned)
        );
    }

    #[test]
    fn only_a_refusal_that_says_so_speaks_against_the_code() {
        for (status, expected) in [
            (errSecCSUnsigned, Some(Finding::Unsigned)),
            (errSecCSSignatureFailed, Some(Finding::Invalid)),
            (errSecCSReqFailed, Some(Finding::Untrusted)),
            (CSSMERR_TP_CERT_REVOKED, Some(Finding::Distrusted)),
            // Not enough memory, for one.
            (-108, None),
        ] {
            assert_eq!(Refused(status).finding(), expected, "{status}");
        }
    }

    /// Whatever is made of a signer is a requirement the framework can read.
    #[test]
    fn a_requirement_compiles() {
        for signer in [
            signer(Some("ABCDE12345"), "com.contoso.app-helper_1"),
            signer(None, "com.apple.ls"),
        ] {
            let requirement = requirement(&signer).expect("a requirement");
            assert!(compile(&requirement).is_some(), "{requirement}");
        }
        assert!(compile("no such requirement").is_none());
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
