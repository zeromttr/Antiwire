//! Checking the Authenticode signatures of a Windows executable: those it carries or, when
//! it carries none, that of the catalog that lists it, and that of the app package it is in.
//!
//! Nothing is fetched: Windows is told to use what it has cached, and revocation is not
//! checked, which could only be done online.

#![allow(unsafe_code)]

use std::ffi::{CStr, c_void};
use std::path::Path;

use data_encoding::HEXLOWER;
use sha2::{Digest as _, Sha256};
use windows::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_PURPOSE, CERT_E_REVOKED, CERT_E_UNTRUSTEDCA,
    CERT_E_UNTRUSTEDROOT, CERT_E_UNTRUSTEDTESTROOT, CERT_E_WRONG_USAGE, CRYPT_E_ASN1_BADTAG,
    CRYPT_E_BAD_MSG, CRYPT_E_REVOKED, CRYPT_E_SECURITY_SETTINGS, GetLastError, HANDLE, HWND,
    INVALID_HANDLE_VALUE, NTE_BAD_ALGID, TRUST_E_BAD_DIGEST, TRUST_E_BASIC_CONSTRAINTS,
    TRUST_E_CERT_SIGNATURE, TRUST_E_COUNTER_SIGNER, TRUST_E_EXPLICIT_DISTRUST,
    TRUST_E_MALFORMED_SIGNATURE, TRUST_E_NO_SIGNER_CERT, TRUST_E_NOSIGNATURE,
    TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_SUBJECT_NOT_TRUSTED,
    TRUST_E_TIME_STAMP,
};
use windows::Win32::Security::Cryptography::{
    CERT_CHAIN_CONTEXT, CERT_CHAIN_POLICY_FLAGS, CERT_CHAIN_POLICY_MICROSOFT_ROOT,
    CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS, CERT_CONTEXT,
    CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG, CERT_NAME_ATTR_TYPE, CERT_NAME_DISABLE_IE4_UTF8_FLAG,
    CERT_NAME_RDN_TYPE, CERT_NAME_STR_REVERSE_FLAG, CERT_TRUST_IS_EXPLICIT_DISTRUST,
    CERT_TRUST_IS_NOT_SIGNATURE_VALID, CERT_TRUST_IS_NOT_TIME_VALID, CERT_TRUST_IS_REVOKED,
    CERT_X500_NAME_STR, CRYPT_ENCODE_OBJECT_FLAGS, CTL_USAGE, CertGetEnhancedKeyUsage,
    CertGetNameStringW, CertVerifyCertificateChainPolicy, CryptEncodeObjectEx,
    MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG, X509_ASN_ENCODING,
    X509_PUBLIC_KEY_INFO, szOID_COMMON_NAME, szOID_COUNTRY_NAME, szOID_DEVICE_SERIAL_NUMBER,
    szOID_ORGANIZATION_NAME,
};
use windows::Win32::Security::WinTrust::{
    CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO, WINTRUST_SIGNATURE_SETTINGS,
    WSS_GET_SECONDARY_SIG_COUNT, WSS_VERIFY_SPECIFIC, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::core::{HRESULT, PCSTR, PCWSTR, s};

use crate::catalog::CatalogEntry;
use crate::finding::{Finding, UnknownReason};
use crate::local_file::LocalFile;
use crate::package::AppPackage;
use crate::signer::{PackageSigner, Signer, Signers, WindowsSigner};
use crate::{struct_size, wide};

/// Where a company is registered, from the country down. The CA/Browser Forum's guidelines
/// for extended validation define these attributes, and Windows has no names for them.
const JURISDICTION: [PCSTR; 3] = [
    s!("1.3.6.1.4.1.311.60.2.1.3"),
    s!("1.3.6.1.4.1.311.60.2.1.2"),
    s!("1.3.6.1.4.1.311.60.2.1.1"),
];

/// The key usage of every publicly trusted certificate of Artifact Signing. See
/// <https://learn.microsoft.com/azure/artifact-signing/concept-certificate-management>.
const ARTIFACT_SIGNING_PUBLIC: &str = "1.3.6.1.4.1.311.97.1.0";
/// What the usages that name one certificate profile begin with.
const ARTIFACT_SIGNING: &str = "1.3.6.1.4.1.311.97.";
/// Usages with that beginning that name a kind of certificate or a private identity.
const ARTIFACT_SIGNING_KINDS: &str = "1.3.6.1.4.1.311.97.1.";
/// SHA-256 of the public key of the root above that service's authorities, "Microsoft Identity
/// Verification Root Certificate Authority 2020". Windows does not count it among Microsoft's
/// own roots. Taken from the certificate Microsoft publishes at
/// <https://www.microsoft.com/pkiops/docs/repository.htm>.
const ARTIFACT_SIGNING_ROOT: &str =
    "dedb13bcde2375995a1c37bd68a7c4a82af5cbb9c4df821b62d5733009028f07";

/// How many signatures after the first are checked. Each check reads the whole file, and
/// anyone can add signatures to one, so their number is not left to the file.
const FURTHER_SIGNATURES: u32 = 3;

/// Checks who signed `file`, which was opened from `path`.
pub(crate) fn check(file: &LocalFile, path: &Path) -> Finding {
    let finding = check_program(file, path);
    let Some(package) = AppPackage::containing(path) else {
        return finding;
    };
    match finding {
        Finding::Unsigned => check_in_package(&package, file, path),
        // The publisher of a package never changes, while its programs may carry a signature
        // in one version and none in the next. So it is the one to go by.
        Finding::Verified(signers) => match check_in_package(&package, file, path) {
            Finding::Verified(publisher) => Finding::Verified(publisher.followed_by(signers)),
            _ => Finding::Verified(signers),
        },
        other => other,
    }
}

/// Checks the signature of `file` itself, as if it were in no package.
fn check_program(file: &LocalFile, path: &Path) -> Finding {
    let finding = check_own_signatures(file, path);
    // Any signature in the file, even a broken one, is what the file says of itself.
    if finding != Finding::Unsigned {
        return finding;
    }
    match CatalogEntry::find(file) {
        Ok(Some(entry)) => TrustCheck::of_catalog(entry, path).finding(),
        Ok(None) => Finding::Unsigned,
        Err(_) => Finding::Unknown(UnknownReason::CheckFailed),
    }
}

/// Checks the signature `package` has for `file`, one of its files.
///
/// A program the package does not vouch for is not called unsigned: Windows checked the
/// package when it was installed, and packages without such a catalog exist.
fn check_in_package(package: &AppPackage, file: &LocalFile, path: &Path) -> Finding {
    const NOT_COVERED: Finding = Finding::Unknown(UnknownReason::Packaged);

    let catalog = package.catalog();
    if LocalFile::open(&catalog).is_err() {
        return NOT_COVERED;
    }
    let check = match CatalogEntry::expected_in(&catalog, file) {
        Ok(Some(entry)) => TrustCheck::of_catalog(entry, path),
        Ok(None) => return NOT_COVERED,
        Err(_) => return Finding::Unknown(UnknownReason::CheckFailed),
    };
    match check.finding() {
        Finding::Verified(_) => check
            .certificate(0)
            .and_then(|certificate| certificate.subject())
            .map_or(Finding::Unknown(UnknownReason::CheckFailed), |publisher| {
                let name = package.publisher_name();
                Finding::Verified(Signers::of_catalog(
                    PackageSigner { publisher, name }.into(),
                ))
            }),
        Finding::Unsigned | Finding::Unknown(_) => NOT_COVERED,
        other => other,
    }
}

/// Checks the signatures inside `file`.
fn check_own_signatures(file: &LocalFile, path: &Path) -> Finding {
    let first = TrustCheck::of_file(file, path, 0);
    let further = first.further_signatures().min(FURTHER_SIGNATURES);
    combine(
        first.finding(),
        (1..=further).map(|index| TrustCheck::of_file(file, path, index).finding()),
    )
}

/// What the signatures of one file say together, given what each does.
///
/// Every signature covers the whole program, so one that is valid vouches for it whatever the
/// others are: publishers keep an outdated signature beside the current one for old systems,
/// and anyone can add another. Only a first signature that has been refused is not made up for.
/// Without a valid one, the first is what the file says of itself.
fn combine(first: Finding, further: impl Iterator<Item = Finding>) -> Finding {
    if matches!(first, Finding::Distrusted | Finding::Unsigned) {
        return first;
    }
    let verified =
        std::iter::once(first.clone())
            .chain(further)
            .filter_map(|finding| match finding {
                Finding::Verified(signers) => Some(signers.first().clone()),
                _ => None,
            });
    Signers::collect(verified).map_or(first, Finding::Verified)
}

/// What the result of a check says, before anything is read of the signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Verified,
    Expired,
    Unsigned,
    Invalid,
    Untrusted,
    Distrusted,
    Unknown,
}

/// Reads the result of `WinVerifyTrust`: what it returned, the thread's last error right after
/// it, and the errors of the certificate chain when it built one.
///
/// What an unlisted code means for the file is not documented, so it means nothing here.
fn classify(status: HRESULT, last_error: HRESULT, chain_errors: Option<u32>) -> Verdict {
    match status {
        HRESULT(0) => Verdict::Verified,
        // A file of a kind that cannot carry a signature.
        TRUST_E_SUBJECT_FORM_UNKNOWN => Verdict::Unsigned,
        // Also returned when the file could not be read; only the last error tells. See
        // <https://learn.microsoft.com/windows/win32/seccrypto/example-c-program--verifying-the-signature-of-a-pe-file>.
        TRUST_E_NOSIGNATURE => match last_error {
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
                Verdict::Unsigned
            }
            _ => Verdict::Unknown,
        },
        TRUST_E_BAD_DIGEST
        | TRUST_E_MALFORMED_SIGNATURE
        | TRUST_E_CERT_SIGNATURE
        | TRUST_E_NO_SIGNER_CERT
        | TRUST_E_COUNTER_SIGNER
        | TRUST_E_TIME_STAMP
        | CRYPT_E_BAD_MSG
        | CRYPT_E_ASN1_BADTAG
        | NTE_BAD_ALGID => Verdict::Invalid,
        TRUST_E_EXPLICIT_DISTRUST | CERT_E_REVOKED | CRYPT_E_REVOKED => Verdict::Distrusted,
        // One code for the whole chain. A certificate that is out of date and also untrusted
        // must not pass for one that is only out of date.
        CERT_E_EXPIRED => match chain_errors {
            Some(CERT_TRUST_IS_NOT_TIME_VALID) => Verdict::Expired,
            Some(errors)
                if errors & (CERT_TRUST_IS_EXPLICIT_DISTRUST | CERT_TRUST_IS_REVOKED) != 0 =>
            {
                Verdict::Distrusted
            }
            Some(errors) if errors & CERT_TRUST_IS_NOT_SIGNATURE_VALID != 0 => Verdict::Invalid,
            Some(_) => Verdict::Untrusted,
            None => Verdict::Unknown,
        },
        CERT_E_UNTRUSTEDROOT
        | CERT_E_UNTRUSTEDTESTROOT
        | CERT_E_UNTRUSTEDCA
        | CERT_E_CHAINING
        | CERT_E_WRONG_USAGE
        | CERT_E_PURPOSE
        | TRUST_E_BASIC_CONSTRAINTS
        | TRUST_E_SUBJECT_NOT_TRUSTED
        | CRYPT_E_SECURITY_SETTINGS => Verdict::Untrusted,
        _ => Verdict::Unknown,
    }
}

/// One finished check, with the state Windows keeps of it until it is dropped.
///
/// See <https://learn.microsoft.com/windows/win32/api/wintrust/nf-wintrust-winverifytrust> and
/// <https://learn.microsoft.com/windows/win32/api/wintrust/ns-wintrust-wintrust_data>.
struct TrustCheck<'file> {
    data: WINTRUST_DATA,
    /// Boxed like the subject, because Windows is given a pointer to it.
    signature: Box<WINTRUST_SIGNATURE_SETTINGS>,
    status: HRESULT,
    last_error: HRESULT,
    subject: Subject<'file>,
    _file: &'file LocalFile,
}

/// What is checked. All of it is boxed or in a vector, so nothing that Windows is given a
/// pointer to moves with the check.
enum Subject<'file> {
    File {
        information: Box<WINTRUST_FILE_INFO>,
        _path: Vec<u16>,
    },
    Catalog {
        information: Box<WINTRUST_CATALOG_INFO>,
        _path: Vec<u16>,
        _entry: CatalogEntry<'file>,
    },
}

impl Subject<'_> {
    /// The kind of subject, and the pointer to it.
    fn describe(&mut self) -> (WINTRUST_DATA_UNION_CHOICE, WINTRUST_DATA_0) {
        match self {
            Self::File { information, .. } => (
                WTD_CHOICE_FILE,
                WINTRUST_DATA_0 {
                    pFile: &raw mut **information,
                },
            ),
            Self::Catalog { information, .. } => (
                WTD_CHOICE_CATALOG,
                WINTRUST_DATA_0 {
                    pCatalog: &raw mut **information,
                },
            ),
        }
    }
}

impl<'file> TrustCheck<'file> {
    /// Checks the signature at `index` inside `file`, where the first one is 0.
    fn of_file(file: &'file LocalFile, path: &Path, index: u32) -> Self {
        let path = wide(path);
        let information = Box::new(WINTRUST_FILE_INFO {
            cbStruct: struct_size::<WINTRUST_FILE_INFO>(),
            pcwszFilePath: PCWSTR(path.as_ptr()),
            hFile: file.handle(),
            ..WINTRUST_FILE_INFO::default()
        });
        Self::run(
            file,
            Subject::File {
                information,
                _path: path,
            },
            index,
        )
    }

    /// Checks the catalog of `entry`, and that it lists the entry's file, which is at `path`.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/wintrust/ns-wintrust-wintrust_catalog_info>
    fn of_catalog(mut entry: CatalogEntry<'file>, path: &Path) -> Self {
        let file = entry.file;
        let path = wide(path);
        let information = Box::new(WINTRUST_CATALOG_INFO {
            cbStruct: struct_size::<WINTRUST_CATALOG_INFO>(),
            pcwszCatalogFilePath: PCWSTR(entry.catalog.as_ptr()),
            pcwszMemberTag: PCWSTR(entry.tag.as_ptr()),
            pcwszMemberFilePath: PCWSTR(path.as_ptr()),
            hMemberFile: file.handle(),
            pbCalculatedFileHash: entry.hash.as_mut_ptr(),
            cbCalculatedFileHash: u32::try_from(entry.hash.len()).unwrap_or(0),
            hCatAdmin: entry.administrator.handle(),
            ..WINTRUST_CATALOG_INFO::default()
        });
        Self::run(
            file,
            Subject::Catalog {
                information,
                _path: path,
                _entry: entry,
            },
            0,
        )
    }

    fn run(file: &'file LocalFile, subject: Subject<'file>, signature: u32) -> Self {
        let mut check = Self {
            data: WINTRUST_DATA {
                cbStruct: struct_size::<WINTRUST_DATA>(),
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
                    | WTD_REVOCATION_CHECK_NONE
                    | WTD_DISABLE_MD2_MD4,
                ..WINTRUST_DATA::default()
            },
            // <https://learn.microsoft.com/windows/win32/api/wintrust/ns-wintrust-wintrust_signature_settings>
            signature: Box::new(WINTRUST_SIGNATURE_SETTINGS {
                cbStruct: struct_size::<WINTRUST_SIGNATURE_SETTINGS>(),
                dwIndex: signature,
                dwFlags: WSS_VERIFY_SPECIFIC | WSS_GET_SECONDARY_SIG_COUNT,
                ..WINTRUST_SIGNATURE_SETTINGS::default()
            }),
            status: HRESULT(0),
            last_error: HRESULT(0),
            subject,
            _file: file,
        };
        check.status = HRESULT(check.act(WTD_STATEACTION_VERIFY));
        // The codes of the trust provider are set as they are, so they are not converted.
        // SAFETY: reads a value of the calling thread and has no requirements.
        check.last_error = HRESULT(unsafe { GetLastError() }.0.cast_signed());
        check
    }

    /// Has Windows check the file, or drop what it kept of the check.
    fn act(
        &mut self,
        action: windows::Win32::Security::WinTrust::WINTRUST_DATA_STATE_ACTION,
    ) -> i32 {
        self.data.dwStateAction = action;
        (self.data.dwUnionChoice, self.data.Anonymous) = self.subject.describe();
        self.data.pSignatureSettings = &raw mut *self.signature;
        let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `data` is initialized for what `subject` describes, and everything that points
        // to, the handles and the signature settings included, is valid for as long as `self`.
        // The window handle says there is no user to ask.
        unsafe {
            WinVerifyTrust(
                HWND(INVALID_HANDLE_VALUE.0),
                &raw mut policy,
                (&raw mut self.data).cast::<c_void>(),
            )
        }
    }

    /// How many signatures the subject has after its first one.
    fn further_signatures(&self) -> u32 {
        self.signature.cSecondarySigs
    }

    fn finding(&self) -> Finding {
        match classify(self.status, self.last_error, self.chain_errors()) {
            Verdict::Verified => self.signer().map(|signer| {
                Finding::Verified(match self.subject {
                    Subject::File { .. } => signer.into(),
                    Subject::Catalog { .. } => Signers::of_catalog(signer),
                })
            }),
            Verdict::Expired => self.signer().map(Finding::Expired),
            Verdict::Unsigned => Some(Finding::Unsigned),
            Verdict::Invalid => Some(Finding::Invalid),
            Verdict::Untrusted => Some(Finding::Untrusted),
            Verdict::Distrusted => Some(Finding::Distrusted),
            Verdict::Unknown => None,
        }
        .unwrap_or(Finding::Unknown(UnknownReason::CheckFailed))
    }

    /// The first signer of the file or its catalog, with the certificates Windows found for it.
    fn provider_signer(&self) -> Option<&CRYPT_PROVIDER_SGNR> {
        let state: HANDLE = self.data.hWVTStateData;
        if state.is_invalid() {
            return None;
        }
        // <https://learn.microsoft.com/windows/win32/api/wintrust/nf-wintrust-wthelperprovdatafromstatedata>
        // SAFETY: `state` is what the check returned, and it is open until `self` is dropped.
        let provider = unsafe { WTHelperProvDataFromStateData(state) };
        if provider.is_null() {
            return None;
        }
        // <https://learn.microsoft.com/windows/win32/api/wintrust/nf-wintrust-wthelpergetprovsignerfromchain>
        // SAFETY: `provider` is the data of that state and not null.
        let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, false, 0) };
        // SAFETY: it is null or part of the state, which lives until `self` is dropped, and
        // nothing writes to it until then.
        unsafe { signer.as_ref() }
    }

    /// The certificate chain that was built for the first signer.
    fn chain(&self) -> Option<&CERT_CHAIN_CONTEXT> {
        // SAFETY: null, or part of the state that lives until `self` is dropped.
        unsafe { self.provider_signer()?.pChainContext.as_ref() }
    }

    fn chain_errors(&self) -> Option<u32> {
        self.chain().map(|chain| chain.TrustStatus.dwErrorStatus)
    }

    /// The first signer's certificate at `depth`: its own at 0, its issuer's at 1.
    fn certificate(&self, depth: u32) -> Option<Certificate<'_>> {
        let signer = self.provider_signer()?;
        if depth >= signer.csCertChain || signer.pasCertChain.is_null() {
            return None;
        }
        // SAFETY: the array has `csCertChain` elements, more than `depth`, and is part of the
        // state that lives until `self` is dropped.
        let element = unsafe { &*signer.pasCertChain.add(usize::try_from(depth).ok()?) };
        // SAFETY: null, or a certificate the same state keeps open.
        unsafe { element.pCert.as_ref() }.map(Certificate)
    }

    /// `None` when the certificates cannot be read, and then the signer is not known.
    fn signer(&self) -> Option<Signer> {
        let own = self.certificate(0)?;
        // A certificate that is its own authority has nobody above it.
        let issuer = self.certificate(1);
        let jurisdiction: Vec<String> = JURISDICTION
            .iter()
            .filter_map(|&part| own.subject_part(part))
            .collect();
        let root = self.certificate(self.provider_signer()?.csCertChain.checked_sub(1)?)?;
        let signer = WindowsSigner {
            organization: own.subject_part(szOID_ORGANIZATION_NAME),
            common_name: own.subject_part(szOID_COMMON_NAME),
            country: own.subject_part(szOID_COUNTRY_NAME),
            registration_number: own.subject_part(szOID_DEVICE_SERIAL_NUMBER),
            jurisdiction: (!jurisdiction.is_empty()).then(|| jurisdiction.join(", ")),
            artifact_signing_profile: artifact_signing_profile(
                &own.key_usages()?,
                &root.key_hash()?,
            ),
            microsoft_root: self.chain().is_some_and(has_microsoft_root),
            issuer_key: issuer.as_ref().unwrap_or(&own).key_hash()?,
            own_key: own.key_hash()?,
        };
        Some(signer.into())
    }
}

impl Drop for TrustCheck<'_> {
    fn drop(&mut self) {
        // It can only fail for want of a state, and then there is nothing to release.
        self.act(WTD_STATEACTION_CLOSE);
    }
}

/// The usage among `usages` that names an Artifact Signing certificate profile.
///
/// Any authority could write these usages into a certificate, so they count only under the root
/// that service's own authorities are under. `root_key` is the hash of the root's key.
fn artifact_signing_profile(usages: &[String], root_key: &str) -> Option<String> {
    let public = usages.iter().any(|usage| usage == ARTIFACT_SIGNING_PUBLIC);
    if root_key != ARTIFACT_SIGNING_ROOT || !public {
        return None;
    }
    usages
        .iter()
        .find(|usage| {
            usage.starts_with(ARTIFACT_SIGNING) && !usage.starts_with(ARTIFACT_SIGNING_KINDS)
        })
        .cloned()
}

/// Whether `chain` ends at one of Microsoft's own production roots: those Windows is signed
/// under, or, asked for by a flag, the one Microsoft's applications are.
fn has_microsoft_root(chain: &CERT_CHAIN_CONTEXT) -> bool {
    [
        CERT_CHAIN_POLICY_FLAGS(0),
        MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
    ]
    .into_iter()
    .any(|flags| meets_microsoft_root_policy(chain, flags))
}

/// <https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-certverifycertificatechainpolicy>
fn meets_microsoft_root_policy(chain: &CERT_CHAIN_CONTEXT, flags: CERT_CHAIN_POLICY_FLAGS) -> bool {
    let policy = CERT_CHAIN_POLICY_PARA {
        cbSize: struct_size::<CERT_CHAIN_POLICY_PARA>(),
        dwFlags: flags,
        ..CERT_CHAIN_POLICY_PARA::default()
    };
    let mut status = CERT_CHAIN_POLICY_STATUS {
        cbSize: struct_size::<CERT_CHAIN_POLICY_STATUS>(),
        ..CERT_CHAIN_POLICY_STATUS::default()
    };
    // SAFETY: the policy is a predefined one that takes no extra data, `chain` is a live
    // context, and both structures have their sizes set and outlive the call.
    let checked = unsafe {
        CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_MICROSOFT_ROOT,
            chain,
            &raw const policy,
            &raw mut status,
        )
    };
    // The call succeeds whatever the answer, which is in the status.
    checked.as_bool() && status.dwError == 0
}

/// Which text to make of a certificate's subject.
enum NameFormat {
    /// All of it, written in this style.
    Whole(u32),
    /// The value of one attribute, given by its NUL-terminated identifier.
    Part(PCSTR),
}

/// A certificate the state of a check keeps open.
struct Certificate<'check>(&'check CERT_CONTEXT);

impl Certificate<'_> {
    /// The whole subject, spelled as the manifest of an app package spells its publisher.
    fn subject(&self) -> Option<String> {
        self.name(&NameFormat::Whole(
            CERT_X500_NAME_STR.0 | CERT_NAME_STR_REVERSE_FLAG,
        ))
    }

    /// The value the subject's name holds for `attribute`, if it has one.
    fn subject_part(&self, attribute: PCSTR) -> Option<String> {
        self.name(&NameFormat::Part(attribute))
    }

    /// <https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-certgetnamestringw>
    fn name(&self, format: &NameFormat) -> Option<String> {
        let (kind, parameter) = match format {
            NameFormat::Whole(style) => (CERT_NAME_RDN_TYPE, (&raw const *style).cast::<c_void>()),
            NameFormat::Part(attribute) => {
                (CERT_NAME_ATTR_TYPE, attribute.as_ptr().cast::<c_void>())
            }
        };
        let read = |buffer: Option<&mut [u16]>| {
            // SAFETY: the certificate is open, `parameter` is what this kind of name takes and
            // outlives the call, and the binding passes the buffer's length.
            unsafe {
                CertGetNameStringW(
                    self.0,
                    kind,
                    CERT_NAME_DISABLE_IE4_UTF8_FLAG,
                    Some(parameter),
                    buffer,
                )
            }
        };
        // Both counts include the terminating NUL, which is all there is of a missing value.
        let mut buffer = vec![0; usize::try_from(read(None)).ok()?];
        let written = usize::try_from(read(Some(&mut buffer))).ok()?;
        let text = String::from_utf16(buffer.get(..written.checked_sub(1)?)?).ok()?;
        let text = text.trim();
        (!text.is_empty()).then(|| text.to_owned())
    }

    /// SHA-256 of the certificate's public key, in the form a certificate stores it.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptencodeobjectex>
    fn key_hash(&self) -> Option<String> {
        // SAFETY: null, or part of the open certificate.
        let key = unsafe { &self.0.pCertInfo.as_ref()?.SubjectPublicKeyInfo };
        let encode = |buffer: Option<*mut c_void>, size: &mut u32| {
            // SAFETY: `X509_PUBLIC_KEY_INFO` takes a `CERT_PUBLIC_KEY_INFO`, which `key` is, and
            // `size` holds the length of the buffer, or the buffer is absent.
            unsafe {
                CryptEncodeObjectEx(
                    X509_ASN_ENCODING,
                    X509_PUBLIC_KEY_INFO,
                    (&raw const *key).cast::<c_void>(),
                    CRYPT_ENCODE_OBJECT_FLAGS(0),
                    None,
                    buffer,
                    size,
                )
            }
            .ok()
        };
        let mut size = 0;
        encode(None, &mut size)?;
        let mut encoded = vec![0_u8; usize::try_from(size).ok()?];
        encode(Some(encoded.as_mut_ptr().cast::<c_void>()), &mut size)?;
        let encoded = encoded.get(..usize::try_from(size).ok()?)?;
        Some(HEXLOWER.encode(&Sha256::digest(encoded)))
    }

    /// What the certificate says its key is for. `None` when that cannot be read.
    ///
    /// Only the certificate itself is asked: the usages this computer's stores may add to it
    /// are not the authority's word.
    /// <https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-certgetenhancedkeyusage>
    fn key_usages(&self) -> Option<Vec<String>> {
        let read = |usage: Option<*mut CTL_USAGE>, size: &mut u32| {
            // SAFETY: the certificate is open, and `size` holds the length of the buffer, or the
            // buffer is absent.
            unsafe {
                CertGetEnhancedKeyUsage(self.0, CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG.0, usage, size)
            }
        };
        let mut size = 0;
        if read(None, &mut size).is_err() {
            // A certificate need not have any.
            return Some(Vec::new());
        }
        // The structure is followed by what it points to. Words align it.
        let words = usize::try_from(size).ok()?.div_ceil(size_of::<usize>());
        let mut buffer = vec![0_usize; words.max(size_of::<CTL_USAGE>() / size_of::<usize>())];
        let usage = buffer.as_mut_ptr().cast::<CTL_USAGE>();
        read(Some(usage), &mut size).ok()?;
        // SAFETY: the call filled in the structure, which the buffer is large enough and
        // aligned for.
        let usage = unsafe { &*usage };
        let count = usize::try_from(usage.cUsageIdentifier).ok()?;
        if count == 0 || usage.rgpszUsageIdentifier.is_null() {
            return Some(Vec::new());
        }
        // SAFETY: the structure says it has `count` identifiers there, inside `buffer`.
        let identifiers = unsafe { std::slice::from_raw_parts(usage.rgpszUsageIdentifier, count) };
        identifiers
            .iter()
            .map(|identifier| {
                // SAFETY: each is a NUL-terminated string inside `buffer`.
                let identifier = unsafe { CStr::from_ptr(identifier.0.cast()) };
                identifier.to_str().ok().map(str::to_owned)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use windows::Win32::Foundation::E_ACCESSDENIED;
    use windows::Win32::Security::Cryptography::{
        CERT_TRUST_IS_PARTIAL_CHAIN, CERT_TRUST_IS_UNTRUSTED_ROOT,
    };

    use super::*;

    const EXPIRED: u32 = CERT_TRUST_IS_NOT_TIME_VALID;

    /// The kernel's image carries its signature itself, unlike most of Windows.
    fn kernel() -> PathBuf {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        Path::new(&root).join(r"System32\ntoskrnl.exe")
    }

    fn check_file(path: &Path) -> Finding {
        check(&LocalFile::open(path).expect("open"), path)
    }

    /// Checks a copy of the kernel's image that `damage` has been done to.
    fn check_damaged(damage: impl FnOnce(&mut Vec<u8>)) -> Finding {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("copy.exe");
        let mut image = std::fs::read(kernel()).expect("read");
        damage(&mut image);
        std::fs::write(&path, image).expect("write");
        check_file(&path)
    }

    /// Where the PE header says the signature is: its offset and size.
    fn signature_range(image: &[u8]) -> std::ops::Range<usize> {
        let number = |at: usize| {
            let bytes = image[at..at + 4].try_into().expect("four bytes");
            usize::try_from(u32::from_le_bytes(bytes)).expect("an offset")
        };
        // The fifth data directory of a 64-bit image.
        let directory = number(0x3c) + 24 + 112 + 4 * 8;
        let start = number(directory);
        start..start + number(directory + 4)
    }

    #[test]
    fn a_signed_program_names_its_publisher() {
        let Finding::Verified(signers) = check_file(&kernel()) else {
            panic!("the kernel is {}", check_file(&kernel()));
        };
        assert_eq!(signers.to_string(), "Microsoft Corporation");
        assert!(signers.in_file());
        let key = signers.first().to_key();
        assert!(key.contains(r#""microsoft_root":true"#), "{key}");
        assert_eq!(check_damaged(|_| {}), Finding::Verified(signers));
    }

    #[test]
    fn a_signature_that_is_not_there_is_no_valid_one() {
        let path = kernel();
        let file = LocalFile::open(&path).expect("open");
        let count = TrustCheck::of_file(&file, &path, 0).further_signatures();
        let beyond = TrustCheck::of_file(&file, &path, count + 1).finding();
        assert!(!matches!(beyond, Finding::Verified(_)), "{beyond}");
    }

    #[test]
    fn a_valid_signature_is_enough_unless_the_first_was_refused() {
        let signer = |name: &str| -> Signer {
            WindowsSigner {
                organization: Some(name.to_owned()),
                ..WindowsSigner::default()
            }
            .into()
        };
        let by = |name: &str| Finding::Verified(signer(name).into());
        let both = Finding::Verified(
            Signers::collect([signer("Contoso"), signer("Fabrikam")]).expect("two"),
        );
        for (first, further, expected) in [
            (by("Contoso"), vec![], by("Contoso")),
            (by("Contoso"), vec![by("Fabrikam")], both.clone()),
            (
                by("Contoso"),
                vec![Finding::Invalid, by("Fabrikam"), Finding::Untrusted],
                both,
            ),
            (Finding::Untrusted, vec![by("Contoso")], by("Contoso")),
            (Finding::Invalid, vec![by("Contoso")], by("Contoso")),
            (
                Finding::Distrusted,
                vec![by("Contoso")],
                Finding::Distrusted,
            ),
            (
                Finding::Untrusted,
                vec![Finding::Invalid],
                Finding::Untrusted,
            ),
        ] {
            assert_eq!(
                combine(first.clone(), further.clone().into_iter()),
                expected,
                "{first} and {further:?}"
            );
        }
    }

    #[test]
    fn a_program_changed_after_it_was_signed_is_not_verified() {
        assert_eq!(
            check_damaged(|image| image[0x1000] ^= 1),
            Finding::Invalid,
            "one bit"
        );
        // The signature has to be the last thing in the file to be found.
        assert_eq!(
            check_damaged(|image| image.extend([0; 64])),
            Finding::Unsigned,
            "something added"
        );
    }

    /// The image is changed as well, because Windows has a second signature of its kernel in a
    /// catalog and falls back on it.
    #[test]
    fn a_damaged_signature_is_not_a_missing_one() {
        let finding = check_damaged(|image| {
            let signature = signature_range(image);
            // Past the length, revision and type that come before the signature itself.
            image[signature.start + 8..signature.end].fill(0);
            image[0x1000] ^= 1;
        });
        assert_eq!(finding, Finding::Invalid);
    }

    /// Windows signs `where.exe` only in a catalog, like most of what it brings.
    fn listed_program() -> PathBuf {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        Path::new(&root).join(r"System32\where.exe")
    }

    #[test]
    fn a_program_listed_in_a_catalog_is_signed_by_whoever_signed_that() {
        let path = listed_program();
        let file = LocalFile::open(&path).expect("open");
        assert_eq!(
            TrustCheck::of_file(&file, &path, 0).finding(),
            Finding::Unsigned
        );
        let Finding::Verified(signers) = check(&file, &path) else {
            panic!("{} is {}", path.display(), check(&file, &path));
        };
        assert_eq!(signers.to_string(), "Microsoft Corporation");
        assert!(!signers.in_file());
    }

    #[test]
    fn a_script_is_signed_as_a_program_is() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let signed = Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\Examples\profile.ps1");
        let Finding::Verified(signers) = check_file(&signed) else {
            panic!("{} is {}", signed.display(), check_file(&signed));
        };
        assert_eq!(signers.to_string(), "Microsoft Corporation");

        let dir = tempfile::tempdir().expect("tempdir");
        let unsigned = dir.path().join("test.ps1");
        std::fs::write(&unsigned, "Write-Output 1").expect("write");
        assert_eq!(check_file(&unsigned), Finding::Unsigned);
    }

    /// The catalog lists what is in the file, so a copy elsewhere is as good, and one that was
    /// changed is not in it.
    #[test]
    fn a_catalog_vouches_for_contents_and_not_for_a_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = dir.path().join("where.exe");
        let mut image = std::fs::read(listed_program()).expect("read");
        std::fs::write(&copy, &image).expect("write");
        assert!(matches!(check_file(&copy), Finding::Verified(_)));

        image[0x1000] ^= 1;
        std::fs::write(&copy, &image).expect("write");
        assert_eq!(check_file(&copy), Finding::Unsigned);
    }

    #[test]
    fn an_entry_the_catalog_does_not_have_fails_its_check() {
        let path = listed_program();
        let file = LocalFile::open(&path).expect("open");
        let mut entry = CatalogEntry::find(&file)
            .expect("search")
            .expect("an entry");
        entry.hash[0] ^= 1;
        let finding = TrustCheck::of_catalog(entry, &path).finding();
        assert!(!matches!(finding, Finding::Verified(_)), "{finding}");
    }

    /// An entry in a catalog that is named, not found, is checked against that catalog.
    #[test]
    fn a_named_catalog_vouches_only_for_what_it_lists() {
        let path = listed_program();
        let file = LocalFile::open(&path).expect("open");
        let listing = CatalogEntry::find(&file)
            .expect("search")
            .expect("an entry")
            .catalog;
        let listing = PathBuf::from(String::from_utf16_lossy(&listing[..listing.len() - 1]));
        let finding = |path: &Path| {
            let file = LocalFile::open(path).expect("open");
            let entry = CatalogEntry::expected_in(&listing, &file)
                .expect("hash")
                .expect("an entry");
            TrustCheck::of_catalog(entry, path).finding()
        };
        assert!(matches!(finding(&path), Finding::Verified(_)));
        let unlisted = std::env::current_exe().expect("this program");
        let finding = finding(&unlisted);
        assert!(!matches!(finding, Finding::Verified(_)), "{finding}");
    }

    #[test]
    fn a_subject_is_spelled_as_a_package_spells_its_publisher() {
        let path = kernel();
        let file = LocalFile::open(&path).expect("open");
        let check = TrustCheck::of_file(&file, &path, 0);
        let subject = check.certificate(0).expect("a certificate").subject();
        assert_eq!(
            subject.as_deref(),
            Some("CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US")
        );
    }

    /// The path is only a name here. If Windows opened it again, it could be led elsewhere
    /// between the two.
    #[test]
    fn the_file_that_was_opened_is_the_one_checked() {
        let file = LocalFile::open(&kernel()).expect("open");
        let finding = check(&file, Path::new(r"C:\there is no such file.exe"));
        assert!(matches!(finding, Finding::Verified(_)), "{finding}");
    }

    #[test]
    fn a_certificate_only_out_of_date_is_told_from_an_untrusted_one() {
        for (errors, expected) in [
            (Some(EXPIRED), Verdict::Expired),
            (
                Some(EXPIRED | CERT_TRUST_IS_UNTRUSTED_ROOT),
                Verdict::Untrusted,
            ),
            (
                Some(EXPIRED | CERT_TRUST_IS_PARTIAL_CHAIN),
                Verdict::Untrusted,
            ),
            (
                Some(EXPIRED | CERT_TRUST_IS_EXPLICIT_DISTRUST),
                Verdict::Distrusted,
            ),
            (
                Some(EXPIRED | CERT_TRUST_IS_NOT_SIGNATURE_VALID),
                Verdict::Invalid,
            ),
            (None, Verdict::Unknown),
        ] {
            assert_eq!(
                classify(CERT_E_EXPIRED, HRESULT(0), errors),
                expected,
                "{errors:x?}"
            );
        }
    }

    #[test]
    fn a_failed_check_says_nothing_of_the_signature() {
        for (status, last_error, expected) in [
            (HRESULT(0), E_ACCESSDENIED, Verdict::Verified),
            (TRUST_E_NOSIGNATURE, TRUST_E_NOSIGNATURE, Verdict::Unsigned),
            (
                TRUST_E_NOSIGNATURE,
                TRUST_E_SUBJECT_FORM_UNKNOWN,
                Verdict::Unsigned,
            ),
            (TRUST_E_NOSIGNATURE, E_ACCESSDENIED, Verdict::Unknown),
            (TRUST_E_NOSIGNATURE, HRESULT(0), Verdict::Unknown),
            (TRUST_E_SUBJECT_FORM_UNKNOWN, HRESULT(0), Verdict::Unsigned),
            (TRUST_E_PROVIDER_UNKNOWN, HRESULT(0), Verdict::Unknown),
            (E_ACCESSDENIED, HRESULT(0), Verdict::Unknown),
            (CRYPT_E_BAD_MSG, HRESULT(0), Verdict::Invalid),
            (TRUST_E_BAD_DIGEST, HRESULT(0), Verdict::Invalid),
            (CERT_E_UNTRUSTEDROOT, HRESULT(0), Verdict::Untrusted),
            (TRUST_E_EXPLICIT_DISTRUST, HRESULT(0), Verdict::Distrusted),
        ] {
            assert_eq!(classify(status, last_error, None), expected, "{status:?}");
        }
    }

    #[test]
    fn only_a_profile_under_the_services_own_root_is_one() {
        const PROFILE: &str = "1.3.6.1.4.1.311.97.990309390.766961637.194916062.941502583";
        let usages =
            |list: &[&str]| -> Vec<String> { list.iter().map(|&usage| usage.to_owned()).collect() };
        let public = usages(&["1.3.6.1.5.5.7.3.3", ARTIFACT_SIGNING_PUBLIC, PROFILE]);
        assert_eq!(
            artifact_signing_profile(&public, ARTIFACT_SIGNING_ROOT).as_deref(),
            Some(PROFILE)
        );
        assert_eq!(artifact_signing_profile(&public, "another root"), None);
        for other in [
            usages(&["1.3.6.1.5.5.7.3.3"]),
            usages(&[PROFILE]),
            usages(&[ARTIFACT_SIGNING_PUBLIC]),
            usages(&[
                ARTIFACT_SIGNING_PUBLIC,
                "1.3.6.1.4.1.311.97.1.3.1.29433.35007",
            ]),
        ] {
            assert_eq!(
                artifact_signing_profile(&other, ARTIFACT_SIGNING_ROOT),
                None,
                "{other:?}"
            );
        }
    }
}
