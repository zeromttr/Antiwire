//! One download of the official `WinDivert` 2.2.2 package.
//!
//! Flow accounting and the DNS divert both load this DLL. The install is serialized
//! so a second caller waits and then reuses the files instead of downloading again.
//! The archive comes from <https://reqrypt.org/download/WinDivert-2.2.2-A.zip>.
//!
//! The application names the directory the package is kept under
//! ([`crate::enable_windivert`]), and this version's files go into a directory of their
//! own there.
//!
//! The archive is checked and unpacked in memory, and only the x64 DLL and driver
//! are written to disk. Windows Defender has flagged the archive itself
//! (`Misleading:Win32/Malgent!AMTB`), not the DLL or driver, and nothing reads it
//! once they are out.

use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::HEXLOWER;
use digest_io::IoWrapper;
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::ERROR_SHARING_VIOLATION;

use crate::divert_error::DivertError;

const PACKAGE_URL: &str = "https://reqrypt.org/download/WinDivert-2.2.2-A.zip";
/// The SHA-256 of the official archive and of the two files taken from it.
const OFFICIAL: Pinned = Pinned {
    archive: "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15",
    dll: "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
    sys: "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
};
const ZIP_DLL: &str = "WinDivert-2.2.2-A/x64/WinDivert.dll";
const ZIP_SYS: &str = "WinDivert-2.2.2-A/x64/WinDivert64.sys";
/// The archive earlier versions saved beside the DLL and driver, and left there.
const LEFTOVER_ARCHIVE: &str = "WinDivert-2.2.2-A.zip";
/// The directory of this version's files under the application's package directory. Each
/// version has its own, so none finds, or overwrites, the files of another.
const VERSION_DIRECTORY: &str = "2.2.2-A";

/// Flow tracking and the DNS divert both wait on the install lock, so a stalled
/// server must not hold it for long.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// The official archive is well under 1 MiB; a much larger body is not it.
const MAX_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024;

static INSTALL: Mutex<()> = Mutex::new(());

/// The SHA-256 hashes, in lowercase hex, a package is checked against.
struct Pinned {
    archive: &'static str,
    dll: &'static str,
    sys: &'static str,
}

/// The checked official x64 DLL and driver, held open against replacement.
#[derive(Debug)]
pub(crate) struct VerifiedPackage {
    /// This version's own directory, under the one `WinDivert` was turned on with.
    pub(crate) directory: PathBuf,
    /// The DLL and the driver, open without write or delete sharing. Keep them for as
    /// long as either is loaded: the directory is writable by the interactive user,
    /// and the files cannot change between their check and their load while held.
    pub(crate) files: (fs::File, fs::File),
}

/// The checked official x64 DLL and driver in this version's own directory under
/// `package_directory`, locked as they were verified. The files are fetched into it
/// unless both are already there and verify.
///
/// Compiled only for `x86_64` (see `lib.rs`): `WinDivert` 2.2.2 has no ARM64 driver.
/// Its one caller, `Divert::open`, refuses first while `WinDivert` is turned off, so
/// nothing is fetched then, and passes the directory `WinDivert` was turned on with, which
/// [`crate::enable_windivert`] took only as an absolute path.
///
/// # Errors
///
/// A download that failed can pass, as can a file another handle holds open for writing.
/// A package that does not match its hash is the same package at the next try, so it
/// lasts, and is not fetched again.
pub(crate) fn ensure_official_package(
    package_directory: &Path,
) -> Result<VerifiedPackage, DivertError> {
    let _guard = INSTALL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    ensure_unlocked(
        version_directory(package_directory),
        &OFFICIAL,
        download_official_archive,
    )
}

/// Where this version's DLL and driver are kept under `package_directory`.
fn version_directory(package_directory: &Path) -> PathBuf {
    package_directory.join(VERSION_DIRECTORY)
}

/// Why a package's files could not be locked as verified.
enum Unverified {
    /// Another handle may write the file, so it cannot be locked now. It can be later.
    InUse(String),
    /// The file is missing, unreadable, or not the pinned one.
    Wrong(String),
}

/// Opens both files without write or delete sharing, then checks them.
fn lock_files(directory: &Path, pinned: &Pinned) -> Result<(fs::File, fs::File), Unverified> {
    let dll = lock_verified_file(&directory.join("WinDivert.dll"), pinned.dll)?;
    let driver = lock_verified_file(&directory.join("WinDivert64.sys"), pinned.sys)?;
    Ok((dll, driver))
}

fn lock_verified_file(path: &Path, expected_hash: &str) -> Result<fs::File, Unverified> {
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|error| {
            let detail = format!("open {}: {error}", path.display());
            // Sharing only reads conflicts with another handle's write access, and
            // CreateFileW then fails with ERROR_SHARING_VIOLATION:
            // https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew
            if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0.cast_signed()) {
                Unverified::InUse(detail)
            } else {
                Unverified::Wrong(detail)
            }
        })?;
    let mut hasher = IoWrapper(Sha256::new());
    std::io::copy(&mut file, &mut hasher).map_err(|error| Unverified::Wrong(error.to_string()))?;
    if HEXLOWER.encode(&hasher.0.finalize()) != expected_hash {
        return Err(Unverified::Wrong(format!(
            "{} does not match the official SHA-256",
            path.display()
        )));
    }
    Ok(file)
}

/// Each file is hashed once, through the handle that then holds it.
fn ensure_unlocked(
    directory: PathBuf,
    pinned: &Pinned,
    download: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<VerifiedPackage, DivertError> {
    remove_leftover_archive(&directory);
    match lock_files(&directory, pinned) {
        Ok(files) => return Ok(VerifiedPackage { directory, files }),
        Err(Unverified::InUse(detail)) => return Err(DivertError::passing(detail)),
        Err(Unverified::Wrong(_)) => {}
    }
    fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let archive = download().map_err(DivertError::passing)?;
    if sha256_hex(&archive) != pinned.archive {
        return Err(DivertError::lasting(format!(
            "WinDivert archive from {PACKAGE_URL} did not match the official SHA-256"
        )));
    }
    extract_official_files(&archive, &directory)?;
    match lock_files(&directory, pinned) {
        Ok(files) => Ok(VerifiedPackage { directory, files }),
        Err(Unverified::InUse(detail)) => Err(DivertError::passing(detail)),
        Err(Unverified::Wrong(detail)) => {
            let _ = fs::remove_file(directory.join("WinDivert.dll"));
            let _ = fs::remove_file(directory.join("WinDivert64.sys"));
            Err(DivertError::lasting(format!(
                "extracted WinDivert files did not match the official SHA-256: {detail}"
            )))
        }
    }
}

/// Deletes an archive an earlier version left beside the DLL and driver. Best
/// effort: antivirus may already have removed it.
fn remove_leftover_archive(directory: &Path) {
    let _ = fs::remove_file(directory.join(LEFTOVER_ARCHIVE));
}

/// Downloads the archive into memory, trusting the Windows certificate store and
/// honouring proxy environment variables and the Windows proxy settings.
fn download_official_archive() -> Result<Vec<u8>, String> {
    #[expect(
        deprecated,
        reason = "deprecated only for lacking post-quantum key exchange, which needs aws-lc-rs"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(DOWNLOAD_TIMEOUT))
            .tls_config(tls)
            .build(),
    );
    agent
        .get(PACKAGE_URL)
        .call()
        .and_then(|mut response| {
            response
                .body_mut()
                .with_config()
                .limit(MAX_ARCHIVE_BYTES)
                .read_to_vec()
        })
        .map_err(|error| format!("download of {PACKAGE_URL} failed: {error}"))
}

/// Writes the x64 DLL and driver out of the verified `archive`, which stays in
/// memory.
fn extract_official_files(archive: &[u8], directory: &Path) -> Result<(), String> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(archive))
        .map_err(|error| format!("read the WinDivert archive: {error}"))?;
    for (entry, file_name) in [(ZIP_DLL, "WinDivert.dll"), (ZIP_SYS, "WinDivert64.sys")] {
        let mut source = archive
            .by_name(entry)
            .map_err(|error| format!("WinDivert archive entry {entry}: {error}"))?;
        let destination = directory.join(file_name);
        let mut output = fs::File::create(&destination)
            .map_err(|error| format!("create {}: {error}", destination.display()))?;
        std::io::copy(&mut source, &mut output)
            .map_err(|error| format!("extract {entry}: {error}"))?;
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in archive laid out like the official one.
    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, contents) in entries {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .expect("start entry");
            std::io::Write::write_all(&mut writer, contents).expect("write entry");
        }
        writer.finish().expect("finish archive").into_inner()
    }

    /// The names of the files in `directory`, sorted.
    fn files_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// The regression this guards: the archive was saved beside the files and
    /// left there, where Windows Defender flagged it. Only the DLL and driver
    /// reach the disk.
    #[test]
    fn extraction_writes_only_the_x64_dll_and_driver() {
        let directory = tempdir();
        let package = archive(&[
            (ZIP_DLL, b"dll bytes"),
            (ZIP_SYS, b"driver bytes"),
            ("WinDivert-2.2.2-A/x86/WinDivert.dll", b"wrong architecture"),
        ]);
        extract_official_files(&package, &directory).expect("extract");
        assert_eq!(files_in(&directory), ["WinDivert.dll", "WinDivert64.sys"]);
        assert_eq!(
            fs::read(directory.join("WinDivert.dll")).expect("dll"),
            b"dll bytes"
        );
        assert_eq!(
            fs::read(directory.join("WinDivert64.sys")).expect("driver"),
            b"driver bytes"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn extraction_fails_when_an_expected_file_is_missing() {
        let directory = tempdir();
        let package = archive(&[(ZIP_DLL, b"dll bytes")]);
        let error = extract_official_files(&package, &directory).expect_err("missing driver");
        assert!(error.contains(ZIP_SYS), "{error}");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn an_archive_an_earlier_version_left_is_removed() {
        let directory = tempdir();
        fs::write(directory.join(LEFTOVER_ARCHIVE), b"old archive").expect("leftover");
        fs::write(directory.join("WinDivert.dll"), b"dll bytes").expect("dll");

        remove_leftover_archive(&directory);
        remove_leftover_archive(&directory);

        assert_eq!(files_in(&directory), ["WinDivert.dll"]);
        let _ = fs::remove_dir_all(&directory);
    }

    /// The files of the pinned version are kept where they were kept while this crate
    /// chose the whole path: in `2.2.2-A` under the directory it is given. An application
    /// that names the directory this crate used to choose finds the package it installed
    /// then.
    #[test]
    fn this_versions_files_are_kept_in_a_directory_of_their_own_under_the_one_given() {
        assert_eq!(
            version_directory(Path::new(r"C:\ProgramData\Example\windivert")),
            Path::new(r"C:\ProgramData\Example\windivert\2.2.2-A")
        );
        // The directory is named for the version the archive, and its hashes, are of.
        for entry in [ZIP_DLL, ZIP_SYS] {
            assert!(
                entry.starts_with(&format!("WinDivert-{VERSION_DIRECTORY}/")),
                "{entry}"
            );
        }
    }

    /// A stand-in package: its archive, and the hashes it is pinned to.
    fn stand_in() -> (Vec<u8>, Pinned) {
        let package = archive(&[(ZIP_DLL, b"dll bytes"), (ZIP_SYS, b"driver bytes")]);
        let leak = |hash: String| -> &'static str { Box::leak(hash.into_boxed_str()) };
        let pinned = Pinned {
            archive: leak(sha256_hex(&package)),
            dll: leak(sha256_hex(b"dll bytes")),
            sys: leak(sha256_hex(b"driver bytes")),
        };
        (package, pinned)
    }

    /// Installs into `directory`, counting the downloads.
    fn install(
        directory: &Path,
        pinned: &Pinned,
        archive: &[u8],
        downloads: &mut usize,
    ) -> Result<(fs::File, fs::File), DivertError> {
        let package = ensure_unlocked(directory.to_path_buf(), pinned, || {
            *downloads += 1;
            Ok(archive.to_vec())
        })?;
        assert_eq!(package.directory, directory);
        Ok(package.files)
    }

    /// The package is fetched once, then found in place. While it is in use its files
    /// cannot be replaced, and a file changed while it was not is fetched again.
    #[test]
    fn a_package_is_fetched_once_and_its_files_are_locked_while_in_use() {
        let directory = tempdir().join("package");
        let (package, pinned) = stand_in();
        let mut downloads = 0;

        let held = install(&directory, &pinned, &package, &mut downloads).expect("install");
        assert_eq!(downloads, 1);
        assert!(fs::write(directory.join("WinDivert.dll"), b"swapped").is_err());
        assert!(fs::remove_file(directory.join("WinDivert64.sys")).is_err());
        drop(held);

        drop(install(&directory, &pinned, &package, &mut downloads).expect("in place"));
        assert_eq!(downloads, 1, "a verified package is not fetched again");

        fs::write(directory.join("WinDivert.dll"), b"tampered").expect("tamper");
        drop(install(&directory, &pinned, &package, &mut downloads).expect("refetch"));
        assert_eq!(downloads, 2);
        assert_eq!(
            fs::read(directory.join("WinDivert.dll")).expect("dll"),
            b"dll bytes"
        );
        let _ = fs::remove_dir_all(directory.parent().expect("parent"));
    }

    /// A file another handle holds open for writing cannot be locked now, but can be
    /// later: the failure passes, and nothing is fetched.
    #[test]
    fn a_package_file_open_for_writing_elsewhere_passes() {
        let directory = tempdir().join("package");
        let (package, pinned) = stand_in();
        let mut downloads = 0;
        drop(install(&directory, &pinned, &package, &mut downloads).expect("install"));

        let writer = fs::OpenOptions::new()
            .append(true)
            .open(directory.join("WinDivert.dll"))
            .expect("writer");
        let busy = install(&directory, &pinned, &package, &mut downloads).expect_err("in use");
        assert!(busy.passes(), "{busy}");
        assert_eq!(downloads, 1);
        drop(writer);
        let _ = fs::remove_dir_all(directory.parent().expect("parent"));
    }

    /// A download that fails can pass. An archive, or extracted files, that do not match
    /// their hashes are the same at the next try, so the failure lasts, and no file that
    /// failed its check is left to be loaded.
    #[test]
    fn a_failed_download_passes_and_a_package_that_does_not_match_lasts() {
        let directory = tempdir().join("package");
        let (package, pinned) = stand_in();

        let failed = ensure_unlocked(directory.clone(), &pinned, || Err("offline".to_owned()))
            .expect_err("no download");
        assert!(failed.passes(), "{failed}");

        let other = archive(&[(ZIP_DLL, b"other dll"), (ZIP_SYS, b"driver bytes")]);
        let mut downloads = 0;
        let refused = install(&directory, &pinned, &other, &mut downloads).expect_err("archive");
        assert!(!refused.passes(), "{refused}");
        assert_eq!(files_in(&directory), Vec::<String>::new());

        let wrong_files = Pinned {
            dll: OFFICIAL.dll,
            ..pinned
        };
        let refused =
            install(&directory, &wrong_files, &package, &mut downloads).expect_err("files");
        assert!(!refused.passes(), "{refused}");
        assert_eq!(files_in(&directory), Vec::<String>::new());
        let _ = fs::remove_dir_all(directory.parent().expect("parent"));
    }

    /// Fetches the real archive into memory and unpacks it into a scratch
    /// directory, leaving the installed copy alone.
    #[test]
    #[ignore = "downloads the official WinDivert package over the network"]
    fn official_download_matches_the_pinned_hashes() {
        let directory = tempdir();
        let package = download_official_archive().expect("download");
        assert_eq!(sha256_hex(&package), OFFICIAL.archive);
        extract_official_files(&package, &directory).expect("extract");
        assert_eq!(files_in(&directory), ["WinDivert.dll", "WinDivert64.sys"]);
        assert!(
            lock_files(&directory, &OFFICIAL).is_ok(),
            "the extracted files match their pinned hashes"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    fn tempdir() -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "netmetrics-windivert-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&directory).expect("temp dir");
        directory
    }
}
