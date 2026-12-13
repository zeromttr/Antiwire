//! One replaceable snapshot per installation. The text files are authoritative.
//! Never use download sidecars as evidence of what is currently on disk.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use antiwire_policy::{PreparedBlocklist, SyncTarget};
use ring::hmac;
use sha2::{Digest, Sha256};
use tracing::warn;

pub(super) const FILE_NAME: &str = "prepared.bin";

#[derive(Clone)]
pub(super) struct SnapshotCache {
    path: PathBuf,
    key: hmac::Key,
    sources: Sha256,
}

impl SnapshotCache {
    pub(super) fn new(dir: &Path, key: hmac::Key, hosts: &str) -> Self {
        let mut sources = Sha256::new();
        // Invalidate on upgrade, including changes to catalog exclusions and pins.
        sources.update(Sha256::digest(env!("CARGO_PKG_VERSION")));
        sources.update(Sha256::digest(hosts));
        Self {
            path: dir.join(FILE_NAME),
            key,
            sources,
        }
    }

    // Every field is framed. List order matters for attribution, even when two
    // lists have identical contents or share a custom display name.
    pub(super) fn record(&mut self, target: &SyncTarget, digest: [u8; 32]) {
        for field in [target.name(), target.cache_filename()] {
            self.sources.update(field.len().to_le_bytes());
            self.sources.update(field);
        }
        self.sources.update(digest);
    }

    pub(super) fn load(
        mut self,
        caches: &[(SyncTarget, PathBuf)],
    ) -> io::Result<Option<PreparedBlocklist>> {
        let file = match open_regular(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        for (target, path) in caches {
            let mut source = open_regular(path)?;
            let mut hash = Sha256::new();
            let len = io::copy(&mut source, &mut hash)?;
            check_size(len)?;
            self.record(target, hash.finalize().into());
        }
        PreparedBlocklist::read_snapshot(
            BufReader::new(file),
            self.sources.finalize().into(),
            &self.key,
        )
    }

    pub(super) fn save(self, prepared: &PreparedBlocklist) {
        let result = antiwire_secrets::write_private_stream(
            &self.path,
            |path, _| antiwire_secrets::restrict_to_owner_and_admins(path),
            |file| {
                let mut writer = BufWriter::new(file);
                prepared.write_snapshot(&mut writer, self.sources.finalize().into(), &self.key)?;
                writer.flush()
            },
        );
        if let Err(error) = result {
            warn!(%error, "could not persist prepared blocklist");
        }
    }
}

const LIMIT: u64 = antiwire_tuning::HOSTS_MAX_DOWNLOAD_BYTES as u64;

fn check_size(size: u64) -> io::Result<()> {
    if size > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized blocklist cache",
        ));
    }
    Ok(())
}

/// Recheck the handle after opening. A replacement link must not redirect
/// the daemon between the path check and the open. A FIFO must not stall it.
/// See open(2) on [Linux](https://man7.org/linux/man-pages/man2/open.2.html)
/// and [macOS](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/open.2.html),
/// and [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew).
fn open_regular(path: &Path) -> io::Result<io::Take<File>> {
    let check = |meta: std::fs::Metadata| {
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a regular cache file",
            ));
        }
        check_size(meta.len())
    };
    check(path.symlink_metadata()?)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    let file = options.open(path)?;
    check(file.metadata()?)?;
    Ok(file.take(LIMIT + 1))
}

pub(super) fn read_text(path: &Path) -> io::Result<String> {
    let mut content = String::new();
    let mut file = open_regular(path)?;
    let len = file.read_to_string(&mut content)?;
    check_size(len as u64)?;
    Ok(content)
}
