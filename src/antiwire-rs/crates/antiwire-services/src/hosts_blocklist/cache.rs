//! The blocklist cache files on disk, and building a blocklist from them.

use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use super::snapshot::{open_regular, SnapshotCache};
use antiwire_policy::{
    is_builtin_list_id, BlocklistBuilder, HostsParser, HostsParserMode, SyncTarget,
    SYSTEM_HOSTS_LIST_ID,
};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

/// Where `target`'s cache lives in `dir`.
pub(super) fn cache_path(dir: &Path, target: &SyncTarget) -> PathBuf {
    dir.join(target.cache_filename())
}

/// What [`load_cache_into_builder`] found on disk.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum CacheLoad {
    /// The cache was loaded and added this many domains.
    Loaded(usize),
    /// No cache file exists yet.
    Missing,
    /// A cache file exists but could not be read, or is not UTF-8 text.
    Unusable,
}

/// Adds the cached list at `path` to `builder`. The target's pinned names are
/// added, and names it refuses are skipped.
pub(super) fn load_cache_into_builder(
    path: &Path,
    target: &SyncTarget,
    builder: &mut BlocklistBuilder,
    snapshot: Option<&mut SnapshotCache>,
) -> CacheLoad {
    let list_name = target.name();
    match builder.try_add_list(list_name, |add| {
        let mut hash = snapshot.as_ref().map(|_| Sha256::new());
        read_lines(path, |line| {
            if let Some(hash) = &mut hash {
                hash.update(line);
            }
            let domain = line.trim();
            if !domain.is_empty() && target.accepts(domain) {
                add(domain);
            }
        })?;
        if let (Some(snapshot), Some(hash)) = (snapshot, hash) {
            snapshot.record(hash.finalize().into());
        }
        for domain in target.pinned_names() {
            add(domain);
        }
        Ok::<_, io::Error>(())
    }) {
        Ok(count) => CacheLoad::Loaded(count),
        Err(error) if error.kind() == io::ErrorKind::NotFound => CacheLoad::Missing,
        Err(error) => {
            warn!(?path, %error, "failed to read blocklist cache; it will be downloaded again");
            CacheLoad::Unusable
        }
    }
}

fn read_lines(path: &Path, mut visit: impl FnMut(&str)) -> io::Result<()> {
    let mut reader = BufReader::new(open_regular(path)?);
    let mut remaining = antiwire_tuning::HOSTS_MAX_DOWNLOAD_BYTES.unsigned_abs();
    let mut line = String::new();
    loop {
        line.clear();
        let limit = antiwire_tuning::HOSTS_MAX_LINE_BYTES as u64;
        let bytes = reader.by_ref().take(limit + 1).read_line(&mut line)? as u64;
        if bytes == 0 {
            return Ok(());
        }
        if bytes > limit || bytes > remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hosts file or line exceeds size limit",
            ));
        }
        remaining -= bytes;
        visit(&line);
    }
}

/// Deletes managed cache files in `dir` that are not in `keep`.
pub(super) fn prune_orphan_cache_files(dir: &Path, keep: &[PathBuf]) {
    if !dir.exists() {
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            warn!(error = %error, "failed to enumerate blocklist cache directory");
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("txt") {
            continue;
        }
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if name.ends_with(".tmp") {
            continue;
        }
        let managed =
            name.starts_with("custom_") || is_builtin_list_id(name.trim_end_matches(".txt"));
        if !managed || keep.iter().any(|k| k == &path) {
            continue;
        }
        if let Err(error) = std::fs::remove_file(&path) {
            warn!(path = ?path, error = %error, "failed to prune orphaned blocklist cache");
        } else {
            info!(path = ?path, "pruned orphaned blocklist cache");
        }
        remove_cache_sidecars(&path);
    }
}

/// Removes the hash sidecars beside the cache at `path`.
pub(super) fn remove_cache_sidecars(path: &Path) {
    let Some(stem) = path.file_stem() else {
        return;
    };
    let parent = path.parent().unwrap_or(Path::new("."));
    for suffix in [".sha256", ".hash-checked"] {
        let sidecar = parent.join(format!("{}{suffix}", stem.to_string_lossy()));
        if sidecar.exists() {
            let _ = std::fs::remove_file(sidecar);
        }
    }
}

/// Read once so the source digest covers the exact bytes parsed.
pub(super) fn system_hosts(builder: &mut BlocklistBuilder) -> Option<[u8; 32]> {
    let path = if cfg!(windows) {
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    } else {
        PathBuf::from("/etc/hosts")
    };
    let mut hash = Sha256::new();
    match builder.try_add_list(SYSTEM_HOSTS_LIST_ID, |add| {
        read_lines(&path.canonicalize()?, |line| {
            hash.update(line);
            HostsParser::for_each_line_domain(
                line,
                HostsParserMode::RequireHostsAddress,
                &mut *add,
            );
        })
    }) {
        Ok(count) => {
            info!(count, "parsed system hosts entries into blocklist");
            Some(hash.finalize().into())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Some(Sha256::digest([]).into()),
        Err(error) => {
            warn!(?path, %error, "failed to read system hosts file");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antiwire_policy::resolve_sync_targets;

    #[test]
    fn abused_tlds_cache_adds_pinned_names_and_skips_core_zones() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hagezi_abused_tlds.txt");
        std::fs::write(&path, "lol\ncom\n").expect("write cache");
        let target = resolve_sync_targets(true, "hagezi_abused_tlds", "")
            .pop()
            .expect("target");

        let mut builder = BlocklistBuilder::new(16);
        // lol from the file, then christmas, mov and zip pinned; com skipped.
        assert_eq!(
            load_cache_into_builder(&path, &target, &mut builder, None),
            CacheLoad::Loaded(4)
        );
    }

    #[test]
    fn missing_and_unreadable_caches_are_told_apart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hagezi_light.txt");
        let target = resolve_sync_targets(true, "hagezi_light", "")
            .pop()
            .expect("target");
        let mut builder = BlocklistBuilder::new(16);

        assert_eq!(
            load_cache_into_builder(&path, &target, &mut builder, None),
            CacheLoad::Missing
        );
        std::fs::write(&path, b"valid.example\n\xff\xfe\n").expect("write invalid cache");
        assert_eq!(
            load_cache_into_builder(&path, &target, &mut builder, None),
            CacheLoad::Unusable
        );
        assert_eq!(
            builder.try_add_list(target.name(), |add| {
                add("other.example");
                Ok::<_, ()>(())
            }),
            Ok(1)
        );
        let mut engine = antiwire_policy::RuleEngine::new();
        engine.publish_blocklist(builder.prepare().unwrap());
        assert_eq!(engine.blocklist_domain_count(), 1);
        std::fs::write(&path, vec![b'x'; antiwire_tuning::HOSTS_MAX_LINE_BYTES + 1]).unwrap();
        assert!(read_lines(&path, |_| panic!("partial line")).is_err());
    }

    #[test]
    fn pruning_keeps_selected_and_unmanaged_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in [
            "hagezi_light.txt",
            "hagezi_pro.txt",
            "custom_1.txt",
            "notes.txt",
        ] {
            std::fs::write(dir.path().join(name), "x").expect("write");
        }
        std::fs::write(dir.path().join("hagezi_pro.sha256"), "x").expect("sidecar");

        prune_orphan_cache_files(dir.path(), &[dir.path().join("hagezi_light.txt")]);

        assert!(dir.path().join("hagezi_light.txt").exists());
        assert!(dir.path().join("notes.txt").exists(), "not a managed cache");
        assert!(!dir.path().join("hagezi_pro.txt").exists());
        assert!(!dir.path().join("hagezi_pro.sha256").exists());
        assert!(!dir.path().join("custom_1.txt").exists());
    }
}
