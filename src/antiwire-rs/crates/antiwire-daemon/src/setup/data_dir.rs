//! Default location for daemon data.

use std::path::PathBuf;

use directories::ProjectDirs;

/// Where the daemon keeps its database and logs when neither `--data-dir`
/// nor `ANTIWIRE_DATA_DIR` says.
pub(crate) fn default_data_dir() -> PathBuf {
    if cfg!(debug_assertions) {
        ProjectDirs::from("com", "Antiwire", "Antiwire").map_or_else(
            || PathBuf::from(".antiwire"),
            |directories| directories.data_local_dir().to_path_buf(),
        )
    } else if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\Antiwire")
    } else {
        PathBuf::from("/var/lib/antiwire")
    }
}
