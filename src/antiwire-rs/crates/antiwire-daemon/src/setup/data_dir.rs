//! Where the daemon keeps its database, logs and crash log: chosen from
//! `--data-dir`, `ANTIWIRE_DATA_DIR` or a per-build default, and read early,
//! before the command line is parsed.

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

/// The data directory, read from the raw arguments before clap has parsed
/// them, so the crash log and the log file land beside the database.
///
/// The order is clap's: `--data-dir`, then `ANTIWIRE_DATA_DIR`, then the
/// default. The boot heal task, for one, passes only `--data-dir`.
pub(crate) fn early_data_dir() -> PathBuf {
    data_dir_arg(std::env::args_os().skip(1))
        .or_else(|| std::env::var_os("ANTIWIRE_DATA_DIR").map(PathBuf::from))
        .unwrap_or_else(default_data_dir)
}

/// The value of `--data-dir VALUE` or `--data-dir=VALUE` in `args`.
fn data_dir_arg(args: impl IntoIterator<Item = std::ffi::OsString>) -> Option<PathBuf> {
    const FLAG: &str = "--data-dir";
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == FLAG {
            return args.next().map(PathBuf::from);
        }
        let bytes = arg.as_encoded_bytes();
        if let Some(value) = bytes
            .strip_prefix(FLAG.as_bytes())
            .and_then(|rest| rest.strip_prefix(b"="))
        {
            #[expect(unsafe_code, reason = "slicing OsStr bytes after an ASCII prefix")]
            // SAFETY: `value` is `arg`'s encoded bytes after an ASCII prefix,
            // so it starts on a boundary and runs to the end of `arg`.
            let value = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(value) };
            return Some(PathBuf::from(value));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<std::ffi::OsString> {
        list.iter().map(std::ffi::OsString::from).collect()
    }

    /// The regression this guards: logs went to the environment's or the
    /// default directory while `--data-dir` put the database elsewhere.
    #[test]
    fn the_data_dir_flag_is_read_before_parsing_in_both_forms() {
        assert_eq!(
            data_dir_arg(args(&["--heal-host-state", "--data-dir", r"D:\aw data\"])),
            Some(PathBuf::from(r"D:\aw data\"))
        );
        assert_eq!(
            data_dir_arg(args(&["--data-dir=/srv/antiwire", "--foreground"])),
            Some(PathBuf::from("/srv/antiwire"))
        );
        assert_eq!(data_dir_arg(args(&["--foreground"])), None);
        assert_eq!(data_dir_arg(args(&["--data-dir"])), None);
        assert_eq!(
            data_dir_arg(args(&["--data-directory=x"])),
            None,
            "only the exact flag counts"
        );
    }
}
