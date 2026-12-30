//! The hash that names a program to `ebpf/program_block.bpf.c`.
//!
//! The eBPF programs find the path of a running program by walking from its executable up to
//! the root, and look its hash up in the map of blocked programs. [`hash`] makes the same hash
//! from a path, so a change to either side needs the same change to the other. It covers a
//! path's names from the last to the first, because the kernel meets them in that order.

/// `NAME_WORDS` in the eBPF source: `NAME_MAX` of `limits.h` and a NUL, in eight-byte words.
const NAME_WORDS: usize = 32;
const WORD: usize = size_of::<u64>();
/// `NAME_MAX`, the longest name a file can have.
const NAME_MAX: usize = NAME_WORDS * WORD - 1;
/// The most names a path can have. The eBPF programs take 80 steps (`MAX_STEPS`) towards the
/// root, one for each name and one for each mount they leave.
const MAX_NAMES: usize = 64;

/// `HASH_START` in the eBPF source.
const START: u64 = 0xcbf2_9ce4_8422_2325;
/// `HASH_FACTOR` in the eBPF source.
const FACTOR: u64 = 0x9e37_79b9_7f4a_7c15;

/// The hash of the program at `path`, as the eBPF programs make it. Never zero, which stands
/// for no program there.
///
/// # Errors
///
/// When no running program could have this path: it is not absolute, has a `..` in it, is the
/// root, or is longer than the eBPF programs follow.
pub(crate) fn hash(path: &str) -> Result<u64, String> {
    let refused = |why: &str| Err(format!("{path:?} {why}"));
    if !path.starts_with('/') {
        return refused("is not an absolute path");
    }
    let names: Vec<&str> = path
        .split('/')
        .filter(|name| !matches!(*name, "" | "."))
        .collect();
    if names.is_empty() || names.len() > MAX_NAMES {
        return refused("has no name, or more than can be followed");
    }
    if names
        .iter()
        .any(|name| *name == ".." || name.len() > NAME_MAX || name.contains('\0'))
    {
        return refused("has a name no file can have");
    }
    let hash = names.into_iter().rev().fold(START, hash_name);
    Ok(if hash == 0 { 1 } else { hash })
}

/// `hash_name` in the eBPF source. Every name takes the same number of words, its unused end
/// zero, so two different paths never feed the hash the same words.
fn hash_name(hash: u64, name: &str) -> u64 {
    let mut padded = [0; NAME_WORDS * WORD];
    padded[..name.len()].copy_from_slice(name.as_bytes());
    padded
        .as_chunks::<WORD>()
        .0
        .iter()
        .fold(hash, |hash, word| {
            // The kernel reads the name in words of its own byte order.
            let hash = (hash ^ u64::from_ne_bytes(*word)).wrapping_mul(FACTOR);
            hash ^ (hash >> 32)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_that_differ_have_different_hashes() {
        let long = format!("/{}", "x".repeat(NAME_MAX));
        let paths = [
            "/usr/bin/curl",
            "/usr/bin/curl2",
            "/usr/bin/Curl",
            "/bin/usr/curl",
            "/curl",
            // The same letters, split between names in other places.
            "/ab/c",
            "/a/bc",
            "/a/b/c",
            "/abc",
            // A name that fills a word, and the next.
            "/12345678",
            "/12345678/9",
            "/123456789",
            &long,
        ];
        let mut hashes: Vec<u64> = paths
            .iter()
            .map(|path| hash(path).expect("a program's path"))
            .collect();
        assert!(!hashes.contains(&0));
        hashes.sort_unstable();
        hashes.dedup();
        assert_eq!(hashes.len(), paths.len());
    }

    #[test]
    fn one_file_has_one_hash_however_its_path_is_spelled() {
        let plain = hash("/opt/tool").expect("a program's path");
        for path in ["//opt/tool", "/opt//tool", "/opt/./tool", "/opt/tool/"] {
            assert_eq!(hash(path), Ok(plain), "{path}");
        }
    }

    #[test]
    fn a_path_no_running_program_has_is_refused() {
        let long = format!("/{}", "x".repeat(NAME_MAX + 1));
        let deep = "/x".repeat(MAX_NAMES + 1);
        for path in [
            "",
            "/",
            "curl",
            "./curl",
            "../curl",
            "/usr/../bin/curl",
            "/usr/bin/cu\0rl",
            &long,
            &deep,
        ] {
            assert!(hash(path).is_err(), "{path:?}");
        }
        assert!(hash(&"/x".repeat(MAX_NAMES)).is_ok());
    }
}
