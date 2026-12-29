//! Which file was checked, and in which state.

/// A file's identity on this computer with what changes when it is written to.
///
/// It tells one version of a file from another as long as nobody hides the change: the times
/// can be set. So it can show that a finding is out of date, but not prove that it is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub(crate) volume: u64,
    pub(crate) file: u128,
    pub(crate) size: u64,
    /// When the contents were last written, in the operating system's own unit.
    pub(crate) written: i128,
    /// When the contents or the metadata last changed, in the same unit.
    pub(crate) changed: i128,
}
