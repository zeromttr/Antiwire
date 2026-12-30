//! Stable identity keys for applications across in-place updates.
//!
//! An application's executable path changes on every version bump
//! (`...\GitHubDesktop\app-3.6.5\GitHubDesktop.exe` to
//! `...\GitHubDesktop\app-3.6.6\GitHubDesktop.exe`). Treating each exact path as
//! a different application splinters connection history, per-app totals, and
//! firewall rules. The functions here derive a *version family* key from a path:
//! the path with version-like components erased.
//!
//! Identity is still rooted in the full install path, so a copy under Desktop,
//! `%TEMP%`, or a second install root stays its own family. Only paths that are
//! identical apart from version-shaped segments collapse.
//!
//! The store uses [`AppIdentity::stable_key`] for application rows and the rule engine
//! uses [`app_rule_identity`] to match a rule created for one version against
//! the next.

use std::borrow::Cow;

use smallvec::SmallVec;

/// Name shown for the owner of every connection whose process is not known.
///
/// Windows process names end in `.exe`, and so does this one there. Elsewhere it has no
/// suffix, like every other process name.
pub const UNKNOWN_APP_NAME: &str = if cfg!(windows) {
    "unknown.exe"
} else {
    "unknown"
};

/// What is known of the owner a connection is filed under.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AppKind {
    /// A program, known by the path of its executable.
    Program,
    /// The operating system itself.
    System,
    /// A process known by its name, whose executable was never learned.
    NameOnly,
    /// A process known only to have been there: it had exited before it could be named.
    Unidentified,
    /// No process was seen to own the connection.
    NoOwner,
}

impl AppKind {
    const ALL: [Self; 5] = [
        Self::Program,
        Self::System,
        Self::NameOnly,
        Self::Unidentified,
        Self::NoOwner,
    ];

    /// The name the database stores this kind by.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::System => "system",
            Self::NameOnly => "name_only",
            Self::Unidentified => "unidentified",
            Self::NoOwner => "no_owner",
        }
    }

    /// The kind stored as `name`, or `None` when no kind is.
    #[must_use]
    pub fn from_stored(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// The owner a connection is filed under.
///
/// `path` and `name` are what is shown for it. Only a program's `path` is the location of a
/// file. For every other kind it is a label that says what is known, and nothing may be
/// read from its text: that is what `kind` is for.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct AppIdentity {
    pub kind: AppKind,
    pub path: String,
    pub name: String,
}

impl AppIdentity {
    /// The program whose executable is at `path`.
    #[must_use]
    pub fn program(path: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(AppKind::Program, path, name)
    }

    /// The operating system.
    #[must_use]
    pub fn system() -> Self {
        Self::new(AppKind::System, "System", "system")
    }

    /// The process called `name`, whose executable is not known.
    #[must_use]
    pub fn name_only(name: impl Into<String>) -> Self {
        Self::new(AppKind::NameOnly, "Path unavailable", name)
    }

    /// A process of which nothing is known but that there was one.
    #[must_use]
    pub fn unidentified() -> Self {
        Self::new(AppKind::Unidentified, "Unknown (Exited)", UNKNOWN_APP_NAME)
    }

    /// No process at all.
    #[must_use]
    pub fn no_owner() -> Self {
        Self::new(AppKind::NoOwner, NO_OWNER_LABEL, UNKNOWN_APP_NAME)
    }

    /// No process, for a connection that speaks `protocol`, a system protocol known by its
    /// ports and addresses (`"mDNS"`, `"DHCPv4 client"`).
    ///
    /// It names no application: nothing observed says which process sent the traffic, and
    /// the ports alone do not, since any process may use them.
    #[must_use]
    pub fn unowned_protocol(protocol: &str) -> Self {
        Self::new(
            AppKind::NoOwner,
            format!("{NO_OWNER_LABEL}: {protocol}"),
            format!("{protocol} (no owner)"),
        )
    }

    fn new(kind: AppKind, path: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            kind,
            path: path.into(),
            name: name.into(),
        }
    }

    /// The path of the program's executable. `None` for every other kind of owner.
    #[must_use]
    pub fn executable(&self) -> Option<&str> {
        (self.kind == AppKind::Program).then_some(self.path.as_str())
    }

    /// Whether this names no owner: there was none, or nothing says who it was.
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        matches!(self.kind, AppKind::Unidentified | AppKind::NoOwner)
    }

    /// The key that decides whether two sightings are of one owner.
    ///
    /// A program is keyed by the version family of its path. A process known only by name
    /// is keyed by that name, apart from any program of the same name: the name cannot tell
    /// which of them ran. Every other kind is keyed by its label.
    #[must_use]
    pub fn stable_key(&self) -> String {
        self.stable_key_on(current_platform())
    }

    fn stable_key_on(&self, platform: Platform) -> String {
        let path = self.path.trim();
        if self.kind == AppKind::NameOnly || path.is_empty() {
            return format!("n:{}", self.name.trim().to_lowercase());
        }
        format!("p:{}", normalize_versioned_path_with(path, platform))
    }
}

/// The label of a connection no process was seen to own.
const NO_OWNER_LABEL: &str = "Unknown (No Owner)";

/// Replacement written in place of a version token.
const VERSION_TOKEN: &str = "{v}";

fn token_boundary(byte: u8) -> bool {
    !byte.is_ascii_alphanumeric() && byte != b'.'
}

/// The path conventions a normalization run follows.
///
/// Rules are gated on this so a Linux-only layout cannot rewrite a macOS path
/// (and vice versa), and so tests can exercise each flavor on any host.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Platform {
    Windows,
    MacOs,
    Linux,
}

/// The platform this build runs on.
fn current_platform() -> Platform {
    if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::MacOs
    } else {
        Platform::Linux
    }
}

/// The program path `path` in the one spelling that every other for the same path comes down to,
/// to look it up by. Windows paths are case-insensitive; elsewhere case distinguishes files.
#[must_use]
pub fn app_path_key(path: &str) -> String {
    if cfg!(windows) {
        path.to_ascii_lowercase()
    } else {
        path.to_owned()
    }
}

/// Compare exact rule paths with the platform's case convention.
#[must_use]
pub fn same_app_path(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Whether `path` is somewhere below `folder`, with the platform's case convention.
#[must_use]
pub fn is_app_path_below(path: &str, folder: &str) -> bool {
    let is_separator = |c| std::path::is_separator(c);
    let folder = folder.trim_end_matches(is_separator);
    path.get(..folder.len())
        .is_some_and(|start| same_app_path(start, folder))
        && path[folder.len()..].starts_with(is_separator)
}

/// Normalizes an executable path by erasing version-shaped segments.
///
/// Components keep their literal spelling so unrelated install roots stay
/// distinct; only version tokens (`app-3.6.6`, `v1.2`, `120.0.6099.109`) are
/// replaced with `{v}`. A rule only runs on the platform whose layouts it
/// describes. Windows paths additionally fold case and separators.
#[must_use]
pub fn app_rule_identity(path: &str) -> String {
    normalize_versioned_path_with(path, current_platform())
}

/// Keep ordinary lookup keys on the stack. Windows Unicode folding still
/// needs the full string mapping used for persisted identities.
pub(crate) fn with_app_rule_identity<T>(path: &str, lookup: impl FnOnce(&str) -> T) -> T {
    lookup_versioned_path(path, current_platform(), lookup)
}

fn lookup_versioned_path<T>(path: &str, platform: Platform, lookup: impl FnOnce(&str) -> T) -> T {
    if platform == Platform::Windows && !path.is_ascii() {
        return lookup(&normalize_versioned_path_with(path, platform));
    }
    let mut bytes = SmallVec::<[u8; 512]>::new();
    write_versioned_path(path, platform, |part| {
        bytes.extend_from_slice(part.as_bytes());
    });
    if platform == Platform::Windows {
        bytes.make_ascii_lowercase();
    }
    lookup(std::str::from_utf8(&bytes).expect("path parts are UTF-8"))
}

fn normalize_versioned_path_with(path: &str, platform: Platform) -> String {
    let mut normalized = String::with_capacity(path.len() + 8);
    write_versioned_path(path, platform, |part| normalized.push_str(part));
    if platform == Platform::Windows {
        fold_case(normalized)
    } else {
        normalized
    }
}

fn write_versioned_path(path: &str, platform: Platform, mut out: impl FnMut(&str)) {
    let windows = platform == Platform::Windows;
    let mut path = path.trim();
    if windows {
        path = strip_extended_prefix(path);
    }
    // Windows accepts either separator; the result always uses `/`.
    let is_separator = |c: char| c == '/' || (windows && c == '\\');

    let (root, body) = split_root(path, is_separator, windows);
    let mut components = SmallVec::<[Cow<'_, str>; 16]>::new();
    components.extend(
        body.split(is_separator)
            .filter(|component| !component.is_empty() && *component != ".")
            .map(Cow::Borrowed),
    );
    apply_platform_sequence_rules(&mut components, platform);

    root.write(&mut out);
    for (index, component) in components.iter().enumerate() {
        if index > 0 {
            out("/");
        }
        push_without_versions(&mut out, component);
    }
}

/// The volume or root marker in front of a path's components.
///
/// Keeping the marker literal prevents `C:x` from collapsing into `x` and a UNC
/// path from collapsing into a relative one.
enum Root<'a> {
    Relative,
    Unc,
    Absolute,
    Drive(&'a str),
}

impl Root<'_> {
    fn write(&self, out: &mut impl FnMut(&str)) {
        match self {
            Self::Relative => {}
            Self::Unc => out("//"),
            Self::Absolute => out("/"),
            Self::Drive(drive) => {
                out(drive);
                out("/");
            }
        }
    }
}

/// Splits the root marker from the path body.
fn split_root(path: &str, is_separator: impl Fn(char) -> bool, windows: bool) -> (Root<'_>, &str) {
    if windows && is_drive_prefix(path) {
        let (drive, body) = path.split_at(2);
        return (Root::Drive(drive), body);
    }
    let mut leading = path.chars().map(is_separator);
    // The separators are ASCII, so these offsets fall on character boundaries.
    match (leading.next() == Some(true), leading.next() == Some(true)) {
        (true, true) => (Root::Unc, &path[2..]),
        (true, false) => (Root::Absolute, &path[1..]),
        _ => (Root::Relative, path),
    }
}

/// Windows paths are case-insensitive. ASCII folds in place; anything else
/// takes the full Unicode mapping, as stored identities always have.
fn fold_case(mut path: String) -> String {
    if path.is_ascii() {
        path.make_ascii_lowercase();
        path
    } else {
        path.to_lowercase()
    }
}

fn is_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Removes the Win32 extended-length prefix so `\\?\C:\x` matches `C:\x`.
fn strip_extended_prefix(path: &str) -> &str {
    for prefix in [r"\\?\", r"\??\", "//?/", "/??/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            return rest;
        }
    }
    path
}

/// Applies the platform-specific version-folder shapes.
///
/// Each rule runs only on the platform whose layouts it describes, so a
/// Linux-only pattern cannot rewrite a macOS path (and vice versa). The
/// anchored rules never match a path that merely contains a number.
fn apply_platform_sequence_rules(components: &mut [Cow<'_, str>], platform: Platform) {
    match platform {
        Platform::Windows => apply_windows_rules(components),
        Platform::MacOs => apply_macos_rules(components),
        Platform::Linux => apply_linux_rules(components),
    }
    if platform != Platform::Windows {
        // Homebrew and Linuxbrew both use `Cellar`; Nix runs on macOS and Linux.
        apply_homebrew_rules(components);
        apply_nix_rules(components);
    }
    // Browser tooling caches and vendor release directories exist on every OS.
    apply_playwright_rules(components);
    apply_vendor_release_rules(components);
}

/// Windows-only release layouts.
fn apply_windows_rules(components: &mut [Cow<'_, str>]) {
    // Microsoft Office installs into `root/Office<major>` (`Office16`).
    for component in components.iter_mut() {
        if is_office_version_dir(component) {
            let rewritten = component.to_mut();
            rewritten.truncate("Office".len());
            rewritten.push_str(VERSION_TOKEN);
        }
    }
}

/// macOS-only release layouts.
fn apply_macos_rules(components: &mut [Cow<'_, str>]) {
    // Frameworks: `Versions/A`, `Versions/B`, and the `Versions/Current`
    // symlink are generations of the same framework.
    for index in 0..components.len().saturating_sub(1) {
        if components[index].eq_ignore_ascii_case("Versions") {
            let next = &components[index + 1];
            let generation = next.len() == 1 && next.as_bytes()[0].is_ascii_uppercase();
            if generation || next.eq_ignore_ascii_case("Current") {
                components[index + 1] = Cow::Borrowed(VERSION_TOKEN);
            }
        }
    }

    // App Translocation: a quarantined app runs from a fresh random directory
    // each launch (`.../T/AppTranslocation/<uuid>/...`), which would otherwise
    // fork an application row every time it starts.
    for index in 0..components.len().saturating_sub(1) {
        if components[index].eq_ignore_ascii_case("AppTranslocation") {
            components[index + 1] = Cow::Borrowed(VERSION_TOKEN);
        }
    }
}

/// Linux-only release layouts.
fn apply_linux_rules(components: &mut [Cow<'_, str>]) {
    // Snap: `/snap/<package>/<revision>/...`, where the revision is a
    // monotonic integer or the `current` symlink.
    for index in 0..components.len().saturating_sub(2) {
        if components[index].eq_ignore_ascii_case("snap") {
            let revision = &components[index + 2];
            if revision.eq_ignore_ascii_case("current")
                || (!revision.is_empty() && revision.bytes().all(|b| b.is_ascii_digit()))
            {
                components[index + 2] = Cow::Borrowed(VERSION_TOKEN);
            }
        }
    }

    // Flatpak: `.../flatpak/<app|runtime>/<app-id>/<arch>/<branch>/<commit>/`.
    // The commit (or its `active` symlink) is the deployed build; the branch is
    // a release channel and stays literal so stable and beta stay separate.
    for index in 0..components.len().saturating_sub(5) {
        let deployment = components[index].eq_ignore_ascii_case("flatpak")
            && (components[index + 1].eq_ignore_ascii_case("app")
                || components[index + 1].eq_ignore_ascii_case("runtime"));
        if deployment {
            let commit = &components[index + 5];
            if commit.eq_ignore_ascii_case("active") || is_hex_commit(commit) {
                components[index + 5] = Cow::Borrowed(VERSION_TOKEN);
            }
        }
    }

    // AppImage: a running image is mounted at `/tmp/.mount_<name><random>/`, so
    // the mount point changes every launch. The random suffix cannot be split
    // from the name; the inner path and executable disambiguate.
    for component in components.iter_mut() {
        if is_appimage_mount(component) {
            *component = Cow::Borrowed(VERSION_TOKEN);
        }
    }
}

/// Homebrew and Linuxbrew: `Cellar/<formula>/<version>/`, where the version may
/// carry a revision suffix (`1.2.3_2`) that the generic token rule leaves
/// behind and would otherwise split the family on every rebuild.
fn apply_homebrew_rules(components: &mut [Cow<'_, str>]) {
    for index in 0..components.len().saturating_sub(2) {
        if components[index].eq_ignore_ascii_case("Cellar") {
            components[index + 2] = Cow::Borrowed(VERSION_TOKEN);
        }
    }
}

/// Nix: `/nix/store/<hash>-<package>-<version>/`. The store hash changes on
/// every update, so it is erased while the package path is kept.
fn apply_nix_rules(components: &mut [Cow<'_, str>]) {
    for index in 1..components.len().saturating_sub(1) {
        if components[index].eq_ignore_ascii_case("store")
            && components[index - 1].eq_ignore_ascii_case("nix")
        {
            let replaced = nix_store_package(&components[index + 1])
                .map(|package| format!("{VERSION_TOKEN}-{package}"));
            if let Some(replaced) = replaced {
                components[index + 1] = Cow::Owned(replaced);
            }
        }
    }
}

/// Playwright browsers: `~/.cache/ms-playwright/<browser>-<build>/...` uses a
/// bare integer build number with no dotted token.
fn apply_playwright_rules(components: &mut [Cow<'_, str>]) {
    for index in 0..components.len().saturating_sub(1) {
        if components[index].eq_ignore_ascii_case("ms-playwright") {
            let replaced = playwright_browser(&components[index + 1])
                .map(|browser| format!("{browser}-{VERSION_TOKEN}"));
            if let Some(replaced) = replaced {
                components[index + 1] = Cow::Owned(replaced);
            }
        }
    }
}

/// Vendor release directories that end in a bare year (`Adobe Photoshop 2024`).
fn apply_vendor_release_rules(components: &mut [Cow<'_, str>]) {
    for component in components.iter_mut() {
        if let Some(separator) = trailing_year_separator(component) {
            let rewritten = component.to_mut();
            rewritten.truncate(separator + 1);
            rewritten.push_str(VERSION_TOKEN);
        }
    }
}

fn is_hex_commit(value: &str) -> bool {
    value.len() >= 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Returns the package part after a Nix store hash: `<hash>-sample-1.2.3`
/// yields `sample-1.2.3`.
fn nix_store_package(value: &str) -> Option<&str> {
    if value.len() < 34 {
        return None;
    }
    let hash = value.get(..32)?;
    if !hash
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    {
        return None;
    }
    let package = value.get(32..)?.strip_prefix('-')?;
    (!package.is_empty()).then_some(package)
}

/// Returns the browser name of a Playwright build directory:
/// `chromium-1091` yields `chromium`, `chromium_headless_shell-1091` yields
/// `chromium_headless_shell`.
fn playwright_browser(value: &str) -> Option<&str> {
    let (name, build) = value.rsplit_once('-')?;
    let usable_name = name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    let numeric_build = !build.is_empty() && build.bytes().all(|byte| byte.is_ascii_digit());
    (usable_name && numeric_build).then_some(name)
}

/// Returns true for an `AppImage` mount point `.../.mount_<name><random>`.
fn is_appimage_mount(value: &str) -> bool {
    value
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(".mount_"))
}

/// Returns the index of the separator before a trailing release year
/// (`Adobe Photoshop 2024` -> the space, `App-2024` -> the dash).
fn trailing_year_separator(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    if bytes.len() < 6 {
        return None;
    }
    let year_start = bytes.len() - 4;
    let separator = year_start - 1;
    if separator == 0 || !matches!(bytes[separator], b' ' | b'-' | b'_') {
        return None;
    }
    if !bytes[year_start..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let year = value[year_start..].parse::<u32>().ok()?;
    (1900..=2099).contains(&year).then_some(separator)
}

/// Returns true for `Office<digits>` release directories (`Office16`).
fn is_office_version_dir(value: &str) -> bool {
    let Some(prefix) = value.get(..6) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("Office") {
        return false;
    }
    let rest = &value[6..];
    !rest.is_empty() && rest.len() <= 3 && rest.bytes().all(|byte| byte.is_ascii_digit())
}

/// Appends one path component to `out` with every version token replaced by
/// [`VERSION_TOKEN`].
fn push_without_versions(out: &mut impl FnMut(&str), component: &str) {
    let bytes = component.as_bytes();
    if !bytes.iter().any(u8::is_ascii_digit) {
        out(component);
        return;
    }

    let mut copied_to = 0;
    let mut index = 0;
    while index < bytes.len() {
        let starts_token =
            matches!(bytes[index], b'0'..=b'9' | b'v' | b'V') && starts_version_token(bytes, index);
        if starts_token && let Some(end) = version_token_end(bytes, index) {
            out(&component[copied_to..index]);
            out(VERSION_TOKEN);
            copied_to = end;
            index = end;
            continue;
        }
        index += utf8_char_len(bytes[index]);
    }
    out(&component[copied_to..]);
}

/// Returns true when a version token may start at `index`.
///
/// The token must follow a delimiter, a byte that is neither alphanumeric nor a
/// dot. As an exception it may be glued to an alphabetic run that itself starts
/// at a boundary, so `go1.21.5` normalizes to `go{v}` while a dotted package
/// name such as `dc5c6510.2032887045529` (digits before the run) stays literal.
fn starts_version_token(bytes: &[u8], index: usize) -> bool {
    let Some(previous) = index.checked_sub(1).map(|position| bytes[position]) else {
        return true;
    };
    if token_boundary(previous) {
        return true;
    }
    if !previous.is_ascii_alphabetic() {
        return false;
    }

    let mut cursor = index - 1;
    while cursor > 0 && bytes[cursor].is_ascii_alphabetic() {
        cursor -= 1;
    }
    if bytes[cursor].is_ascii_alphabetic() {
        // The run reached the component start.
        true
    } else {
        token_boundary(bytes[cursor])
    }
}

/// Returns the exclusive end of a version token starting at `start`, if any.
///
/// A token is `[vV]?digit+(.digit+)+`. Its numeric run may be glued to an
/// alphabetic prefix (`go1.21.5`), and it must end at a component boundary,
/// before a non-identity byte, or before an extension dot (`App-1.2.3.exe`).
fn version_token_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    if matches!(bytes.get(index), Some(b'v' | b'V')) {
        index += 1;
    }
    if !bytes.get(index)?.is_ascii_digit() {
        return None;
    }
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }

    let mut has_dot = false;
    loop {
        let dotted =
            index + 1 < bytes.len() && bytes[index] == b'.' && bytes[index + 1].is_ascii_digit();
        if !dotted {
            break;
        }
        has_dot = true;
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    }
    if !has_dot {
        return None;
    }

    let delimited = index == bytes.len() || !bytes[index].is_ascii_alphanumeric();
    delimited.then_some(index)
}

fn utf8_char_len(byte: u8) -> usize {
    match byte {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_holds_what_is_below_it_and_nothing_else() {
        let sep = std::path::MAIN_SEPARATOR_STR;
        let path = |parts: &[&str]| parts.join(sep);
        let folder = path(&["C:", "Apps", "One"]);
        for (parts, expected) in [
            (&["C:", "Apps", "One", "app.exe"][..], true),
            (&["C:", "Apps", "One", "bin", "app.exe"], true),
            (&["c:", "apps", "one", "app.exe"], cfg!(windows)),
            (&["C:", "Apps", "One"], false),
            (&["C:", "Apps", "One Two", "app.exe"], false),
            (&["C:", "Apps", "app.exe"], false),
        ] {
            let program = path(parts);
            assert_eq!(is_app_path_below(&program, &folder), expected, "{program}");
            assert_eq!(
                is_app_path_below(&program, &format!("{folder}{sep}")),
                expected,
                "{program}"
            );
        }
    }

    #[test]
    fn lookup_keys_match_stored_keys_even_when_buffers_spill() {
        for path in [
            "C:/Apps/Office16/TOOL.exe::Service".to_owned(),
            "/opt/?diteur/app-1.2.3/TOOL".to_owned(),
            format!("/{}app-1.2.3/tool", "dir/".repeat(32)),
            format!("/opt/{}/app-1.2.3/tool", "long".repeat(150)),
        ] {
            for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
                lookup_versioned_path(&path, platform, |key| {
                    assert_eq!(key, normalize_versioned_path_with(&path, platform));
                });
            }
        }
    }

    fn win(path: &str) -> String {
        normalize_versioned_path_with(path, Platform::Windows)
    }

    fn mac(path: &str) -> String {
        normalize_versioned_path_with(path, Platform::MacOs)
    }

    fn linux(path: &str) -> String {
        normalize_versioned_path_with(path, Platform::Linux)
    }

    #[test]
    fn github_desktop_version_bump_is_one_family() {
        assert_eq!(
            win(r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.5\GitHubDesktop.exe"),
            win(r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe")
        );
    }

    #[test]
    fn a_copy_outside_the_install_root_stays_separate() {
        let installed = win(r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe");
        let desktop = win(r"C:\Users\me\Desktop\GitHubDesktop.exe");
        assert_ne!(installed, desktop);
        assert_ne!(
            installed,
            win(r"D:\GitHubDesktop\app-3.6.6\GitHubDesktop.exe")
        );
    }

    #[test]
    fn dotted_versions_normalize_with_and_without_a_v_prefix() {
        assert_eq!(win(r"C:\apps\v1.2\app.exe"), win(r"C:\apps\v1.3\app.exe"));
        assert_eq!(win(r"C:\apps\v1.2\app.exe"), win(r"C:\apps\1.9\app.exe"));
        assert_eq!(
            win(r"C:\Program Files\Google\Chrome\Application\120.0.6099.109\chrome.exe"),
            win(r"C:\Program Files\Google\Chrome\Application\121.0.0.0\chrome.exe")
        );
    }

    #[test]
    fn versioned_file_names_normalize_before_the_extension() {
        assert_eq!(
            win(r"C:\tools\App-1.2.3.exe"),
            win(r"C:\tools\App-1.2.4.exe")
        );
        assert_eq!(
            linux("/opt/App-1.2.3.AppImage"),
            linux("/opt/App-1.2.4.AppImage")
        );
    }

    #[test]
    fn windows_store_package_versions_normalize() {
        assert_eq!(
            win(
                r"C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2210.0.0_x64__8wekyb3d8bbwe\Calculator.exe"
            ),
            win(
                r"C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2211.0.0_x64__8wekyb3d8bbwe\Calculator.exe"
            )
        );
    }

    #[test]
    fn windows_store_package_names_containing_dots_stay_literal() {
        // `PackageFullName` is `<PackageName>_<Version>_<Arch>_<ResourceId>_<PublisherId>`.
        // The dotted PackageName and the publisher hash must survive, or two
        // different packages could merge.
        let older = win(
            r"C:\Program Files\WindowsApps\Sample.Publisher.1234567890123_4.5.6.0_x64__0abc1def2ghi3\SampleApp.exe",
        );
        let newer = win(
            r"C:\Program Files\WindowsApps\Sample.Publisher.1234567890123_4.7.0.0_x64__0abc1def2ghi3\SampleApp.exe",
        );
        assert_eq!(older, newer);
        assert_eq!(
            older,
            "c:/program files/windowsapps/sample.publisher.1234567890123_{v}_x64__0abc1def2ghi3/sampleapp.exe"
        );

        let other_package = win(
            r"C:\Program Files\WindowsApps\Sample.Publisher.9999999999999_4.5.6.0_x64__0abc1def2ghi3\SampleApp.exe",
        );
        assert_ne!(older, other_package);
        let other_publisher = win(
            r"C:\Program Files\WindowsApps\Sample.Publisher.1234567890123_4.5.6.0_x64__9xyz8wvu7tsr6\SampleApp.exe",
        );
        assert_ne!(older, other_publisher);
    }

    #[test]
    fn non_version_numbers_are_preserved() {
        assert_ne!(win(r"C:\data\2024\tool.exe"), win(r"C:\data\2025\tool.exe"));
        assert_ne!(win(r"C:\apps\3\tool.exe"), win(r"C:\apps\4\tool.exe"));
        // A bare four-digit suffix outside the year range is not a release.
        assert_ne!(
            win(r"C:\data\report-8080\tool.exe"),
            win(r"C:\data\report-9090\tool.exe")
        );
        assert_eq!(win(r"C:\data\2024\tool.exe"), r"c:/data/2024/tool.exe");
    }

    #[test]
    fn windows_folds_case_and_separators_but_unix_preserves_case() {
        assert_eq!(win(r"C:\Apps\Tool.EXE"), win(r"c:/apps/tool.exe"));
        assert_ne!(linux("/opt/Tool/App.exe"), linux("/opt/tool/app.exe"));
    }

    #[test]
    fn windows_roots_and_mixed_separators_keep_their_shape() {
        for (path, expected) in [
            (r"C:/Apps\v1.2/Tool.exe", "c:/apps/{v}/tool.exe"),
            (
                r"\\Server\Share\app-1.2\x.exe",
                "//server/share/app-{v}/x.exe",
            ),
            (r"/\Server\x.exe", "//server/x.exe"),
            (r"\Apps\.\\Tool.exe", "/apps/tool.exe"),
            (r"C:Tool.exe", "c:/tool.exe"),
            ("C:", "c:/"),
        ] {
            assert_eq!(win(path), expected, "{path}");
        }
        // Only Windows treats a backslash as a separator.
        assert_eq!(linux(r"/opt/a\b/tool"), r"/opt/a\b/tool");
        assert_eq!(linux(r"\\server\x"), r"\\server\x");
    }

    #[test]
    fn windows_folds_case_beyond_ascii() {
        assert_eq!(
            win(r"C:\Users\ÉMILE\Ünï-1.2\App.exe"),
            "c:/users/émile/ünï-{v}/app.exe"
        );
    }

    #[test]
    fn extended_length_prefixes_match_the_dos_spelling() {
        assert_eq!(
            win(r"\\?\C:\x\app-1.0\app.exe"),
            win(r"C:\x\app-2.0\app.exe")
        );
        assert_eq!(win(r"\??\C:\x\app.exe"), win(r"C:\x\app.exe"));
    }

    #[test]
    fn macos_framework_generations_normalize() {
        let framework = |version: &str| {
            mac(&format!(
                "/Applications/Foo.app/Contents/Frameworks/Foo.framework/Versions/{version}/Helpers/foo"
            ))
        };
        let original = framework("A");
        for version in ["B", "Current"] {
            assert_eq!(original, framework(version));
        }
        // A literal directory that merely contains the word is untouched.
        assert_eq!(mac("/opt/Versions/tool"), "/opt/Versions/tool");
    }

    #[test]
    fn snap_revisions_collapse_with_current() {
        let revision = linux("/snap/firefox/4051/usr/lib/firefox/firefox");
        let next = linux("/snap/firefox/4090/usr/lib/firefox/firefox");
        let current = linux("/snap/firefox/current/usr/lib/firefox/firefox");
        assert_eq!(revision, next);
        assert_eq!(revision, current);
        assert_ne!(
            revision,
            linux("/snap/chromium/4051/usr/lib/firefox/firefox")
        );
    }

    #[test]
    fn flatpak_commits_collapse_but_branches_stay_separate() {
        let first = linux(
            "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/8a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef/files/bin/firefox",
        );
        let second = linux(
            "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100/files/bin/firefox",
        );
        let active = linux(
            "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/active/files/bin/firefox",
        );
        assert_eq!(first, second);
        assert_eq!(first, active);
        assert_ne!(
            first,
            linux(
                "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/beta/8a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef/files/bin/firefox",
            )
        );
    }

    #[test]
    fn macos_app_translocation_ignores_the_random_directory() {
        let first = mac(
            "/private/var/folders/1a/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz/T/AppTranslocation/11111111-2222-3333-4444-555555555555/d/Sample.app/Contents/MacOS/Sample",
        );
        let second = mac(
            "/private/var/folders/1a/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz/T/AppTranslocation/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/d/Sample.app/Contents/MacOS/Sample",
        );
        assert_eq!(first, second);
        assert_ne!(
            first,
            mac(
                "/private/var/folders/1a/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz/T/AppTranslocation/11111111-2222-3333-4444-555555555555/d/Other.app/Contents/MacOS/Other",
            )
        );
    }

    #[test]
    fn homebrew_cellar_revisions_collapse() {
        let revision = mac("/opt/homebrew/Cellar/sample/1.2.3_2/bin/sample");
        let next = mac("/opt/homebrew/Cellar/sample/1.2.4_1/bin/sample");
        assert_eq!(revision, next);
        assert_eq!(
            linux("/home/linuxbrew/.linuxbrew/Cellar/sample/1.2.4_1/bin/sample"),
            "/home/linuxbrew/.linuxbrew/Cellar/sample/{v}/bin/sample"
        );
        assert_ne!(
            revision,
            mac("/opt/homebrew/Cellar/other/1.2.4_1/bin/sample")
        );
        assert_ne!(
            revision,
            mac("/opt/homebrew/Cellar/sample/1.2.4_1/bin/other")
        );
    }

    #[test]
    fn nix_store_hashes_are_erased_but_the_package_stays_literal() {
        let first = linux("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-sample-1.2.3/bin/sample");
        let second = linux("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-sample-1.3.0/bin/sample");
        assert_eq!(first, second);
        assert_eq!(first, "/nix/store/{v}-sample-{v}/bin/sample");
        assert_ne!(
            first,
            linux("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-other-1.2.3/bin/sample")
        );
    }

    #[test]
    fn appimage_mounts_merge_by_inner_path() {
        let first = linux("/tmp/.mount_SampleApp1a2b3c/usr/bin/sample");
        let second = linux("/tmp/.mount_SampleApp9z8y7x/usr/bin/sample");
        assert_eq!(first, second);
        assert_eq!(first, "/tmp/{v}/usr/bin/sample");
        assert_ne!(first, linux("/tmp/.mount_SampleApp1a2b3c/usr/bin/other"));
    }

    #[test]
    fn playwright_browser_builds_collapse() {
        let first = linux("/home/me/.cache/ms-playwright/chromium-1091/chrome-linux/chrome");
        let second = linux("/home/me/.cache/ms-playwright/chromium-1124/chrome-linux/chrome");
        assert_eq!(first, second);
        assert_ne!(
            first,
            linux("/home/me/.cache/ms-playwright/firefox-1400/chrome-linux/chrome")
        );
        assert_eq!(
            linux(
                "/home/me/.cache/ms-playwright/chromium_headless_shell-1091/chrome-linux/headless_shell"
            ),
            linux(
                "/home/me/.cache/ms-playwright/chromium_headless_shell-1124/chrome-linux/headless_shell"
            )
        );
    }

    #[test]
    fn vendor_release_years_collapse() {
        assert_eq!(
            win(r"C:\Program Files\Adobe\Adobe Photoshop 2024\Photoshop.exe"),
            win(r"C:\Program Files\Adobe\Adobe Photoshop 2025\Photoshop.exe")
        );
        assert_eq!(
            mac("/Applications/Adobe Photoshop 2024/Photoshop"),
            "/Applications/Adobe Photoshop {v}/Photoshop"
        );
        assert_eq!(linux("/opt/MyApp-2019/app"), linux("/opt/MyApp-2020/app"));
    }

    #[test]
    fn platform_rules_do_not_leak_across_flavors() {
        // macOS framework generations only collapse on macOS.
        assert_eq!(
            linux("/Applications/Foo.app/Contents/Frameworks/Foo.framework/Versions/A/foo"),
            "/Applications/Foo.app/Contents/Frameworks/Foo.framework/Versions/A/foo"
        );
        // Snap revisions only collapse on Linux.
        assert_eq!(
            mac("/snap/sample/1234/usr/bin/sample"),
            "/snap/sample/1234/usr/bin/sample"
        );
        // AppImage mounts only collapse on Linux.
        assert_eq!(
            mac("/tmp/.mount_SampleApp1a2b3c/usr/bin/sample"),
            "/tmp/.mount_SampleApp1a2b3c/usr/bin/sample"
        );
        // The Office layout only collapses on Windows.
        assert_eq!(
            linux("/opt/Microsoft Office/root/Office16/WINWORD"),
            "/opt/Microsoft Office/root/Office16/WINWORD"
        );
        // Homebrew and Nix both run on macOS and Linux, not on Windows.
        assert_eq!(
            mac("/opt/homebrew/Cellar/sample/1.2.3_2/bin/sample"),
            mac("/opt/homebrew/Cellar/sample/1.2.4_1/bin/sample")
        );
        assert_eq!(
            win(r"C:\tools\Cellar\sample\1.2.3_2\sample.exe"),
            r"c:/tools/cellar/sample/{v}_2/sample.exe"
        );
        assert_eq!(
            linux("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-sample-1.2.3/bin/sample"),
            linux("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-sample-1.3.0/bin/sample")
        );
        // A Windows path with a literal `nix/store` directory keeps its hash.
        assert_ne!(
            win(r"C:\nix\store\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-sample-1.2.3\sample.exe"),
            win(r"C:\nix\store\bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-sample-1.3.0\sample.exe")
        );
        // Browser tooling caches exist on every platform.
        assert_eq!(
            mac("/Users/me/Library/Caches/ms-playwright/chromium-1091/chrome"),
            mac("/Users/me/Library/Caches/ms-playwright/chromium-1124/chrome")
        );
        assert_eq!(
            win(r"C:\Users\me\AppData\Local\ms-playwright\chromium-1091\chrome.exe"),
            win(r"C:\Users\me\AppData\Local\ms-playwright\chromium-1124\chrome.exe")
        );
    }

    #[test]
    fn office_release_directories_collapse() {
        assert_eq!(
            win(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"),
            win(r"C:\Program Files\Microsoft Office\root\Office15\WINWORD.EXE")
        );
        // A directory that merely starts with the word stays literal.
        assert_eq!(
            win(r"C:\apps\OfficeSuite\tool.exe"),
            r"c:/apps/officesuite/tool.exe"
        );
    }

    #[test]
    fn malformed_and_partial_versions_are_left_alone() {
        // A trailing letter is not a version boundary.
        assert_eq!(win(r"C:\x\1.2.3a\tool.exe"), r"c:/x/1.2.3a/tool.exe");
        // A single-component dotted run is still a version.
        assert_eq!(win(r"C:\x\1.2\tool.exe"), r"c:/x/{v}/tool.exe");
    }

    #[test]
    fn glued_dotted_versions_normalize_behind_an_alphabetic_prefix() {
        assert_eq!(
            win(r"C:\tools\go1.21.5\bin\go.exe"),
            win(r"C:\tools\go1.22.0\bin\go.exe")
        );
        assert_eq!(
            linux("/usr/local/go1.21.5/bin/go"),
            "/usr/local/go{v}/bin/go"
        );
        assert_eq!(linux("/usr/bin/python3.11"), linux("/usr/bin/python3.12"));
        assert_eq!(linux("/usr/bin/python3.11"), "/usr/bin/python{v}");
    }

    #[test]
    fn multibyte_components_do_not_break_the_scanner() {
        assert_eq!(linux("/opt/εργαλεία/tool.exe"), "/opt/εργαλεία/tool.exe");
        assert_eq!(
            linux("/opt/εργαλεία/v1.2/tool.exe"),
            "/opt/εργαλεία/{v}/tool.exe"
        );
    }

    #[test]
    fn each_kind_is_stored_under_a_name_of_its_own() {
        for kind in AppKind::ALL {
            assert_eq!(AppKind::from_stored(kind.as_str()), Some(kind));
        }
        assert_eq!(AppKind::from_stored("Program"), None);
        assert_eq!(AppKind::from_stored(""), None);
    }

    /// A program may be at any path its user can make a file at, whatever it reads like.
    #[test]
    fn only_a_program_has_an_executable() {
        let program = AppIdentity::program("/Unknown (No Owner)", "unknown");
        assert_eq!(program.executable(), Some("/Unknown (No Owner)"));
        assert!(!program.is_unknown());
        for (owner, unknown) in [
            (AppIdentity::system(), false),
            (AppIdentity::name_only("curl"), false),
            (AppIdentity::unidentified(), true),
            (AppIdentity::no_owner(), true),
            (AppIdentity::unowned_protocol("mDNS"), true),
        ] {
            assert_eq!(owner.executable(), None, "{owner:?}");
            assert_eq!(owner.is_unknown(), unknown, "{owner:?}");
        }
    }

    #[test]
    fn name_and_path_identities_can_never_collide() {
        let key = |owner: &AppIdentity| owner.stable_key_on(Platform::Windows);
        let program = key(&AppIdentity::program(r"C:\apps\app.exe", "app.exe"));
        let named = key(&AppIdentity::name_only(r"C:\apps\app.exe"));
        assert!(program.starts_with("p:"));
        assert!(named.starts_with("n:"));
        assert_ne!(program, named);
        // The kinds that name no process are told apart, and so are the protocols.
        let labels = [
            AppIdentity::system(),
            AppIdentity::unidentified(),
            AppIdentity::no_owner(),
            AppIdentity::unowned_protocol("mDNS"),
            AppIdentity::unowned_protocol("NTP"),
        ];
        let keys: std::collections::HashSet<_> = labels.iter().map(key).collect();
        assert_eq!(keys.len(), labels.len());
    }

    #[test]
    fn rule_identity_follows_platform_case() {
        assert_eq!(
            cfg!(windows),
            app_rule_identity(r"C:\PROGRAM FILES\Vendor\App-3.6.5\App.exe")
                == app_rule_identity(r"C:\Program Files\Vendor\App-3.6.6\App.exe")
        );
    }
}
