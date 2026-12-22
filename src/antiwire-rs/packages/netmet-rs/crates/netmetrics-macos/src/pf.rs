//! Running pfctl, and the counted reference that keeps pf enabled.
//!
//! pf enforces nothing while it is disabled, which it is until a program enables it. `pfctl -E`
//! enables it, takes a reference and prints the reference's token; `pfctl -X` with that token
//! releases the reference (`pfctl(8)`), and pf stops when none is left. So a program that needs
//! pf holds a [`PfReference`] of its own, and does not turn pf off for the others when it is
//! done.
//!
//! A reference does not end with the process that took it, so its token is recorded in a file,
//! where a later process can find it. Two things end one early: `pfctl -d`, which stops pf and
//! drops every reference (XNU `bsd/net/pf_ioctl.c`, `DIOCSTOP`), and a restart of the host.

use netmetrics_core::MacosPfctlCommand;
use netmetrics_sys::{
    CommandOutput, remove_divert_state, require_absolute, run_command, save_divert_state,
};
use std::path::{Path, PathBuf};

const PFCTL: &str = "/sbin/pfctl";

/// Runs `/sbin/pfctl` (`pfctl(8)`) for `command`, bounded and checked, with `input` on its
/// standard input.
pub(crate) fn pfctl(
    command: MacosPfctlCommand<'_>,
    input: Option<&str>,
) -> Result<CommandOutput, String> {
    run_command(Path::new(PFCTL), &command.args(), input)
}

/// Runs one pfctl command that takes no input. The tests put a model of pf behind it.
type RunPfctl = fn(MacosPfctlCommand<'_>) -> Result<CommandOutput, String>;

const HOST: RunPfctl = |command| pfctl(command, None);

/// A reference that keeps pf enabled while it is held. Dropping it releases it.
pub struct PfReference {
    /// The reference's token, or `None` when it was lost and not taken again.
    token: Option<String>,
    token_file: PathBuf,
    run: RunPfctl,
}

impl std::fmt::Debug for PfReference {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PfReference")
            .field("token_file", &self.token_file)
            .finish_non_exhaustive()
    }
}

impl PfReference {
    /// Enables pf with a new reference, and records its token in `token_file`.
    ///
    /// A token recorded there before is that of a process that ended without releasing its
    /// reference, or that [kept](Self::keep) it. That reference is released once the new one is
    /// held, so pf stays enabled throughout. Give each use of pf a file of its own, in a
    /// directory only root can write to. The directory is not created.
    ///
    /// # Errors
    ///
    /// Returns an error when `token_file` is not an absolute path, when pfctl fails or prints
    /// no token, or when the token cannot be recorded. No new reference is held then.
    pub fn take(token_file: &Path) -> Result<Self, String> {
        require_absolute(token_file, "pf token file")?;
        Self::take_with(token_file, HOST)
    }

    fn take_with(token_file: &Path, run: RunPfctl) -> Result<Self, String> {
        let mut reference = Self {
            token: None,
            token_file: token_file.to_path_buf(),
            run,
        };
        reference.acquire()?;
        Ok(reference)
    }

    fn acquire(&mut self) -> Result<(), String> {
        // A record that cannot be read names nothing to release. It is replaced.
        let earlier = recorded_token(&self.token_file).unwrap_or_default();
        let enabled = (self.run)(MacosPfctlCommand::Enable)?;
        let token = parse_token(&enabled.stderr)
            .or_else(|| parse_token(&enabled.stdout))
            .ok_or("pfctl returned no usable enable token")?;
        if let Err(error) = remove_divert_state(&self.token_file)
            .and_then(|()| save_divert_state(&self.token_file, &token))
        {
            (self.run)(MacosPfctlCommand::Release(&token))
                .map_err(|release| format!("{error}, reference release also failed: {release}"))?;
            remove_divert_state(&self.token_file)?;
            return Err(error);
        }
        self.token = Some(token);
        if let Some(earlier) = earlier {
            // Fails when pf has dropped that reference since. One that could not be released
            // does no more than keep pf enabled until the host restarts.
            let _ = (self.run)(MacosPfctlCommand::Release(&earlier));
        }
        Ok(())
    }

    /// Whether pf is enabled.
    ///
    /// # Errors
    ///
    /// Returns an error when pfctl does not say.
    pub(crate) fn pf_is_running(&self) -> Result<bool, String> {
        pf_running(self.run)
    }

    /// Enables pf again with a new reference if another program stopped it, which dropped this
    /// one. Returns whether it had to.
    ///
    /// # Errors
    ///
    /// Returns an error when pfctl does not say whether pf is enabled, and as [`Self::take`]
    /// does. The next call tries again.
    pub fn renew(&mut self) -> Result<bool, String> {
        if self.token.is_some() && self.pf_is_running()? {
            return Ok(false);
        }
        self.token = None;
        self.acquire()?;
        Ok(true)
    }

    /// Releases the reference. pf stops unless another reference is left.
    ///
    /// # Errors
    ///
    /// Returns an error when the reference is still held. Its token stays recorded, for the
    /// next [`Self::take`] to release.
    pub fn release(mut self) -> Result<(), String> {
        self.release_held()
    }

    /// Leaves pf enabled when this process ends. The token stays recorded, for the next
    /// [`Self::take`] to release.
    pub fn keep(mut self) {
        self.token = None;
    }

    fn release_held(&mut self) -> Result<(), String> {
        match self.token.take() {
            Some(token) => release(&token, &self.token_file, self.run),
            None => Ok(()),
        }
    }
}

impl Drop for PfReference {
    fn drop(&mut self) {
        let _ = self.release_held();
    }
}

/// Releases the reference whose token an earlier process recorded in `token_file`, if any.
///
/// # Errors
///
/// Returns an error when the record cannot be read or removed, holds no token, or names a
/// reference that is still held.
pub(crate) fn release_recorded(token_file: &Path) -> Result<(), String> {
    release_recorded_with(token_file, HOST)
}

fn release_recorded_with(token_file: &Path, run: RunPfctl) -> Result<(), String> {
    match recorded_token(token_file)? {
        Some(token) => release(&token, token_file, run),
        None => Ok(()),
    }
}

/// Releases the reference `token` names, and forgets its record in `token_file`.
fn release(token: &str, token_file: &Path, run: RunPfctl) -> Result<(), String> {
    if let Err(error) = run(MacosPfctlCommand::Release(token))
        && is_held(token, run)?
    {
        return Err(error);
    }
    remove_divert_state(token_file)
}

/// Whether pf still holds the reference `token` names, by `pfctl -s References`, which lists
/// the token of each (`pfctl(8)`).
///
/// It is asked when pfctl would not release a token. After a restart of the host or a stop of
/// pf that is because pf no longer knows the token, and another program may have enabled pf
/// since, so pf being enabled does not show that the reference is still there.
///
/// A listing that fails counts as one without the token: the kernel has nothing to list when
/// there are no references (XNU `bsd/net/pf_ioctl.c`, `DIOCGETSTARTERS`). To be wrong about
/// that keeps pf enabled until the host restarts. To be wrong the other way would fail every
/// later cleanup.
fn is_held(token: &str, run: RunPfctl) -> Result<bool, String> {
    Ok(pf_running(run)?
        && run(MacosPfctlCommand::ListReferences)
            .is_ok_and(|listing| listing.stdout.split_whitespace().any(|word| word == token)))
}

/// Whether pf is enabled, by `pfctl -s info`.
fn pf_running(run: RunPfctl) -> Result<bool, String> {
    pf_enabled(&run(MacosPfctlCommand::Status)?.stdout)
        .ok_or_else(|| "pfctl -s info printed no status".to_owned())
}

fn recorded_token(token_file: &Path) -> Result<Option<String>, String> {
    let token = match std::fs::read_to_string(token_file) {
        Ok(token) => token,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("could not read pf token: {e}")),
    };
    let token = token.trim();
    if !is_token(token) {
        return Err("invalid pf token".into());
    }
    Ok(Some(token.to_owned()))
}

fn parse_token(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let token = line
            .split_once(':')
            .filter(|(label, _)| label.trim().eq_ignore_ascii_case("token"))?
            .1
            .trim();
        is_token(token).then(|| token.to_owned())
    })
}

/// Whether `text` can be a pf enable token, which XNU keeps as a `u_int64_t`
/// (`struct pfioc_remove_token`) and pfctl prints in decimal. Nothing else reaches `pfctl -X`.
fn is_token(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit()) && text.parse::<u64>().is_ok()
}

/// Whether `pfctl -s info` reports pf enabled, or `None` when it prints no status.
///
/// `pfctl(8)` says only that `-s info` shows "filter information". Apple has not published its
/// pfctl source; the BSD pfctl it derives from starts the listing with `Status: Enabled` or
/// `Status: Disabled`, then how long pf has been in that state, then the debug level
/// (FreeBSD `sbin/pfctl/pfctl_parser.c`, `print_status`).
fn pf_enabled(info: &str) -> Option<bool> {
    info.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next() != Some("Status:") {
            return None;
        }
        match words.next() {
            Some("Enabled") => Some(true),
            Some("Disabled") => Some(false),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// pf's enable references, as XNU `bsd/net/pf_ioctl.c` keeps them.
    #[derive(Default)]
    struct Pf {
        running: bool,
        /// The tokens of the references held, `DIOCSTARTREF`'s.
        tokens: Vec<u64>,
        issued: u64,
        /// How often pf went from disabled to enabled.
        starts: u32,
        /// Fails every `-X`, as when pfctl cannot open `/dev/pf`.
        refuse_release: bool,
    }

    impl Pf {
        fn start(&mut self) {
            self.starts += u32::from(!self.running);
            self.running = true;
        }

        /// `pfctl -E` by some other program.
        fn enable(&mut self) -> u64 {
            self.start();
            self.issued += 1;
            // XNU hashes a kernel address, so a token says nothing about the ones before it.
            let token = u64::MAX - self.issued * 7919;
            self.tokens.push(token);
            token
        }

        /// `pfctl -d`, and what a restart of the host leaves.
        fn stop(&mut self) {
            self.running = false;
            self.tokens.clear();
        }

        fn release(&mut self, token: &str) -> Result<(), String> {
            let held = self
                .tokens
                .iter()
                .position(|held| self.running && held.to_string() == token);
            match held {
                Some(index) if !self.refuse_release => {
                    self.tokens.remove(index);
                    self.running = !self.tokens.is_empty();
                    Ok(())
                }
                _ => Err("pfctl -X failed".to_owned()),
            }
        }
    }

    thread_local! {
        static PF: RefCell<Pf> = RefCell::default();
    }

    fn pf<T>(with: impl FnOnce(&mut Pf) -> T) -> T {
        PF.with_borrow_mut(with)
    }

    fn model(command: MacosPfctlCommand<'_>) -> Result<CommandOutput, String> {
        pf(|pf| {
            let mut output = CommandOutput::default();
            match command {
                MacosPfctlCommand::Enable => {
                    output.stderr = format!("pf enabled\nToken : {}\n", pf.enable());
                }
                MacosPfctlCommand::Release(token) => pf.release(token)?,
                MacosPfctlCommand::Status => {
                    let status = if pf.running { "Enabled" } else { "Disabled" };
                    output.stdout = format!("Status: {status} for 0 days 00:00:01\n");
                }
                MacosPfctlCommand::ListReferences if pf.tokens.is_empty() => {
                    return Err("pfctl -s References failed".to_owned());
                }
                MacosPfctlCommand::ListReferences => {
                    let rows = pf.tokens.iter();
                    output.stdout = rows
                        .map(|token| format!("812 some-program {token} 1766400000"))
                        .collect::<Vec<_>>()
                        .join("\n");
                }
                other => panic!("a reference does not run {other:?}"),
            }
            Ok(output)
        })
    }

    /// An empty directory for the token file, removed when the test ends.
    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "netmetrics-pf-reference-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            std::fs::create_dir_all(&path).expect("state directory");
            Self(path)
        }

        fn token_file(&self) -> PathBuf {
            self.0.join("token")
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn take(token_file: &Path) -> PfReference {
        PfReference::take_with(token_file, model).expect("reference")
    }

    /// Ends the process that holds `reference`, as a crash does: nothing is released.
    fn crash(reference: PfReference) {
        std::mem::forget(reference);
    }

    #[test]
    fn pf_is_enabled_for_as_long_as_the_reference_is_held() {
        let directory = Directory::new();
        let file = directory.token_file();

        let reference = take(&file);
        assert!(pf(|pf| pf.running));
        assert_eq!(
            recorded_token(&file).unwrap(),
            Some(pf(|pf| pf.tokens[0]).to_string())
        );
        reference.release().expect("release");
        assert!(!pf(|pf| pf.running));
        assert!(!file.exists());

        drop(take(&file));
        assert!(!pf(|pf| pf.running));
        assert!(!file.exists());
    }

    #[test]
    fn another_programs_reference_is_left_alone() {
        let directory = Directory::new();
        let theirs = pf(Pf::enable);
        take(&directory.token_file()).release().expect("release");
        assert!(pf(|pf| pf.running));
        assert_eq!(pf(|pf| pf.tokens.clone()), [theirs]);
    }

    /// A process that crashed holding a reference and one that kept it leave the same thing
    /// behind. The next one takes over without disabling pf in between.
    #[test]
    fn a_reference_left_behind_is_replaced_without_a_gap() {
        for leave in [crash, PfReference::keep] {
            pf(|pf| *pf = Pf::default());
            let directory = Directory::new();
            let file = directory.token_file();
            leave(take(&file));
            assert!(pf(|pf| pf.running), "pf outlives the process");

            let next = take(&file);
            assert_eq!(pf(|pf| pf.tokens.len()), 1, "the old reference is gone");
            assert_eq!(pf(|pf| pf.starts), 1, "pf was never disabled");
            next.release().expect("release");
            assert!(!pf(|pf| pf.running));
        }
    }

    /// After a restart of the host, the recorded token names no reference. pf refuses it
    /// whether or not another program has enabled pf since.
    #[test]
    fn a_token_from_before_a_restart_is_no_obstacle() {
        for enabled_by_another in [false, true] {
            pf(|pf| *pf = Pf::default());
            let directory = Directory::new();
            let file = directory.token_file();
            let restart = || {
                crash(take(&file));
                pf(Pf::stop);
                if enabled_by_another {
                    pf(Pf::enable);
                }
            };

            restart();
            take(&file).release().expect("release");
            assert_eq!(pf(|pf| pf.running), enabled_by_another);

            restart();
            release_recorded_with(&file, model).expect("nothing is left to release");
            assert_eq!(pf(|pf| pf.running), enabled_by_another);
            assert!(!file.exists());
        }
    }

    #[test]
    fn a_reference_is_renewed_only_after_pf_was_stopped() {
        let directory = Directory::new();
        let file = directory.token_file();
        let mut reference = take(&file);
        assert_eq!(reference.renew(), Ok(false));

        pf(Pf::stop);
        assert_eq!(reference.renew(), Ok(true));
        assert!(pf(|pf| pf.running));
        assert_eq!(pf(|pf| pf.tokens.len()), 1);
        assert_eq!(reference.renew(), Ok(false));

        reference.release().expect("release");
        assert!(!pf(|pf| pf.running));
        assert!(!file.exists());
    }

    #[test]
    fn releasing_a_reference_pf_has_dropped_succeeds() {
        for enabled_again in [false, true] {
            pf(|pf| *pf = Pf::default());
            let directory = Directory::new();
            let file = directory.token_file();
            let reference = take(&file);
            pf(Pf::stop);
            if enabled_again {
                pf(Pf::enable);
            }
            reference.release().expect("nothing is left to release");
            assert_eq!(pf(|pf| pf.running), enabled_again);
            assert!(!file.exists());
        }
    }

    #[test]
    fn a_reference_that_could_not_be_released_stays_recorded() {
        let directory = Directory::new();
        let file = directory.token_file();
        let reference = take(&file);
        pf(|pf| pf.refuse_release = true);
        assert!(reference.release().is_err());
        assert!(release_recorded_with(&file, model).is_err());
        assert!(file.exists());

        pf(|pf| pf.refuse_release = false);
        release_recorded_with(&file, model).expect("a later release");
        assert!(!pf(|pf| pf.running));
        assert!(!file.exists());
    }

    #[test]
    fn a_reference_that_cannot_be_recorded_is_not_held() {
        let directory = Directory::new();
        let file = directory.0.join("missing").join("token");
        assert!(PfReference::take_with(&file, model).is_err());
        assert!(!pf(|pf| pf.running));
    }

    #[test]
    fn a_damaged_record_does_not_stop_a_new_reference() {
        let directory = Directory::new();
        let file = directory.token_file();
        std::fs::write(&file, "").expect("empty record");
        assert!(release_recorded_with(&file, model).is_err());
        take(&file).release().expect("release");
        assert!(!file.exists());
    }

    #[test]
    fn a_relative_token_file_is_refused() {
        let refused = PfReference::take(Path::new("token")).expect_err("relative");
        assert!(refused.contains("pf token file"), "{refused}");
    }

    /// The host's pfctl lists a reference by the token `-E` printed, and refuses it once it is
    /// released. pf may be enabled by others here, so only this reference is looked at.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires root; takes and releases a pf enable reference"]
    fn elevated_a_reference_is_listed_until_it_is_released() {
        let directory = Directory::new();
        let file = directory.token_file();
        let reference = PfReference::take(&file).expect("reference");
        let token = reference.token.clone().expect("token");
        let listing = HOST(MacosPfctlCommand::ListReferences).expect("listing");
        println!("{}", listing.stdout);
        assert_eq!(is_held(&token, HOST), Ok(true));

        reference.release().expect("release");
        assert_eq!(is_held(&token, HOST), Ok(false));
        assert!(!file.exists());

        // A token from before a restart, while another reference keeps pf enabled.
        let other = PfReference::take(&directory.0.join("other")).expect("other reference");
        std::fs::write(&file, &token).expect("stale record");
        release_recorded(&file).expect("nothing is left to release");
        assert!(!file.exists());
        other.release().expect("release");
    }

    #[test]
    fn enable_token_is_parsed_from_pfctl_stderr() {
        assert_eq!(
            parse_token("pf enabled\nToken : 844218394\n"),
            Some("844218394".to_owned())
        );
        assert_eq!(parse_token("no token here"), None);
    }

    /// Only a decimal `u_int64_t` is passed to `pfctl -X`; nothing that could read as an option.
    #[test]
    fn only_a_decimal_token_is_accepted() {
        assert!(is_token("18446744073709551615"));
        assert!(!is_token(""));
        assert!(!is_token("-d"));
        assert!(!is_token("+1"));
        assert!(!is_token("12 34"));
        assert!(!is_token("18446744073709551616"));
        assert_eq!(parse_token("Token : -d\n"), None);
    }

    #[test]
    fn a_recorded_token_is_read_back_until_it_is_forgotten() {
        let directory = Directory::new();
        let file = directory.token_file();

        assert_eq!(
            recorded_token(&file).expect("token"),
            None,
            "nothing recorded yet"
        );
        save_divert_state(&file, "844218394").unwrap();
        assert_eq!(
            recorded_token(&file).expect("token"),
            Some("844218394".to_owned())
        );
        // A line end after the token, as an editor leaves one, is not part of it.
        std::fs::write(&file, "844218394\n").expect("token with a line end");
        assert_eq!(
            recorded_token(&file).expect("token"),
            Some("844218394".to_owned())
        );
        // Nothing but a token is taken from the file, since it goes to `pfctl -X`.
        std::fs::write(&file, "-d\n").expect("not a token");
        assert!(recorded_token(&file).is_err());

        assert!(save_divert_state(&file, "844218394").is_err());
        remove_divert_state(&file).unwrap();
        assert!(!file.exists());
        assert_eq!(recorded_token(&file).expect("token"), None);
        remove_divert_state(&file).unwrap();
    }

    #[test]
    fn token_write_and_removal_failures_are_reported() {
        let directory = Directory::new();
        let file = directory.0.join("missing").join("token");
        assert!(save_divert_state(&file, "844218394").is_err());
        assert!(remove_divert_state(&directory.0).is_err());
        assert_eq!(recorded_token(&file).expect("token"), None);
    }

    /// The listing as BSD `print_status` writes it: the status line padded to 44 columns, then
    /// the debug level, and the time only once pf has been started or stopped.
    #[test]
    fn pf_status_is_read_from_the_info_listing() {
        let enabled = format!(
            "{:<44}{:>15}\n\nState Table                          Total             Rate\n",
            "Status: Enabled for 0 days 01:02:03", "Debug: Urgent"
        );
        assert_eq!(pf_enabled(&enabled), Some(true));
        let disabled = format!("{:<44}{:>15}\n\n", "Status: Disabled", "Debug: None");
        assert_eq!(pf_enabled(&disabled), Some(false));
        assert_eq!(pf_enabled("Status: Unknown\n"), None);
        assert_eq!(pf_enabled("State Table  Total  Rate\n"), None);
        assert_eq!(pf_enabled(""), None);
    }
}
