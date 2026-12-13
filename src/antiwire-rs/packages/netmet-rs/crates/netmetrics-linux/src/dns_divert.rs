//! Redirect of port 53 that bypasses the stub, kept in place while it is held.
//!
//! With `nft` installed the rules, `netmetrics_core::linux_dns_divert_ruleset`, live in an
//! nftables table of their own. Any root process can take them away: `nft delete table` and
//! `nft flush ruleset` delete the table, `nft flush table` empties its chains but leaves them
//! hooked, and a `dormant` flag unhooks them (`nft(8)`). Each time the watch checks, it lists
//! the table and compares that with the listing taken when the table was loaded, so every one
//! of these shows up as a difference, and the table is loaded again. Dropping the divert
//! deletes the table.
//!
//! Neither form lets a user through, root included. What they let through is a socket the
//! stub marked with [`exempt_socket`], which is how its own lookups reach an upstream.
//!
//! A host without `nft` gets the same rules through iptables,
//! `netmetrics_core::linux_iptables_divert_script`: a chain of their own in the `nat` and
//! `filter` tables of each address family, watched and put back the same way. Which of the
//! two forms a host uses is decided by whether `nft` is installed when the divert is
//! installed. A leftover one is cleared in both forms, since `nft` may have been installed
//! or removed since.
//!
//! A removal command can fail for another reason than that what it removes is gone: one
//! killed at its time limit while it waits for the xtables lock leaves the redirect in place,
//! and DNS still goes to a stub that is no longer there. So a removal lists what is left
//! after it, and removes it again while the listing shows any, for at most
//! [`REMOVAL_TIME`].

use netmetrics_core::{
    DivertReport, LINUX_IPTABLES_DIRS, LINUX_IPTABLES_DIVERT_TABLES, LINUX_NFT_PATHS,
    LinuxIptablesFamily, linux_dns_divert_disable_args, linux_dns_divert_install_args,
    linux_dns_divert_list_args, linux_dns_divert_ruleset, linux_dns_divert_table_listed,
    linux_dns_divert_tables_args, linux_iptables_divert_install_args, linux_iptables_divert_listed,
    linux_iptables_divert_remove_args, linux_iptables_divert_rules,
    linux_iptables_divert_save_args, linux_iptables_divert_script,
};
use netmetrics_sys::{DivertRules, DivertWatch, run_command};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// Longest a removal starts commands for. One started just before may run for its own
/// time limit.
const REMOVAL_TIME: Duration = Duration::from_secs(15);
/// How long a removal waits before it removes again what a listing shows is left.
const REMOVAL_RETRY_WAIT: Duration = Duration::from_secs(1);

/// Live divert. Dropping it removes its rules.
pub struct ActiveDivert {
    /// Held for its `Drop`, which stops watching and removes the rules.
    _watch: DivertWatch<LinuxDivert>,
}

/// Installs the port 53 rules, and keeps them in place until the divert drops.
///
/// `report` hears when the rules are lost, when they are back, and when they could not be
/// put back.
///
/// # Errors
///
/// Returns an error when neither `nft` nor the iptables programs are installed, or when the
/// one that is rejects the rules.
pub fn install(
    state_directory: &Path,
    redirect_v6: bool,
    report: DivertReport,
) -> Result<ActiveDivert, String> {
    let mut rules = LinuxDivert::find(redirect_v6)?;
    let (backend, record) = match &mut rules {
        LinuxDivert::Nft(rules) => (NFT, &mut rules.record),
        LinuxDivert::Iptables(rules) => (IPTABLES, &mut rules.record),
    };
    let path = state_directory.join(BACKEND_FILE);
    netmetrics_sys::save_divert_state(&path, backend)?;
    *record = Some(path);
    rules.install()?;
    Ok(ActiveDivert {
        _watch: DivertWatch::start(rules, report)?,
    })
}

/// Marks `socket` as one the divert lets through, in either form: the stub's way to its
/// upstream resolver. Call it before the socket sends anything, a TCP socket before it
/// connects, because the first packet decides where the connection goes.
///
/// # Errors
///
/// What `setsockopt` reports, which is `PermissionDenied` without `CAP_NET_ADMIN` or
/// `CAP_NET_RAW`; see `netmetrics_core::LINUX_DNS_DIVERT_EXEMPT_MARK`.
#[cfg(target_os = "linux")]
pub fn exempt_socket(socket: &impl std::os::fd::AsFd) -> std::io::Result<()> {
    socket2::SockRef::from(socket).set_mark(netmetrics_core::LINUX_DNS_DIVERT_EXEMPT_MARK)
}

const BACKEND_FILE: &str = "dns-divert-backend";
const NFT: &str = "nft";
const IPTABLES: &str = "iptables";

fn verify_backend(
    record: Option<&str>,
    nft_available: bool,
    iptables_available: bool,
) -> Result<(), String> {
    match record {
        None => Ok(()),
        Some(NFT) if nft_available => Ok(()),
        Some(IPTABLES) if iptables_available => Ok(()),
        Some(NFT | IPTABLES) => Err("required port 53 divert removal tools unavailable".into()),
        Some(_) => Err("invalid port 53 divert backend record".into()),
    }
}

/// Removes rules left by this process or a previous one, in either form.
///
/// # Errors
/// Returns an error when removing the residual divert cannot be confirmed.
pub fn disable(state_directory: Option<&Path>) -> Result<(), String> {
    let mut clean = true;
    let tool = nft();
    let mut iptables_available = true;
    if let Ok(nft) = &tool {
        clean &= remove_in_time(|_| delete_table(nft), || table_listed(nft));
    }
    // A family can outlive the tools for the other family.
    for family in LinuxIptablesFamily::ALL {
        if let Ok(family) = IptablesFamily::find(family) {
            clean &= remove_in_time(|deadline| family.remove(deadline), || family.left());
        } else {
            iptables_available = false;
        }
    }
    if let Some(dir) = state_directory {
        let path = dir.join(BACKEND_FILE);
        let record = match std::fs::read_to_string(&path) {
            Ok(value) => Some(value),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("cannot read divert backend: {e}")),
        };
        verify_backend(record.as_deref(), tool.is_ok(), iptables_available)?;
        if clean && record.is_some() {
            netmetrics_sys::remove_divert_state(&path)?;
        }
    }
    if clean {
        Ok(())
    } else {
        Err("port 53 divert removal could not be confirmed".into())
    }
}

/// Runs `remove` unless `left` shows none of the divert in place, and again while it shows
/// some left, for at most [`REMOVAL_TIME`].
fn remove_in_time(remove: impl FnMut(Instant), left: impl FnMut() -> Option<bool>) -> bool {
    remove_until_gone(
        Instant::now() + REMOVAL_TIME,
        REMOVAL_RETRY_WAIT,
        remove,
        left,
    )
}

/// Runs `remove`, which starts no command past `deadline`, unless `left` shows none of the
/// divert in place, and again `retry_wait` later while `left` shows some left and there is
/// time. `left` is `None` when the rules could not be listed: what is there is then
/// unknown, so a removal is made, but only a listing that shows some left makes another,
/// and a host whose rules cannot be listed is not kept waiting.
fn remove_until_gone(
    deadline: Instant,
    retry_wait: Duration,
    mut remove: impl FnMut(Instant),
    mut left: impl FnMut() -> Option<bool>,
) -> bool {
    if left() == Some(false) {
        return true;
    }
    loop {
        remove(deadline);
        let remaining = left();
        if Instant::now() + retry_wait >= deadline || remaining != Some(true) {
            return remaining == Some(false);
        }
        thread::sleep(retry_wait);
    }
}

/// The divert in the form this host can hold.
enum LinuxDivert {
    Nft(NftDivert),
    Iptables(IptablesDivert),
}

impl LinuxDivert {
    /// The nftables form where `nft` is installed, and otherwise the iptables one.
    fn find(redirect_v6: bool) -> Result<Self, String> {
        let no_nft = match nft() {
            Ok(nft) => return Ok(Self::Nft(NftDivert::new(nft, redirect_v6))),
            Err(no_nft) => no_nft,
        };
        IptablesDivert::find(redirect_v6)
            .map(Self::Iptables)
            .map_err(|no_iptables| format!("{no_nft}; {no_iptables}"))
    }
}

impl DivertRules for LinuxDivert {
    fn check(&mut self) -> Result<(), String> {
        match self {
            Self::Nft(rules) => rules.check(),
            Self::Iptables(rules) => rules.check(),
        }
    }

    fn install(&mut self) -> Result<(), String> {
        match self {
            Self::Nft(rules) => rules.install(),
            Self::Iptables(rules) => rules.install(),
        }
    }
}

/// The installed table, and how `nft` listed it then.
struct NftDivert {
    nft: &'static Path,
    redirect_v6: bool,
    installed: String,
    record: Option<PathBuf>,
}

impl NftDivert {
    /// The table `nft` installs, not installed yet.
    fn new(nft: &'static Path, redirect_v6: bool) -> Self {
        Self {
            nft,
            redirect_v6,
            installed: String::new(),
            record: None,
        }
    }
}

impl DivertRules for NftDivert {
    fn check(&mut self) -> Result<(), String> {
        if list_table(self.nft)? == self.installed {
            Ok(())
        } else {
            Err("the nftables table no longer holds the rules the divert loaded".to_owned())
        }
    }

    fn install(&mut self) -> Result<(), String> {
        run_command(
            self.nft,
            &linux_dns_divert_install_args(),
            Some(&linux_dns_divert_ruleset(self.redirect_v6)),
        )?;
        self.installed = list_table(self.nft)?;
        Ok(())
    }
}

// If deletion fails the next explicit cleanup reads the marker and verifies again.
fn finish_removal(record: Option<&Path>, confirmed: bool) {
    if let Some(path) = record.filter(|_| confirmed) {
        let _ = netmetrics_sys::remove_divert_state(path);
    }
}

impl Drop for NftDivert {
    fn drop(&mut self) {
        let nft = self.nft;
        finish_removal(
            self.record.as_deref(),
            remove_in_time(|_| delete_table(nft), || table_listed(nft)),
        );
    }
}

/// The divert's table as `nft list table` prints it. A missing table is an error.
fn list_table(nft: &Path) -> Result<String, String> {
    Ok(run_command(nft, &linux_dns_divert_list_args(), None)?.stdout)
}

fn delete_table(nft: &Path) {
    // nft fails when there is no table to delete, which is what a second removal finds.
    let _ = run_command(nft, &linux_dns_divert_disable_args(), None);
}

/// Whether `nft` lists the divert's table, or `None` when it lists nothing.
fn table_listed(nft: &Path) -> Option<bool> {
    run_command(nft, &linux_dns_divert_tables_args(), None)
        .ok()
        .map(|listing| linux_dns_divert_table_listed(&listing.stdout))
}

/// The installed `nft`, found in the system directories distributions put it in.
fn nft() -> Result<&'static Path, String> {
    LINUX_NFT_PATHS
        .iter()
        .map(Path::new)
        .find(|path| path.is_file())
        .ok_or_else(|| format!("nft is not installed: none of {LINUX_NFT_PATHS:?} exists"))
}

/// The iptables programs of both address families, and how they listed the divert's rules
/// when it was installed.
struct IptablesDivert {
    families: [IptablesFamily; 2],
    redirect_v6: bool,
    installed: String,
    record: Option<PathBuf>,
}

/// The programs of one address family.
struct IptablesFamily {
    family: LinuxIptablesFamily,
    rule: PathBuf,
    restore: PathBuf,
    save: PathBuf,
}

impl IptablesDivert {
    /// The programs of both families. With one family missing there is no divert: the DNS a
    /// program sends over that family would bypass the stub while the divert reported itself
    /// installed.
    fn find(redirect_v6: bool) -> Result<Self, String> {
        let [v4, v6] = LinuxIptablesFamily::ALL;
        Ok(Self {
            families: [IptablesFamily::find(v4)?, IptablesFamily::find(v6)?],
            redirect_v6,
            installed: String::new(),
            record: None,
        })
    }

    /// The divert's rules in every table of both families, as `iptables-save` prints them.
    fn rules(&self) -> Result<String, String> {
        let mut rules = String::new();
        for family in &self.families {
            for table in LINUX_IPTABLES_DIVERT_TABLES {
                let listing =
                    run_command(&family.save, &linux_iptables_divert_save_args(table), None)?;
                rules.push_str(&linux_iptables_divert_rules(&listing.stdout));
            }
        }
        Ok(rules)
    }

    /// Removes the divert's chains from both families, starting no command past `deadline`.
    fn remove(&self, deadline: Instant) {
        for family in &self.families {
            family.remove(deadline);
        }
    }

    /// Whether a listing shows any of the divert in a table of either family, or `None` when
    /// none does and some table could not be listed.
    fn left(&self) -> Option<bool> {
        let mut shown = Some(false);
        for family in &self.families {
            match family.left() {
                Some(true) => return Some(true),
                Some(false) => {}
                None => shown = None,
            }
        }
        shown
    }
}

impl DivertRules for IptablesDivert {
    fn check(&mut self) -> Result<(), String> {
        if self.rules()? == self.installed {
            Ok(())
        } else {
            Err("iptables no longer holds the rules the divert loaded".to_owned())
        }
    }

    /// Removes what is left of the chains and loads them again. A family that loads when the
    /// other does not is removed again, so the divert is in place for both or for neither.
    fn install(&mut self) -> Result<(), String> {
        self.remove(Instant::now() + REMOVAL_TIME);
        for family in &self.families {
            let script = linux_iptables_divert_script(family.family, self.redirect_v6);
            if let Err(error) = run_command(
                &family.restore,
                &linux_iptables_divert_install_args(),
                Some(&script),
            ) {
                self.remove(Instant::now() + REMOVAL_TIME);
                return Err(error);
            }
        }
        self.installed = self.rules()?;
        Ok(())
    }
}

impl Drop for IptablesDivert {
    fn drop(&mut self) {
        finish_removal(
            self.record.as_deref(),
            remove_in_time(|deadline| self.remove(deadline), || self.left()),
        );
    }
}

impl IptablesFamily {
    fn left(&self) -> Option<bool> {
        let mut shown = Some(false);
        for table in LINUX_IPTABLES_DIVERT_TABLES {
            match run_command(&self.save, &linux_iptables_divert_save_args(table), None) {
                Ok(listing) if linux_iptables_divert_listed(&listing.stdout) => return Some(true),
                Ok(_) => {}
                Err(_) => shown = None,
            }
        }
        shown
    }
    fn find(family: LinuxIptablesFamily) -> Result<Self, String> {
        Ok(Self {
            family,
            rule: iptables_program(family.rule_program())?,
            restore: iptables_program(family.restore_program())?,
            save: iptables_program(family.save_program())?,
        })
    }

    /// Removes the divert's chain from each table, starting no command past `deadline`.
    /// Every call fails when what it removes is already gone, which is what a second removal
    /// finds.
    fn remove(&self, deadline: Instant) {
        for table in LINUX_IPTABLES_DIVERT_TABLES {
            for args in linux_iptables_divert_remove_args(table) {
                if Instant::now() >= deadline {
                    return;
                }
                let _ = run_command(&self.rule, &args, None);
            }
        }
    }
}

/// An installed iptables program, found in the system directories distributions put it in.
fn iptables_program(name: &str) -> Result<PathBuf, String> {
    LINUX_IPTABLES_DIRS
        .iter()
        .map(|directory| Path::new(directory).join(name))
        .find(|path| path.is_file())
        .ok_or_else(|| format!("{name} is not installed: it is in none of {LINUX_IPTABLES_DIRS:?}"))
}

#[test]
fn backend_marker_survives_unconfirmed_removal() {
    let path = std::env::temp_dir().join(format!("netmetrics-backend-{}", std::process::id()));
    netmetrics_sys::save_divert_state(&path, NFT).unwrap();
    finish_removal(Some(&path), false);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), NFT);
    finish_removal(Some(&path), true);
    assert!(!path.try_exists().unwrap());
}

#[test]
fn missing_tools_only_block_a_recorded_backend() {
    assert!(verify_backend(None, false, false).is_ok());
    assert!(verify_backend(Some(NFT), false, true).is_err());
    assert!(verify_backend(Some(IPTABLES), true, false).is_err());
    assert!(verify_backend(Some(NFT), true, false).is_ok());
    assert!(verify_backend(Some(""), true, true).is_err());
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Removes with `listings` as what each listing shows, returning how many removals ran
    /// and how many listings were taken.
    fn removals_and_listings(listings: &[Option<bool>]) -> (usize, usize) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let (removals, listed) = (Cell::new(0), Cell::new(0));
        remove_until_gone(
            deadline,
            Duration::ZERO,
            |given| {
                assert_eq!(given, deadline);
                removals.set(removals.get() + 1);
            },
            || {
                listed.set(listed.get() + 1);
                listings[listed.get() - 1]
            },
        );
        (removals.get(), listed.get())
    }

    /// A removal is made unless a listing shows none of the divert, and made again only
    /// while one shows some left. A listing that fails says nothing, so a removal is made
    /// then, but not made again.
    #[test]
    fn a_removal_is_made_again_while_a_listing_shows_some_left() {
        assert_eq!(removals_and_listings(&[Some(false)]), (0, 1));
        assert_eq!(removals_and_listings(&[Some(true), Some(false)]), (1, 2));
        assert_eq!(
            removals_and_listings(&[Some(true), Some(true), Some(false)]),
            (2, 3)
        );
        assert_eq!(removals_and_listings(&[None, None]), (1, 2));
        assert_eq!(removals_and_listings(&[Some(true), None]), (1, 2));
    }

    /// Rules that never go, as when another program jumps to the chain, are removed until the
    /// time is up and no longer.
    #[test]
    fn a_removal_that_leaves_rules_behind_stops_at_its_deadline() {
        let started = Instant::now();
        let removals = Cell::new(0);
        let clean = remove_until_gone(
            started + Duration::from_millis(100),
            Duration::from_millis(10),
            |_| removals.set(removals.get() + 1),
            || Some(true),
        );
        assert!(!clean);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(removals.get() > 1, "{}", removals.get());
    }

    fn saved(family: &IptablesFamily, table: &str) -> String {
        run_command(&family.save, &linux_iptables_divert_save_args(table), None)
            .expect("iptables-save")
            .stdout
    }

    /// The iptables form on a real kernel: both families load, a chain someone empties is
    /// noticed and put back, and removal leaves no rule and no chain behind.
    #[test]
    #[ignore = "requires root; installs and removes iptables chains named ANTIWIRE_DNS"]
    fn live_iptables_divert_installs_is_watched_and_is_removed() {
        let mut divert = IptablesDivert::find(true).expect("the iptables programs");
        divert.install().expect("install");
        divert.check().expect("installed rules are in place");
        assert_eq!(divert.left(), Some(true));
        // Two tables in each of two families: a jump and three rules in each.
        assert_eq!(divert.installed.lines().count(), 16, "{}", divert.installed);
        for family in &divert.families {
            let nat = saved(family, "nat");
            assert!(
                nat.contains("--dport 53 -j REDIRECT --to-ports 53"),
                "{nat}"
            );
            assert!(nat.contains("-A OUTPUT -j ANTIWIRE_DNS"), "{nat}");
            let filter = saved(family, "filter");
            assert!(filter.contains("--dport 853 -j DROP"), "{filter}");
        }

        // What `iptables -F` does to the chain: it stays hooked and redirects nothing.
        let [_, empty, _] = linux_iptables_divert_remove_args("nat");
        run_command(&divert.families[0].rule, &empty, None).expect("flush the chain");
        divert
            .check()
            .expect_err("an emptied chain is a lost divert");
        divert.install().expect("install again");
        divert.check().expect("the rules are back");
        assert_eq!(divert.installed.lines().count(), 16, "{}", divert.installed);

        let families = IptablesDivert::find(true).expect("the iptables programs");
        drop(divert);
        assert_eq!(families.left(), Some(false));
        assert_eq!(
            families.rules().expect("list"),
            "",
            "rules were left behind"
        );
        for family in &families.families {
            for table in LINUX_IPTABLES_DIVERT_TABLES {
                assert!(
                    !saved(family, table).contains("ANTIWIRE_DNS"),
                    "a chain was left in {table}"
                );
            }
        }
    }

    /// An iptables divert a previous process left is cleared, also on a host that has had
    /// `nft` installed since and would install the nftables form now.
    #[test]
    #[ignore = "requires root; installs and removes iptables chains named ANTIWIRE_DNS"]
    fn live_a_leftover_iptables_divert_is_cleared() {
        let mut divert = IptablesDivert::find(true).expect("the iptables programs");
        divert.install().expect("install");
        std::mem::forget(divert);

        disable(None).expect("remove divert");
        let families = IptablesDivert::find(true).expect("the iptables programs");
        assert_eq!(families.left(), Some(false));
        assert_eq!(
            families.rules().expect("list"),
            "",
            "rules were left behind"
        );
    }
}
