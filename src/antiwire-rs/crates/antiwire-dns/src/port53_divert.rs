//! The port 53 divert a running resolver holds, installed off the resolver's own start.
//!
//! Installing it can take long: on Windows the first install downloads the `WinDivert`
//! package, which waits on the network. So the install runs on a blocking thread, and the
//! resolver's start waits for it only briefly. An install that outlasts the wait carries
//! on, and says how it ended itself.
//!
//! The divert is one per host: a table, an anchor or a driver filter that every install
//! names alike. So installs run one after another, and one that ends after the divert
//! was removed takes out what it installed.
//!
//! `netmetrics` keeps the divert's state where it is told to, and it is told the daemon's
//! data directory: see [`state_dir`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use antiwire_store::{DaemonSetting, DnsBypass};
use netmetrics::dns_divert::DivertEvent;
use parking_lot::Mutex;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// Whether this process can send DNS that bypasses the resolver back to it. Windows needs
/// `WinDivert` for that, turned on in `netmetrics`: [`crate::apply_windivert_setting`].
///
/// `netmetrics` is asked, and not the settings: it is what picks the divert's form, and a
/// setting that allows `WinDivert` does not turn it on where its package has no directory.
#[cfg(windows)]
pub(crate) fn can_redirect() -> bool {
    redirects_on_windows(
        netmetrics::windivert::is_supported(),
        netmetrics::windivert::is_enabled(),
    )
}

/// Whether `netmetrics` installs its divert on Windows as a redirect: only a build that
/// has a `WinDivert` driver (`supported`) does, and only while `WinDivert` is turned on
/// (`enabled`).
///
/// The switch is not enough. It turns on for ARM64 as well, where there is no driver to
/// turn on, and `netmetrics` then installs the block.
#[cfg(windows)]
const fn redirects_on_windows(supported: bool, enabled: bool) -> bool {
    supported && enabled
}

/// Whether this process can send DNS that bypasses the resolver back to it. Off Windows it
/// always can.
#[cfg(not(windows))]
pub(crate) const fn can_redirect() -> bool {
    true
}

/// What the divert is to do for `settings`: what they ask for (`DaemonSetting::dns_bypass`),
/// within what this process can do. `None` when they ask for a redirect that is out of
/// reach and did not choose the block: nothing is installed then, against the settings.
///
/// Settings that allow `WinDivert` ask for a redirect. Where `WinDivert` could not be turned
/// on, or this build has no driver for it (`can_redirect` is false), `netmetrics` would
/// install the block in its place without saying so. A block cuts off an application that has no other way to resolve, which is
/// why it is the user's to choose, with `dns_bypass_blocking_enabled`. So the block is
/// installed for settings that chose it, and for the others nothing is: DNS sent past the
/// resolver then goes unfiltered, which the resolver's start reports as a gap.
pub(crate) fn bypass_in_reach(settings: &DaemonSetting, can_redirect: bool) -> Option<DnsBypass> {
    match settings.dns_bypass() {
        DnsBypass::Redirected if !can_redirect => settings
            .dns_bypass_blocking_enabled
            .then_some(DnsBypass::Refused),
        asked => Some(asked),
    }
}

/// Whether the divert for `updated` is another than the one for `previous`, so whether a
/// running resolver has to be restarted to change it.
///
/// The settings can ask for the same and still get another: while a redirect is out of
/// reach, switching the block on or off changes what is installed in its place.
pub(crate) fn divert_differs(
    previous: &DaemonSetting,
    updated: &DaemonSetting,
    can_redirect: bool,
) -> bool {
    previous.dns_bypass() != updated.dns_bypass()
        || bypass_in_reach(previous, can_redirect) != bypass_in_reach(updated, can_redirect)
}

/// Hears what becomes of the divert once it is installed.
pub(crate) type DivertReport = Box<dyn Fn(DivertEvent) + Send>;

/// An installed divert. It is kept only for its `Drop`, which removes it from the host.
pub(crate) type InstalledDivert = Box<dyn Send>;

/// Installs the divert on the host. May block for as long as a download takes.
pub(crate) type InstallDivert =
    Arc<dyn Fn(bool, DivertReport) -> Result<InstalledDivert, String> + Send + Sync>;

/// How an install had ended when the wait for it was over.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DivertInstall {
    Installed,
    /// Not installed, and why.
    Failed(String),
    /// Still under way. A failure is told to whoever asked for the install, later.
    Pending,
}

impl From<Result<(), String>> for DivertInstall {
    fn from(result: Result<(), String>) -> Self {
        match result {
            Ok(()) => Self::Installed,
            Err(detail) => Self::Failed(detail),
        }
    }
}

#[derive(Default)]
struct Slot {
    /// Counts removals. An install that ends after one is no longer wanted.
    removals: u64,
    installed: Option<InstalledDivert>,
}

/// The port 53 divert, installed or not, and the installs that bring it up.
pub(crate) struct Port53Divert {
    install: InstallDivert,
    slot: Arc<Mutex<Slot>>,
    /// The install asked for last. The next one waits for it to end.
    installing: Option<JoinHandle<()>>,
}

/// The directory `netmetrics` keeps the divert's state in: the daemon's data directory.
///
/// On macOS that state is the token of the pf reference the divert holds, which a later
/// process, such as the reaper, releases for a daemon that died holding it. It is where
/// `netmetrics` kept the token while it read `ANTIWIRE_DATA_DIR` for itself, so a token an
/// older daemon recorded is still found.
///
/// `netmetrics` takes only an absolute path, and `--data-dir` may name a relative one. That
/// one is resolved against the working directory, as the system resolves every other path
/// under the data directory, so it names the same place as before. A path that cannot be
/// resolved is passed as it is, for `netmetrics` to refuse.
fn state_dir(data_dir: &Path) -> PathBuf {
    std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf())
}

/// Removes whatever is left of a divert on this host, with the state that a divert which
/// kept it in `data_dir` left there. On Linux and macOS that runs `nft` or `pfctl`.
pub(crate) fn clear_leftover(data_dir: &Path) -> bool {
    if let Err(error) = netmetrics::dns_divert::clear_leftover(&state_dir(data_dir)) {
        warn!(%error, "what a port 53 bypass divert left behind was not all removed");
        return false;
    }
    true
}

impl Port53Divert {
    /// The divert of this host, through `netmetrics`, which keeps its state in `data_dir`.
    pub(crate) fn on_host(data_dir: &Path) -> Self {
        let state_dir = state_dir(data_dir);
        Self::installing_with(Arc::new(move |redirect_v6, report| {
            let divert = netmetrics::dns_divert::start(&state_dir, redirect_v6, report)?;
            Ok(Box::new(divert) as InstalledDivert)
        }))
    }

    /// A divert that `install` installs.
    pub(crate) fn installing_with(install: InstallDivert) -> Self {
        Self {
            install,
            slot: Arc::new(Mutex::new(Slot::default())),
            installing: None,
        }
    }

    /// Installs the divert off this task, and waits up to `wait` for it.
    ///
    /// An install that takes longer carries on and is kept once it succeeds. If it
    /// fails, `late_failure` hears why; it hears nothing of an install the wait saw the
    /// end of, nor of one that [`take`](Self::take) overtook.
    pub(crate) async fn install(
        &mut self,
        redirect_v6: bool,
        report: DivertReport,
        wait: Duration,
        late_failure: impl FnOnce(String) + Send + 'static,
    ) -> DivertInstall {
        let wanted = self.slot.lock().removals;
        let (install, slot) = (Arc::clone(&self.install), Arc::clone(&self.slot));
        let previous = self.installing.take();
        let (ended, mut outcome) = oneshot::channel();
        self.installing = Some(tokio::spawn(async move {
            if let Some(previous) = previous {
                // However it ended, it is over, which is all the next install needs.
                let _ = previous.await;
            }
            let installing = tokio::task::spawn_blocking(move || {
                install_if_wanted(&install, &slot, wanted, redirect_v6, report)
            });
            let result = match installing.await {
                Ok(Some(result)) => result,
                Ok(None) => return,
                Err(error) => Err(format!("the install did not finish: {error}")),
            };
            if let Err(unheard) = ended.send(result) {
                match unheard {
                    Ok(()) => info!("port 53 bypass divert is in place, after a slow install"),
                    Err(detail) => late_failure(detail),
                }
            }
        }));
        match tokio::time::timeout(wait, &mut outcome).await {
            Ok(Ok(result)) => result.into(),
            Ok(Err(_)) => DivertInstall::Failed("the install was abandoned".to_owned()),
            Err(_) => {
                // Closed first, so that a result which arrives from now on goes to
                // `late_failure`, and one that arrived just before is read here.
                outcome.close();
                outcome
                    .try_recv()
                    .map_or(DivertInstall::Pending, DivertInstall::from)
            }
        }
    }

    /// Takes the divert out of service, and returns it if it was installed. An install
    /// still under way removes its own when it ends.
    ///
    /// What is returned stays on the host until it is dropped, which can take a while (on
    /// Windows it joins the divert's packet thread, elsewhere it runs `nft` or `pfctl`), so
    /// the caller drops it off the runtime.
    #[must_use = "the divert stays on the host until it is dropped"]
    pub(crate) fn take(&mut self) -> Option<InstalledDivert> {
        let mut slot = self.slot.lock();
        slot.removals += 1;
        slot.installed.take()
    }

    /// Invalidate queued installs first. A timeout means the host is still
    /// being changed and it is unsafe to sweep its rules yet.
    pub(crate) async fn remove(
        &mut self,
        wait: Duration,
    ) -> Result<Option<InstalledDivert>, tokio::time::error::Elapsed> {
        let installed = self.take();
        if installed.is_none() {
            tokio::time::timeout(wait, self.wait_for_install()).await?;
        }
        Ok(installed)
    }

    /// A late install drops its own rules on the blocking thread. Borrow its
    /// handle so a timeout leaves it available to shutdown or the next install.
    pub(crate) async fn wait_for_install(&mut self) {
        let Some(task) = self.installing.as_mut() else {
            return;
        };
        let result = task.await;
        self.installing = None;
        if let Err(error) = result {
            warn!(%error, "port 53 divert install task failed during teardown");
        }
    }

    #[cfg(test)]
    pub(crate) fn is_installed(&self) -> bool {
        self.slot.lock().installed.is_some()
    }
}

/// Runs `install` and keeps its divert in `slot`, unless the divert has been removed since
/// `wanted` was read. Returns `None` then, with nothing left installed.
fn install_if_wanted(
    install: &InstallDivert,
    slot: &Mutex<Slot>,
    wanted: u64,
    redirect_v6: bool,
    report: DivertReport,
) -> Option<Result<(), String>> {
    if slot.lock().removals != wanted {
        return None;
    }
    let installed = install(redirect_v6, report);
    let mut held = slot.lock();
    if held.removals != wanted {
        drop(held);
        // Removed while it was being installed: dropping it takes it out again.
        drop(installed);
        return None;
    }
    Some(installed.map(|divert| held.installed = Some(divert)))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::time::Instant;

    use super::*;

    /// Long enough for an install that does not wait on anything.
    const PLENTY: Duration = Duration::from_secs(10);
    /// Short enough to give up on an install that is held back.
    const BRIEF: Duration = Duration::from_millis(20);

    /// Stands in for an installed divert, and records that it was removed.
    struct Fake(Arc<AtomicBool>);

    impl Drop for Fake {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn report() -> DivertReport {
        Box::new(|_| ())
    }

    /// An install that succeeds once `gate` lets it through, counting its calls.
    fn held_back(
        gate: Receiver<()>,
        calls: &Arc<AtomicUsize>,
        removed: &Arc<AtomicBool>,
    ) -> InstallDivert {
        let (gate, calls, removed) = (Mutex::new(gate), Arc::clone(calls), Arc::clone(removed));
        Arc::new(move |_, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            gate.lock().recv().expect("gate");
            Ok(Box::new(Fake(Arc::clone(&removed))) as InstalledDivert)
        })
    }

    async fn wait_until(what: &str, mut holds: impl FnMut() -> bool) {
        let deadline = Instant::now() + PLENTY;
        while !holds() {
            assert!(Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn never(_: String) {
        panic!("the wait saw this install end");
    }

    /// Settings that ask for the redirect, with the block chosen as well or not. Off
    /// Windows every setting with packet rules asks for it; Windows needs `WinDivert` on.
    fn asking_for_a_redirect(blocking: bool) -> DaemonSetting {
        let settings = DaemonSetting {
            windivert_enabled: true,
            dns_bypass_blocking_enabled: blocking,
            ..DaemonSetting::default()
        };
        assert_eq!(settings.dns_bypass(), DnsBypass::Redirected);
        settings
    }

    #[test]
    fn a_redirect_in_reach_is_what_the_divert_does() {
        for blocking in [false, true] {
            assert_eq!(
                bypass_in_reach(&asking_for_a_redirect(blocking), true),
                Some(DnsBypass::Redirected)
            );
        }
    }

    /// `WinDivert` is allowed and could not be turned on. `netmetrics` would install the
    /// block for either of these settings, and only one of them chose it.
    #[test]
    fn a_redirect_out_of_reach_becomes_a_block_only_where_the_user_chose_the_block() {
        assert_eq!(
            bypass_in_reach(&asking_for_a_redirect(true), false),
            Some(DnsBypass::Refused)
        );
        assert_eq!(bypass_in_reach(&asking_for_a_redirect(false), false), None);
    }

    /// A redirect needs the driver and the switch both. On ARM64 the switch turns on and
    /// there is no driver: settings left over from another machine that allow `WinDivert`
    /// must not pass there for a redirect in reach, or `netmetrics` installs a block the
    /// user did not choose and nothing says so.
    #[cfg(windows)]
    #[test]
    fn windows_redirects_only_with_a_driver_that_is_turned_on() {
        assert!(redirects_on_windows(true, true));
        assert!(!redirects_on_windows(true, false));
        assert!(!redirects_on_windows(false, true));
        assert!(!redirects_on_windows(false, false));
    }

    /// Nothing in these tests turns `WinDivert` on, so on every architecture the redirect
    /// is out of reach here.
    #[cfg(windows)]
    #[test]
    fn windows_has_no_redirect_in_reach_until_windivert_is_turned_on() {
        assert!(!can_redirect());
    }

    /// What the settings ask for without a redirect does not depend on one being in reach.
    #[test]
    fn settings_that_ask_for_no_redirect_get_what_they_ask_for() {
        let packet_rules_off = DaemonSetting {
            private_relay_compatibility: true,
            ..asking_for_a_redirect(true)
        };
        for can_redirect in [false, true] {
            assert_eq!(
                bypass_in_reach(&packet_rules_off, can_redirect),
                Some(DnsBypass::Open)
            );
        }
    }

    /// With the redirect out of reach the settings ask for the same before and after the
    /// block is switched, and what is installed changes: the resolver must restart, or a
    /// block the user switched off stays.
    #[test]
    fn switching_the_block_changes_the_divert_while_the_redirect_is_out_of_reach() {
        let (with, without) = (asking_for_a_redirect(true), asking_for_a_redirect(false));
        assert!(divert_differs(&with, &without, false));
        assert!(divert_differs(&without, &with, false));
        assert!(!divert_differs(&with, &with.clone(), false));
        // In reach, both get the redirect.
        assert!(!divert_differs(&with, &without, true));
    }

    #[test]
    fn settings_that_ask_for_another_divert_change_it() {
        let redirect = asking_for_a_redirect(true);
        let packet_rules_off = DaemonSetting {
            private_relay_compatibility: true,
            ..redirect.clone()
        };
        for can_redirect in [false, true] {
            assert!(divert_differs(&redirect, &packet_rules_off, can_redirect));
        }
    }

    /// What the settings ask for counts even where what is in reach is the same. By the
    /// time a change that forbids `WinDivert` is looked at, the driver is already off, so
    /// both settings are in reach as the block, and the redirect that is installed must
    /// still go.
    #[cfg(windows)]
    #[test]
    fn forbidding_windivert_changes_the_divert_though_the_block_stands_in_both_times() {
        let allowed = asking_for_a_redirect(true);
        let forbidden = DaemonSetting {
            windivert_enabled: false,
            ..allowed.clone()
        };
        assert_eq!(
            bypass_in_reach(&allowed, false),
            bypass_in_reach(&forbidden, false)
        );
        assert!(divert_differs(&allowed, &forbidden, false));
    }

    /// The token an older daemon recorded on macOS is in the data directory, and
    /// `netmetrics` now looks for it only where it is told to.
    #[test]
    fn the_divert_keeps_its_state_in_the_data_directory() {
        let data_dir = tempfile::tempdir().expect("data directory");
        assert_eq!(state_dir(data_dir.path()), data_dir.path());
    }

    /// `netmetrics` refuses a relative directory, and a daemon started with a relative
    /// `--data-dir` must keep its divert. The directory it names is the one the relative
    /// path named all along.
    #[test]
    fn a_relative_data_directory_is_named_from_the_working_directory() {
        let working = std::env::current_dir().expect("working directory");
        let state = state_dir(Path::new("data"));
        assert!(state.is_absolute());
        assert_eq!(state, working.join("data"));
    }

    #[tokio::test]
    async fn an_install_that_ends_in_time_is_held_until_it_is_removed() {
        let removed = Arc::new(AtomicBool::new(false));
        let fake = Arc::clone(&removed);
        let mut divert = Port53Divert::installing_with(Arc::new(move |_, _| {
            Ok(Box::new(Fake(Arc::clone(&fake))) as InstalledDivert)
        }));

        let outcome = divert.install(true, report(), PLENTY, never).await;

        assert_eq!(outcome, DivertInstall::Installed);
        assert!(divert.is_installed());
        assert!(!removed.load(Ordering::SeqCst));

        drop(divert.take());
        assert!(removed.load(Ordering::SeqCst));
        assert!(!divert.is_installed());
    }

    #[tokio::test]
    async fn an_install_that_fails_in_time_tells_only_the_one_waiting() {
        let mut divert =
            Port53Divert::installing_with(Arc::new(|_, _| Err("no permission".to_owned())));

        let outcome = divert.install(true, report(), PLENTY, never).await;

        assert_eq!(outcome, DivertInstall::Failed("no permission".to_owned()));
        assert!(!divert.is_installed());
    }

    impl Port53Divert {
        /// An install that has started on the blocking thread and outlasted
        /// the caller's wait. Sending on the channel lets it finish.
        pub(crate) async fn pending_install() -> (Self, Sender<()>, Arc<AtomicBool>) {
            let (open, gate) = mpsc::channel();
            let calls = Arc::new(AtomicUsize::new(0));
            let removed = Arc::new(AtomicBool::new(false));
            let mut divert = Self::installing_with(held_back(gate, &calls, &removed));
            assert_eq!(
                divert.install(true, report(), BRIEF, never).await,
                DivertInstall::Pending
            );
            wait_until("install never started", || {
                calls.load(Ordering::SeqCst) == 1
            })
            .await;
            (divert, open, removed)
        }
    }

    #[tokio::test]
    async fn a_slow_install_is_not_waited_for_and_is_kept_once_it_succeeds() {
        let (divert, open, removed) = Port53Divert::pending_install().await;
        assert!(!divert.is_installed());

        open.send(()).expect("open the gate");
        wait_until("the slow install was not kept", || divert.is_installed()).await;
        assert!(!removed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_slow_install_that_fails_says_so_itself() {
        let (open, gate): (Sender<()>, Receiver<()>) = mpsc::channel();
        let gate = Mutex::new(gate);
        let mut divert = Port53Divert::installing_with(Arc::new(move |_, _| {
            gate.lock().recv().expect("gate");
            Err("the download failed".to_owned())
        }));
        let (told, failures) = mpsc::channel();

        let outcome = divert
            .install(true, report(), BRIEF, move |detail| {
                told.send(detail).expect("tell");
            })
            .await;
        assert_eq!(outcome, DivertInstall::Pending);

        open.send(()).expect("open the gate");
        let failure = tokio::task::spawn_blocking(move || failures.recv_timeout(PLENTY))
            .await
            .expect("join");
        assert_eq!(failure.as_deref(), Ok("the download failed"));
        assert!(!divert.is_installed());
    }

    #[tokio::test]
    async fn a_slow_install_overtaken_by_a_removal_takes_out_what_it_installed() {
        let (mut divert, open, removed) = Port53Divert::pending_install().await;
        assert!(divert.remove(BRIEF).await.is_err(), "must defer the sweep");
        assert!(divert.installing.is_some(), "timeout must retain the task");
        {
            let shutdown = divert.wait_for_install();
            tokio::pin!(shutdown);
            assert!(futures_util::poll!(&mut shutdown).is_pending());
            open.send(()).expect("open the gate");
            tokio::time::timeout(PLENTY, shutdown)
                .await
                .expect("drained");
        }
        assert!(divert.installing.is_none());
        assert!(removed.load(Ordering::SeqCst));
        assert!(!divert.is_installed());
    }

    /// Two installs at once would each replace the other's divert, and the one no longer
    /// wanted would then take the wanted one out.
    #[tokio::test]
    async fn the_next_install_waits_for_the_one_under_way() {
        let (open, gate) = mpsc::channel();
        let calls = Arc::new(AtomicUsize::new(0));
        let removed = Arc::new(AtomicBool::new(false));
        let mut divert = Port53Divert::installing_with(held_back(gate, &calls, &removed));

        assert_eq!(
            divert.install(true, report(), BRIEF, never).await,
            DivertInstall::Pending
        );
        drop(divert.take());
        assert_eq!(
            divert.install(true, report(), BRIEF, never).await,
            DivertInstall::Pending
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the second install started while the first was under way"
        );

        open.send(()).expect("let the first through");
        wait_until("the second install never started", || {
            calls.load(Ordering::SeqCst) == 2
        })
        .await;
        assert!(removed.load(Ordering::SeqCst), "the first was overtaken");
        removed.store(false, Ordering::SeqCst);

        open.send(()).expect("let the second through");
        wait_until("the second install was not kept", || divert.is_installed()).await;
        assert!(!removed.load(Ordering::SeqCst));
    }
}
