import type { UpdateNotice } from '#shared/ipc.ts';
import { api, type UpdateActionResult } from '#lib/api/daemon.ts';
import { m } from '#lib/i18n/messages.ts';
import { updateFooterView } from '#lib/models/update-status.ts';
import { Epoch } from '#lib/state/epoch.ts';
import { Reactive } from '#lib/state/reactive.ts';
import type { UpdateStatus } from '#lib/types/index.ts';
import { daemonErrorMessage, debugError, formatErrorMessage } from '#lib/utils/index.ts';

/** The daemon calls the store makes; a fake in tests. */
export interface UpdatesClient {
  getUpdateStatus(): Promise<UpdateStatus>;
  checkForUpdates(): Promise<UpdateStatus>;
  installUpdate(version: string): Promise<UpdateActionResult>;
  relaunchClient(): Promise<{ relaunched: boolean }>;
  showUpdateNotification(notice: UpdateNotice): Promise<void>;
  clearUpdateNotification(): Promise<void>;
}

/** How long the user can stop the client from restarting itself after an update. */
export const AUTO_RESTART_MS = 2_500;

/**
 * Where the restart stands while the daemon runs another version than this client: a button
 * offers it, it starts by itself in a moment, it is under way, or it failed and the user has to.
 */
export type RestartStep = 'offer' | 'countdown' | 'relaunching' | 'manual';

/**
 * The update status the footer and the Updates settings section share, and the install
 * dialog either of them can open. Only a click starts a check outside the daemon's own
 * schedule, and only the dialog's Install button starts an install. The client restarts
 * itself only after an install started here, so it cannot go on restarting itself.
 */
export class UpdatesStore extends Reactive {
  status: UpdateStatus | null = null;
  /** A manual check is running. */
  checking = false;
  /** Why the last manual check could not reach the daemon; empty otherwise. */
  checkFailure = '';
  installDialogOpen = false;
  installSubmitting = false;
  /** Why the daemon refused the last Install click, shown until the dialog is reopened. */
  installError = '';
  restart: RestartStep = 'offer';
  #countdown: ReturnType<typeof setTimeout> | undefined;
  /** The daemon accepted an install from this client, and it has not ended yet. */
  #installing = false;

  /**
   * Ends whenever a manual check or an install starts or finishes. A background refresh
   * that began before read the status before one of them changed it.
   */
  readonly #refreshes = new Epoch();

  /** The release the system notification is about; empty when there is none. */
  #announced = '';

  /** A check was asked for while one was running, which may have read the old settings. */
  #recheck = false;

  constructor(private readonly client: UpdatesClient) {
    super();
  }

  /**
   * Keeps the last status on failure: the daemon is usually restarting while an update
   * installs. Also keeps it when a check or an install ran meanwhile, whose own answer
   * is the newer one.
   */
  refresh = async (): Promise<void> => {
    const wanted = this.#refreshes.current();
    try {
      const status = await this.client.getUpdateStatus();
      if (!wanted()) return;
      this.#adopt(status);
      this.changed();
    } catch (error) {
      debugError('updates', 'status-failed', error);
    }
  };

  /**
   * Asks the daemon to read the release feeds now. Asking while a check runs makes it run
   * once more, so the last answer is for the channel saved last.
   */
  check = async (): Promise<void> => {
    if (this.checking) {
      this.#recheck = true;
      return;
    }
    this.checking = true;
    this.#refreshes.end();
    try {
      do {
        this.#recheck = false;
        this.checkFailure = '';
        this.changed();
        await this.#checkOnce();
      } while (this.#recheck);
    } finally {
      this.checking = false;
      this.#refreshes.end();
      this.changed();
    }
  };

  async #checkOnce(): Promise<void> {
    try {
      this.#adopt(await this.client.checkForUpdates());
    } catch (error) {
      debugError('updates', 'check-failed', error);
      this.checkFailure = daemonErrorMessage(formatErrorMessage(error));
    }
  }

  /**
   * Takes a new status, and restarts the client when the update it asked for is in. A failed
   * update that could not be undone also leaves another version running, but only offers it.
   */
  #adopt(status: UpdateStatus): void {
    this.status = status;
    void this.#announce(status);
    const failed = status.state === 'failed';
    if (failed) this.#installing = false;
    const stopped = failed && this.restart === 'countdown';
    if (updateFooterView(status).kind === 'reopen' && !stopped) {
      if (this.#installing && this.restart === 'offer') {
        this.restart = 'countdown';
        this.#countdown = setTimeout(() => void this.relaunch(), AUTO_RESTART_MS);
      }
      return;
    }
    clearTimeout(this.#countdown);
    if (this.restart !== 'relaunching') this.restart = 'offer';
    if (status.state === 'up_to_date') this.#installing = false;
  }

  /**
   * Keeps the system notification in step with `status`: it is there while a release can be
   * installed, and gone once that is under way or the release no longer applies.
   */
  async #announce(status: UpdateStatus): Promise<void> {
    const view = updateFooterView(status);
    const version = view.kind === 'available' ? view.version : '';
    if (version === this.#announced) return;
    this.#announced = version;
    try {
      if (!version) await this.client.clearUpdateNotification();
      else {
        await this.client.showUpdateNotification({
          version,
          title: m.settings_updates_available_label(),
          body: m.settings_updates_available({ version }),
          action: m.settings_updates_install_button(),
        });
      }
    } catch (error) {
      debugError('updates', 'notification-failed', error);
    }
  }

  /** Keeps this client running; the restart button takes over. */
  cancelRestart = (): void => {
    clearTimeout(this.#countdown);
    this.#installing = false;
    this.restart = 'offer';
    this.changed();
  };

  /** Replaces this client with the installed one, or asks the user to when that fails. */
  relaunch = async (): Promise<void> => {
    if (this.restart === 'relaunching') return;
    clearTimeout(this.#countdown);
    this.#installing = false;
    this.restart = 'relaunching';
    this.changed();
    try {
      // This client is quitting; keep saying so until it is gone.
      if ((await this.client.relaunchClient()).relaunched) return;
    } catch (error) {
      debugError('updates', 'relaunch-failed', error);
    }
    this.restart = 'manual';
    this.changed();
  };

  setInstallDialogOpen = (open: boolean): void => {
    if (open) this.installError = '';
    this.installDialogOpen = open;
    this.changed();
  };

  /** Starts the install the user confirmed in the dialog. */
  install = async (): Promise<void> => {
    const version = this.status?.availableVersion ?? '';
    if (!version || this.installSubmitting) return;
    this.installSubmitting = true;
    this.installError = '';
    this.#refreshes.end();
    this.changed();
    try {
      const result = await this.client.installUpdate(version);
      if (result.success) {
        this.installDialogOpen = false;
        this.#installing = true;
      } else {
        this.installError = result.message;
      }
    } catch (error) {
      debugError('updates', 'install-failed', error);
      this.installError = daemonErrorMessage(formatErrorMessage(error));
    } finally {
      this.installSubmitting = false;
      this.#refreshes.end();
      this.changed();
    }
    await this.refresh();
  };
}

export const updates = new UpdatesStore(api);
