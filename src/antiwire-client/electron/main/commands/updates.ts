import { app } from 'electron';
import { daemon } from '../daemon/connection';
import type { UpdateStatus } from '../daemon/messages';
import { updateStatusToDto } from '../dto/updates';
import { showUpdateNotification } from '../notifications';
import { relaunchClient } from '../relaunch';
import { UpdateNotification } from '../update-notification';
import { emitToMain, showMainWindow } from '../windows';
import { arg, command, noArgs, type CommandTable } from './define';
import { clientSettingsStore } from './settings';

function toDto(status: UpdateStatus) {
  return updateStatusToDto(status, app.getVersion());
}

const updateNotification = new UpdateNotification({
  show: showUpdateNotification,
  open: () => {
    showMainWindow();
    emitToMain('update-notification://open', null);
  },
  acknowledged: async () => (await clientSettingsStore().read()).acknowledgedUpdate ?? '',
  acknowledge: async (version) => {
    try {
      await clientSettingsStore().update({ acknowledgedUpdate: version });
    } catch (error) {
      // It is announced again at the next start.
      console.warn('[antiwire] acknowledged update not saved', error);
    }
  },
});

export const updateCommands = {
  get_update_status: noArgs(async () => toDto(await daemon.unary('GetUpdateStatus', {}))),

  /**
   * Reads the release feeds now. The daemon fetches only the signed manifests, from
   * GitHub, so this gets the slow deadline.
   */
  check_for_updates: noArgs(async () => toDto(await daemon.unary('CheckForUpdates', {}, 'slow'))),

  /**
   * Starts the update the user confirmed. The daemon downloads and applies it;
   * the filtering service restarts, so the client has to restart after.
   */
  install_update: command({ version: arg.text(64) }, async ({ version }) => {
    const { success, message } = await daemon.unary('InstallUpdate', { version });
    return { success, message };
  }),

  /**
   * Announces a release in a system notification that stays until the user acts on it. The
   * page sends the text because only it has the translations.
   */
  show_update_notification: command(
    { version: arg.text(64), title: arg.text(128), body: arg.text(256), action: arg.text(64) },
    (notice) => updateNotification.show(notice),
  ),

  clear_update_notification: noArgs(() => updateNotification.clear()),

  /** Replaces this client with the installed one. Takes nothing: main decides what to start. */
  relaunch_client: noArgs(() => relaunchClient(app)),
} satisfies Partial<CommandTable>;
