import { app } from 'electron';
import { daemon } from '../daemon/connection';
import type { UpdateStatus } from '../daemon/messages';
import { updateStatusToDto } from '../dto/updates';
import { relaunchClient } from '../relaunch';
import { arg, command, noArgs, type CommandTable } from './define';

function toDto(status: UpdateStatus) {
  return updateStatusToDto(status, app.getVersion());
}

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

  /** Replaces this client with the installed one. Takes nothing: main decides what to start. */
  relaunch_client: noArgs(() => relaunchClient(app)),
} satisfies Partial<CommandTable>;
