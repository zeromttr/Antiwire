import { app } from 'electron';
import path from 'node:path';
import { commandTable } from './commands';
import { applySavedClientSettings } from './commands/settings';
import { registerIpcRouter } from './ipc-router';
import { installApplicationMenu, suppressDefaultMenu } from './menu';
import { registerAppScheme, serveRenderer } from './protocol';
import { DEV_SERVER_URL, hardenApp, hardenSession } from './security';
import { createMainWindow, roleOf, showMainWindow } from './windows';
import { destroyTray, setupTray } from './tray';
import { removePendingFilesSync } from './atomic-file';
import { daemon, shutdownDaemon } from './daemon/connection';

// One client per account: a second launch focuses the running one.
if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  // Matches the installer's Start Menu shortcut. Dev runs (electron.exe) use their own ID:
  // Windows lists one Start entry per ID, and a dev shortcut under the shared ID would
  // replace the installed "Antiwire" entry with one named "Electron".
  app.setAppUserModelId(app.isPackaged ? 'com.antiwire.client' : 'com.antiwire.client.dev');
  hardenApp((contents) => roleOf(contents) === 'main');
  registerAppScheme();
  suppressDefaultMenu();

  // Either can arrive before the app is ready, when no window can be made yet; start-up
  // opens the window itself.
  const showWhenReady = () => {
    if (app.isReady()) showMainWindow();
  };
  app.on('second-instance', showWhenReady);

  void app.whenReady().then(() => {
    hardenSession();
    installApplicationMenu();
    if (!DEV_SERVER_URL) serveRenderer(path.join(import.meta.dirname, '../renderer'));
    registerIpcRouter(commandTable);
    // Not awaited: the window must exist before `activate` or `second-instance` can make
    // another. The read takes milliseconds, so the zoom lands before the page first paints,
    // and the tray is in the user's language before anyone can open its menu.
    void applySavedClientSettings();
    createMainWindow();
    setupTray();
    // Load gRPC while the renderer starts, not before the window exists. A
    // failure here resurfaces from the first `connect`, which reports it.
    void daemon.prepare().catch(() => {});
  });

  // The tray keeps the app alive with no windows; quitting goes through the tray menu.
  app.on('window-all-closed', () => {});
  app.on('activate', showWhenReady);
  app.on('will-quit', () => {
    shutdownDaemon();
    // A write cut short by quitting (a capture download) leaves its partial file behind.
    removePendingFilesSync();
    // Windows keeps a dead icon in the tray until the pointer passes over it.
    destroyTray();
  });
}
