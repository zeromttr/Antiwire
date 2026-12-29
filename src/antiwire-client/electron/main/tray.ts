import { app, Menu, nativeImage, Tray } from 'electron';
import { m } from '#lib/paraglide/messages.js';
import { DEFAULT_LOCALE, type AppLocale } from '#shared/locales';
import { daemon } from './daemon/connection';
import { showDesktopNotification } from './notifications';
import { errorMessage } from './errors';
import { appIconPath } from './resources';
import { showMainWindow } from './windows';

/** Held so the tray icon is not garbage-collected away. */
let tray: Tray | null = null;

/** The language of the menu and of what its commands report. */
let locale: AppLocale = DEFAULT_LOCALE;

async function syncBlocklists(): Promise<void> {
  const report = (text: string) =>
    showDesktopNotification(m.settings_blocklists_toast_sync_title({}, { locale }), text);
  const reportFailure = (reason: string) =>
    report(`${m.settings_blocklists_toast_sync_failed_title({}, { locale })}\n${reason}`);
  try {
    // Every enabled list is downloaded before the daemon answers.
    const { success, message } = await daemon.unary('SyncHostsBlocklist', {}, 'slow');
    if (success) report(m.settings_blocklists_toast_sync_body({}, { locale }));
    else reportFailure(message);
  } catch (error) {
    reportFailure(errorMessage(error));
  }
}

function contextMenu(): Menu {
  return Menu.buildFromTemplate([
    { label: m.tray_show({}, { locale }), click: () => showMainWindow() },
    { label: m.tray_sync_blocklists({}, { locale }), click: () => void syncBlocklists() },
    { label: m.tray_exit({}, { locale }), click: () => app.quit() },
  ]);
}

export function destroyTray(): void {
  tray?.destroy();
  tray = null;
}

export function setupTray(): void {
  if (tray) return;
  let icon = nativeImage.createFromPath(appIconPath('32x32.png'));
  // The macOS menu bar wants an 18pt glyph; a 32px image would be drawn oversized.
  if (process.platform === 'darwin') icon = icon.resize({ width: 18, height: 18 });

  tray = new Tray(icon);
  tray.setToolTip('Antiwire');
  tray.setContextMenu(contextMenu());
  // Windows opens the window on double-click, as its tray convention is;
  // elsewhere a single click does.
  if (process.platform === 'win32') {
    tray.on('double-click', () => showMainWindow());
  } else {
    tray.on('click', () => showMainWindow());
  }
}

/** Puts the menu, and what its commands report from now on, in `next`. */
export function setTrayLocale(next: AppLocale): void {
  locale = next;
  // A menu's labels cannot be changed once it is built.
  tray?.setContextMenu(contextMenu());
}
