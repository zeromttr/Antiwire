import { app, BrowserWindow, nativeTheme, type WebContents } from 'electron';
import path from 'node:path';
import { EVENT_CHANNEL, type EventName, type EventPayloads, type WindowRole } from '#shared/ipc';
import { DEFAULT_LOCALE, LOCALE_PARAM, type AppLocale } from '#shared/locales';
import { TRAFFIC_LIGHT_POSITION, hidesToTray } from '#shared/window-frame';
import { APP_ORIGIN, DEV_SERVER_URL, INSPECTOR_PARTITION } from './security';

type SideWindowRole = Exclude<WindowRole, 'main'>;

const roles = new Map<number, WindowRole>();
/** Settings > General > Text size, as a zoom factor every app window shares. */
let zoomFactor = 1;
/** The app's language, which the side windows open in. */
let locale: AppLocale = DEFAULT_LOCALE;
let mainWindow: BrowserWindow | null = null;
/** The windows beside the main one, at most one of each kind. */
const sideWindows = new Map<SideWindowRole, BrowserWindow>();
/** What each window shows, which a recovery loads again. */
const windowUrls = new WeakMap<BrowserWindow, string>();
/** Set while quitting so close-to-tray does not swallow the real close. */
let quitting = false;

app.on('before-quit', () => {
  quitting = true;
});

export function roleOf(contents: WebContents): WindowRole | undefined {
  return roles.get(contents.id);
}

export function getMainWindow(): BrowserWindow | null {
  return mainWindow && !mainWindow.isDestroyed() ? mainWindow : null;
}

function getSideWindow(role: SideWindowRole): BrowserWindow | null {
  const window = sideWindows.get(role);
  return window && !window.isDestroyed() ? window : null;
}

export function getInspectorWindow(): BrowserWindow | null {
  return getSideWindow('inspector');
}

/** Sends `event` to one window. False when it has no page to receive it. */
export function emitTo<E extends EventName>(
  window: BrowserWindow | null,
  event: E,
  payload: EventPayloads[E],
): boolean {
  if (!window || window.isDestroyed() || window.webContents.isDestroyed()) return false;
  // A crashed page takes nothing; the streams feeding it stop until it is back.
  if (window.webContents.isCrashed()) return false;
  window.webContents.send(EVENT_CHANNEL, event, payload);
  return true;
}

/** Sends `event` to the main window. Daemon data never goes to the inspector. */
export function emitToMain<E extends EventName>(event: E, payload: EventPayloads[E]): boolean {
  return emitTo(getMainWindow(), event, payload);
}

function appUrl(route: string): string {
  const base = DEV_SERVER_URL ?? `${APP_ORIGIN}/`;
  return new URL(route.replace(/^\//, ''), base.endsWith('/') ? base : base + '/').toString();
}

/**
 * `url` with the app's language, which the page takes before it first draws (src/main.tsx).
 * The inspector could not read it elsewhere: its session shares no storage with the main
 * window's, and it may not ask for the settings.
 */
function inAppLanguage(url: string): string {
  const localized = new URL(url);
  localized.searchParams.set(LOCALE_PARAM, locale);
  return localized.toString();
}

/** Painted before the renderer loads; matches `--bg` in app.css. */
function windowBackground(): string {
  return resolvedTheme() === 'dark' ? '#0c0d0f' : '#eeede9';
}

/** See shared/window-frame.ts for why each platform gets the frame it does. */
function frameOptions(): Electron.BrowserWindowConstructorOptions {
  if (process.platform === 'darwin') {
    // Keep the native frame but hide its title bar: the real traffic lights
    // sit over the custom title bar, and AppKit draws corners and shadow.
    return {
      titleBarStyle: 'hidden',
      trafficLightPosition: TRAFFIC_LIGHT_POSITION,
      backgroundColor: windowBackground(),
    };
  }
  return {
    frame: false,
    backgroundColor: windowBackground(),
  };
}

/** Reloads allowed within `RECOVERY_WINDOW_MS` before a window that keeps failing is closed. */
const MAX_RECOVERIES = 3;
const RECOVERY_WINDOW_MS = 60_000;
const LOAD_RETRY_DELAY_MS = 1000;
/** Chromium's code for a load a newer one replaced; not a failure. */
const ERR_ABORTED = -3;

/** Windows whose page stopped answering; closing one destroys it instead of hiding it. */
const hungWindows = new WeakSet<BrowserWindow>();

/** Shows `url` in `window`. A failed load is reported through `did-fail-load`. */
function showUrl(window: BrowserWindow, url: string): void {
  windowUrls.set(window, url);
  void window.loadURL(url).catch(() => {});
}

/**
 * Loads `url`, and loads it again when the page's process dies or the load fails. The
 * windows have no frame of their own, so a dead page would otherwise leave a blank
 * window with no working buttons that every "show" just brings back. One that keeps
 * failing is destroyed, and the next "show" makes a new window.
 */
function loadWithRecovery(window: BrowserWindow, url: string): void {
  const recoveries: number[] = [];
  const recover = () => {
    if (window.isDestroyed()) return;
    const now = Date.now();
    while (recoveries.length > 0 && now - (recoveries[0] ?? 0) > RECOVERY_WINDOW_MS) {
      recoveries.shift();
    }
    if (recoveries.length >= MAX_RECOVERIES) {
      window.destroy();
      return;
    }
    recoveries.push(now);
    hungWindows.delete(window);
    showUrl(window, windowUrls.get(window) ?? url);
  };
  window.webContents.on('render-process-gone', (_event, details) => {
    if (details.reason !== 'clean-exit') recover();
  });
  window.webContents.on('did-fail-load', (_event, code, _description, _url, isMainFrame) => {
    if (!isMainFrame || code === ERR_ABORTED) return;
    setTimeout(recover, LOAD_RETRY_DELAY_MS);
  });
  window.on('unresponsive', () => hungWindows.add(window));
  window.on('responsive', () => hungWindows.delete(window));
  showUrl(window, url);
}

function createWindow(role: WindowRole, options: Electron.BrowserWindowConstructorOptions) {
  const window = new BrowserWindow({
    show: false,
    // Until the page has one; a side window's page is titled in the app's language.
    title: 'Antiwire',
    ...frameOptions(),
    autoHideMenuBar: true,
    icon: path.join(app.getAppPath(), 'resources/icons/128x128.png'),
    ...options,
    webPreferences: {
      preload: path.join(import.meta.dirname, '../preload/index.cjs'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      spellcheck: false,
      navigateOnDragDrop: false,
      // Hidden windows stop animating; polling slows itself via window://visibility.
      backgroundThrottling: true,
      devTools: !app.isPackaged,
      zoomFactor,
      // Undefined is the default session, which the main window uses.
      partition: role === 'inspector' ? INSPECTOR_PARTITION : undefined,
    },
  });
  const id = window.webContents.id;
  roles.set(id, role);
  window.on('closed', () => roles.delete(id));
  window.once('ready-to-show', () => window.show());
  // macOS hides the traffic lights in full screen; the title bar drops their inset.
  window.on('enter-full-screen', () => emitTo(window, 'window://fullscreen', true));
  window.on('leave-full-screen', () => emitTo(window, 'window://fullscreen', false));
  return window;
}

export function createMainWindow(): BrowserWindow {
  const window = createWindow('main', {
    width: 1280,
    height: 800,
    minWidth: 1100,
    minHeight: 650,
  });
  mainWindow = window;
  window.on('close', (event) => {
    if (quitting) return;
    event.preventDefault();
    // A page that stopped answering cannot be put away and brought back: drop the
    // window, so showing Antiwire again starts a fresh one.
    if (hungWindows.has(window)) {
      window.destroy();
      return;
    }
    // Closing puts the window away; the firewall UI keeps receiving alerts.
    hideMainWindow();
  });
  window.on('maximize', () => emitTo(window, 'window://maximized', true));
  window.on('unmaximize', () => emitTo(window, 'window://maximized', false));
  // Reported from the window's own events, so that every way of hiding it or bringing
  // it back counts: the tray, the taskbar, the window manager, and this file.
  const reportVisibility = () =>
    emitTo(window, 'window://visibility', window.isVisible() && !window.isMinimized());
  window.on('show', reportVisibility);
  window.on('hide', reportVisibility);
  window.on('minimize', reportVisibility);
  window.on('restore', reportVisibility);
  window.on('closed', () => {
    if (mainWindow === window) mainWindow = null;
  });
  loadWithRecovery(window, appUrl('/'));
  return window;
}

export function showMainWindow(): void {
  const window = getMainWindow() ?? createMainWindow();
  if (window.isMinimized()) window.restore();
  window.show();
  window.focus();
}

/** Hides the main window to the tray, or minimizes it where there may be no tray. */
export function hideMainWindow(): void {
  const window = getMainWindow();
  if (!window) return;
  if (hidesToTray(process.platform)) window.hide();
  else window.minimize();
}

/** Opens the window of kind `role` on `url`, or focuses it, as it is, if already open. */
function openSideWindow(
  role: SideWindowRole,
  url: string,
  options: Electron.BrowserWindowConstructorOptions,
): BrowserWindow {
  const existing = getSideWindow(role);
  if (existing) {
    if (existing.isMinimized()) existing.restore();
    existing.focus();
    return existing;
  }
  const window = createWindow(role, {
    ...options,
    minWidth: 520,
    minHeight: 360,
    maximizable: false,
    // Otherwise macOS's green button would still offer full screen.
    fullscreenable: false,
    parent: getMainWindow() ?? undefined,
  });
  sideWindows.set(role, window);
  // The history window turns to another application without a load.
  window.webContents.on('did-navigate-in-page', (_event, shown) => windowUrls.set(window, shown));
  window.on('closed', () => {
    if (sideWindows.get(role) === window) sideWindows.delete(role);
  });
  loadWithRecovery(window, url);
  return window;
}

/** Opens the packet inspector, or focuses it if already open. */
export function openInspectorWindow(): BrowserWindow {
  return openSideWindow('inspector', inAppLanguage(appUrl('/inspector')), {
    width: 900,
    height: 640,
  });
}

/** Opens the history of one application. An open history window turns to that application. */
export function openHistoryWindow(applicationId: number): void {
  const url = inAppLanguage(appUrl(`/application-history?app=${applicationId}`));
  const existing = getSideWindow('history');
  openSideWindow('history', url, { width: 760, height: 640 });
  if (existing) showUrl(existing, url);
}

/** Puts the open side windows, and later ones, in `next`. The main window changes by itself. */
export function setWindowLocale(next: AppLocale): void {
  if (next === locale) return;
  locale = next;
  for (const window of sideWindows.values()) {
    const shown = windowUrls.get(window);
    if (shown && !window.isDestroyed()) showUrl(window, inAppLanguage(shown));
  }
}

/**
 * Zooms every app window to `percent`. The layout is in fixed pixels, so the
 * text size scales the whole interface; the pages' width breakpoints then see
 * a narrower window, as they would in a browser zoomed in.
 */
export function setTextScale(percent: number): void {
  zoomFactor = percent / 100;
  for (const window of BrowserWindow.getAllWindows()) {
    if (!window.isDestroyed() && roles.has(window.webContents.id)) {
      window.webContents.setZoomFactor(zoomFactor);
    }
  }
}

export function resolvedTheme(): 'light' | 'dark' {
  return nativeTheme.shouldUseDarkColors ? 'dark' : 'light';
}
