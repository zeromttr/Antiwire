import { app, session, shell, type Session, type WebContents } from 'electron';
import {
  APP_HOST,
  APP_ORIGIN,
  APP_SCHEME,
  contentSecurityPolicyFor,
  externalUrl,
  isAppUrlFor,
  isDevSocketUrl,
} from './app-url';

export { APP_HOST, APP_ORIGIN, APP_SCHEME };

/** Vite dev server URL, set by electron-vite. Only honoured in unpackaged runs. */
export const DEV_SERVER_URL = !app.isPackaged ? process.env.ELECTRON_RENDERER_URL : undefined;

/** See `contentSecurityPolicyFor`. */
export function contentSecurityPolicy(dev: boolean, nonce?: string): string {
  return contentSecurityPolicyFor(dev, DEV_SERVER_URL, nonce);
}

/** True when `url` is one of the app's own documents; see `isAppUrlFor`. */
export function isAppUrl(url: string): boolean {
  return isAppUrlFor(url, DEV_SERVER_URL);
}

/**
 * The packet inspector's own session. Its window draws bytes captured off the network,
 * so it shares nothing with the main window: on the default session the two would share
 * one origin's storage, and a page that got control of the inspector could rewrite what
 * the main window starts from (its theme, its capture settings, its debug switch).
 * Persistent, so the inspector opens in the theme it last showed.
 */
export const INSPECTOR_PARTITION = 'persist:inspector';

/** Every session an app window uses. Call after `app` is ready. */
export function appSessions(): Session[] {
  return [session.defaultSession, session.fromPartition(INSPECTOR_PARTITION)];
}

/** Opens `url` in the system browser or mail program, if it is one that may leave the app. */
export function openExternalSafely(url: string): void {
  const safe = externalUrl(url);
  if (safe) void shell.openExternal(safe);
}

/**
 * Locks a webContents to the app: no navigation away, no new windows (links go to the
 * system browser where `mayOpenLinks` allows it), no webviews, no permission prompts.
 */
function hardenWebContents(contents: WebContents, mayOpenLinks: () => boolean): void {
  contents.on('will-navigate', (event, url) => {
    if (!isAppUrl(url)) event.preventDefault();
  });
  contents.on('will-redirect', (event, url) => {
    if (!isAppUrl(url)) event.preventDefault();
  });
  contents.on('will-attach-webview', (event) => event.preventDefault());
  contents.setWindowOpenHandler(({ url }) => {
    if (mayOpenLinks()) openExternalSafely(url);
    return { action: 'deny' };
  });
}

/**
 * The one permission the main window uses, and the application history with it, since the
 * two share a session: copying text. Everything else (camera, geolocation, web
 * notifications, …) is refused; desktop notifications are raised by the main process, not
 * by a page.
 */
const MAIN_PERMISSIONS: ReadonlySet<string> = new Set(['clipboard-sanitized-write']);
/** The inspector copies nothing and asks for nothing. */
const NO_PERMISSIONS: ReadonlySet<string> = new Set();

/** Session-wide defences. Call once, after `app` is ready. */
export function hardenSession(): void {
  hardenOneSession(session.defaultSession, MAIN_PERMISSIONS);
  hardenOneSession(session.fromPartition(INSPECTOR_PARTITION), NO_PERMISSIONS);
}

function hardenOneSession(ses: Session, permissions: ReadonlySet<string>): void {
  ses.setPermissionRequestHandler((_contents, permission, callback, details) => {
    callback(permissions.has(permission) && isAppUrl(details.requestingUrl));
  });
  ses.setPermissionCheckHandler((_contents, permission, origin) => {
    return permissions.has(permission) && isAppUrl(origin);
  });
  // Nothing in the app downloads through Chromium; native saves go through dialogs.
  ses.on('will-download', (event) => event.preventDefault());
  // The renderer makes no network requests of its own. Anything but app
  // resources (and the dev server) is cancelled before it leaves the machine.
  ses.webRequest.onBeforeRequest((details, callback) => {
    const url = details.url;
    const allowed =
      isAppUrl(url) ||
      url.startsWith('data:') ||
      url.startsWith('blob:') ||
      url.startsWith('devtools:') ||
      isDevSocketUrl(url, DEV_SERVER_URL);
    callback({ cancel: !allowed });
  });
  if (DEV_SERVER_URL) {
    // The packaged app sets CSP from the protocol handler; the dev server needs it injected.
    ses.webRequest.onHeadersReceived((details, callback) => {
      callback({
        responseHeaders: {
          ...details.responseHeaders,
          'Content-Security-Policy': [contentSecurityPolicy(true)],
        },
      });
    });
  }
}

/**
 * Hardening that must happen before `app` is ready. `hasLinks` says whether a page has
 * links to follow: whatever asks to open one from any other page is not the app.
 */
export function hardenApp(hasLinks: (contents: WebContents) => boolean): void {
  app.enableSandbox();
  app.on('web-contents-created', (_event, contents) =>
    hardenWebContents(contents, () => hasLinks(contents)),
  );
}
