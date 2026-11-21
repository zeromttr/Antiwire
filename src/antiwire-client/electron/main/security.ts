import { app, session, shell, type Session, type WebContents } from 'electron';
import {
  APP_HOST,
  APP_ORIGIN,
  APP_SCHEME,
  contentSecurityPolicyFor,
  externalUrl,
  isAppUrlFor,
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
 * Locks a webContents to the app: no navigation away, no new windows (the main
 * window's links go to the system browser), no webviews, no permission prompts.
 */
export function hardenWebContents(contents: WebContents): void {
  contents.on('will-navigate', (event, url) => {
    if (!isAppUrl(url)) event.preventDefault();
  });
  contents.on('will-redirect', (event, url) => {
    if (!isAppUrl(url)) event.preventDefault();
  });
  contents.on('will-attach-webview', (event) => event.preventDefault());
  contents.setWindowOpenHandler(({ url }) => {
    // Only the main window has links to follow. The inspector has none, so whatever
    // asks to open one from there is not the app.
    if (contents.session === session.defaultSession) openExternalSafely(url);
    return { action: 'deny' };
  });
}

/** Permissions the UI actually uses. Everything else (camera, geolocation, …) is refused. */
const ALLOWED_PERMISSIONS = new Set(['clipboard-sanitized-write', 'notifications']);

/** Session-wide defences. Call once, after `app` is ready. */
export function hardenSession(): void {
  for (const ses of appSessions()) hardenOneSession(ses);
}

function hardenOneSession(ses: Session): void {
  ses.setPermissionRequestHandler((contents, permission, callback) => {
    callback(ALLOWED_PERMISSIONS.has(permission) && isAppUrl(contents.getURL()));
  });
  ses.setPermissionCheckHandler((_contents, permission, origin) => {
    return ALLOWED_PERMISSIONS.has(permission) && isAppUrl(origin);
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
      (DEV_SERVER_URL !== undefined && url.startsWith('ws:'));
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

/** Hardening that must happen before `app` is ready. */
export function hardenApp(): void {
  app.enableSandbox();
  app.on('web-contents-created', (_event, contents) => hardenWebContents(contents));
}
