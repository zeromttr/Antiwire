import { Notification, type NotificationConstructorOptions } from 'electron';
import { displayText } from '#shared/display-text';
import type { UpdateNotice } from '#shared/ipc';
import { notificationIconImage } from './resources';
import type { NoticeHandlers } from './update-notification';

/** `text` as the system may show it, line by line: see `displayText`. */
function notificationText(text: string): string {
  return text.split('\n').map(displayText).join('\n');
}

/** A notification with the application icon, its text made safe to show. */
function createNotification(
  title: string,
  body: string,
  options?: NotificationConstructorOptions,
): Notification {
  const icon = notificationIconImage();
  return new Notification({
    title: notificationText(title),
    body: notificationText(body),
    icon: icon.isEmpty() ? undefined : icon,
    ...options,
  });
}

/**
 * The notifications that do something when clicked. Their listeners stop working once they are
 * garbage-collected.
 */
const clickable = new Set<Notification>();

/**
 * Shows a native desktop notification with the application icon, which runs `onClick` when the
 * user clicks it. On Windows
 * the toast is attributed through the AppUserModelID set in `index.ts`, which
 * the installer's Start Menu shortcut registers.
 *
 * An alert's text names hosts and programs seen on the network, so it is passed through
 * `displayText` like the same text in the window: a name must not reorder or hide what
 * the notification says.
 */
export function showDesktopNotification(title: string, body: string, onClick?: () => void): void {
  if (!Notification.isSupported()) return;
  try {
    const notification = createNotification(title, body);
    if (onClick) {
      const forget = () => clickable.delete(notification);
      clickable.add(notification);
      notification.on('click', () => {
        forget();
        onClick();
      });
      notification.on('close', ({ reason }) => {
        // One that Windows moved to the notification center can still be clicked.
        if (reason !== 'timedOut') forget();
      });
      notification.on('failed', forget);
    }
    notification.show();
  } catch (error) {
    console.warn('[antiwire] desktop notification failed', title, error);
  }
}

/**
 * Shows the notification about a new release and returns what takes it down. Keep that: it
 * holds the notification, whose listeners stop working once it is garbage-collected. It
 * stays on screen until the user acts on it:
 *
 * - Windows: `timeoutType: 'never'` makes the toast a reminder, with a Close button.
 * - Linux: `timeoutType` asks for no expiry, which GNOME ignores; the desktop notification
 *   specification says a critical one should not expire.
 * - macOS: only the user can choose that, as the app's notification style in System
 *   Settings. A banner leaves the screen but stays in Notification Center.
 */
export function showUpdateNotification(
  notice: UpdateNotice,
  { onOpen, onDismiss }: NoticeHandlers,
): () => void {
  if (!Notification.isSupported()) return () => {};
  const notification = createNotification(notice.title, notice.body, {
    // One at a time: it replaces one an earlier run left in the notification center.
    id: 'antiwire-update',
    timeoutType: 'never',
    urgency: process.platform === 'linux' ? 'critical' : 'normal',
    actions: [{ type: 'button', text: notificationText(notice.action) }],
  });
  // Electron reports the Close button Windows adds as a click too, so a click there only closes
  // it, and the button opens the app.
  notification.on('click', process.platform === 'win32' ? onDismiss : onOpen);
  notification.on('action', onOpen);
  // Only Windows gives a reason; it also reports a toast it moved to the notification center.
  notification.on('close', ({ reason = 'userCanceled' }) => {
    if (reason === 'userCanceled') onDismiss();
  });
  notification.on('failed', (_event, error) => {
    console.warn('[antiwire] update notification failed', error);
  });
  notification.show();
  return () => notification.close();
}
