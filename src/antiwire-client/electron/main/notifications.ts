import { Notification } from 'electron';
import { displayText } from '#shared/display-text';
import { notificationIconImage } from './resources';

/** `text` as the system may show it, line by line: see `displayText`. */
function notificationText(text: string): string {
  return text.split('\n').map(displayText).join('\n');
}

/**
 * Shows a native desktop notification with the application icon. On Windows
 * the toast is attributed through the AppUserModelID set in `index.ts`, which
 * the installer's Start Menu shortcut registers.
 *
 * An alert's text names hosts and programs seen on the network, so it is passed through
 * `displayText` like the same text in the window: a name must not reorder or hide what
 * the notification says.
 */
export function showDesktopNotification(title: string, body: string): void {
  if (!Notification.isSupported()) return;
  try {
    const icon = notificationIconImage();
    new Notification({
      title: notificationText(title),
      body: notificationText(body),
      icon: icon.isEmpty() ? undefined : icon,
    }).show();
  } catch (error) {
    console.warn('[antiwire] desktop notification failed', title, error);
  }
}
