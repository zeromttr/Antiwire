import type { AlertDto } from './dto/alerts';
import type { SettingsDto } from './dto/settings';

/** The alert about a program that is signed by someone else than its application was. */
const SIGNER_CHANGED = 'APP_SIGNER_CHANGED';

type NotificationSettings = Pick<SettingsDto, 'notifyEveryConnection' | 'notifySignerChange'>;

const NONE: NotificationSettings = { notifyEveryConnection: false, notifySignerChange: false };

let settings = NONE;

/**
 * Has `next` decide which alerts also raise a desktop notification. None does while it is
 * `null`, which it is until the daemon has said what was saved.
 */
export function setNotificationSettings(next: NotificationSettings | null): void {
  settings = next ?? NONE;
}

/** Whether `alert` also raises a desktop notification. A change of signer has a setting of its own. */
export function raisesDesktopNotification(alert: Pick<AlertDto, 'tag'>): boolean {
  return alert.tag === SIGNER_CHANGED
    ? settings.notifySignerChange
    : settings.notifyEveryConnection;
}
