import { afterEach, expect, test } from 'bun:test';
import { raisesDesktopNotification, setNotificationSettings } from './alert-notifications';

afterEach(() => setNotificationSettings(null));

const raised = () =>
  ['APP_SIGNER_CHANGED', 'NEW_APP'].filter((tag) => raisesDesktopNotification({ tag }));

test('a change of signer has a setting of its own', () => {
  expect(raised()).toEqual([]);
  setNotificationSettings({ notifyEveryConnection: false, notifySignerChange: true });
  expect(raised()).toEqual(['APP_SIGNER_CHANGED']);
  setNotificationSettings({ notifyEveryConnection: true, notifySignerChange: false });
  expect(raised()).toEqual(['NEW_APP']);
});
