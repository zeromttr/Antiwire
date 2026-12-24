import { afterEach, beforeAll, beforeEach, describe, expect, jest, mock, test } from 'bun:test';
import { loadMessages } from '#lib/i18n/messages.ts';
import type { UpdateStatus } from '#lib/types/index.ts';
import { AUTO_RESTART_MS, UpdatesStore, type UpdatesClient } from './updates';

function status(overrides: Partial<UpdateStatus> = {}): UpdateStatus {
  return {
    state: 'up_to_date',
    currentVersion: '0.2.0',
    availableVersion: '',
    notes: '',
    detail: '',
    channel: 'stable',
    lastCheckedAt: 0,
    checkError: '',
    downloading: false,
    downloadedBytes: 0,
    totalBytes: 0,
    clientVersion: '0.2.0',
    ...overrides,
  };
}

function store(client: Partial<UpdatesClient> = {}) {
  const full: UpdatesClient = {
    getUpdateStatus: mock(async () => status()),
    checkForUpdates: mock(async () => status({ lastCheckedAt: 1_700_000_000 })),
    installUpdate: mock(async () => ({ success: true, message: '' })),
    relaunchClient: mock(async () => ({ relaunched: true })),
    showUpdateNotification: mock(async () => {}),
    clearUpdateNotification: mock(async () => {}),
    ...client,
  };
  return { updates: new UpdatesStore(full), client: full };
}

beforeAll(async () => {
  await loadMessages('en');
});

describe('UpdatesStore', () => {
  test('a manual check replaces the status with the daemon’s answer', async () => {
    const { updates, client } = store();
    await updates.check();
    expect(client.checkForUpdates).toHaveBeenCalledTimes(1);
    expect(updates.status?.lastCheckedAt).toBe(1_700_000_000);
    expect(updates.checking).toBe(false);
    expect(updates.checkFailure).toBe('');
  });

  test('checks asked for while one runs become a single check after it', async () => {
    const answers: ((value: UpdateStatus) => void)[] = [];
    const { updates, client } = store({
      checkForUpdates: mock(() => new Promise<UpdateStatus>((resolve) => answers.push(resolve))),
    });
    const first = updates.check();
    expect(updates.checking).toBe(true);
    await updates.check();
    await updates.check();
    expect(client.checkForUpdates).toHaveBeenCalledTimes(1);

    answers[0](status({ channel: 'stable' }));
    await Bun.sleep(0);
    expect(client.checkForUpdates).toHaveBeenCalledTimes(2);
    expect(updates.checking).toBe(true);

    answers[1](status({ channel: 'beta' }));
    await first;
    expect(client.checkForUpdates).toHaveBeenCalledTimes(2);
    expect(updates.checking).toBe(false);
    expect(updates.status?.channel).toBe('beta');
  });

  test('a check asked for while one fails still runs, and clears the failure', async () => {
    const failing = Promise.withResolvers<UpdateStatus>();
    let calls = 0;
    const { updates } = store({
      checkForUpdates: async () => (++calls === 1 ? failing.promise : status()),
    });
    const first = updates.check();
    await updates.check();
    failing.reject(new Error('daemon unavailable'));
    await first;
    expect(calls).toBe(2);
    expect(updates.checkFailure).toBe('');
  });

  test('a check that cannot reach the daemon keeps the status and says why', async () => {
    const { updates } = store({
      checkForUpdates: mock(async () => {
        throw new Error('daemon unavailable');
      }),
    });
    await updates.refresh();
    const before = updates.status;
    await updates.check();
    expect(updates.status).toBe(before);
    expect(updates.checkFailure).toContain('daemon unavailable');
  });

  test('installs the available version and closes the dialog', async () => {
    const { updates, client } = store({
      getUpdateStatus: mock(async () => status({ state: 'available', availableVersion: '0.3.0' })),
    });
    await updates.refresh();
    updates.setInstallDialogOpen(true);
    await updates.install();
    expect(client.installUpdate).toHaveBeenCalledWith('0.3.0');
    expect(updates.installDialogOpen).toBe(false);
    expect(updates.installSubmitting).toBe(false);
  });

  test('keeps the dialog open with the daemon’s reason when it refuses, until reopened', async () => {
    const { updates } = store({
      getUpdateStatus: mock(async () => status({ state: 'available', availableVersion: '0.3.0' })),
      installUpdate: mock(async () => ({ success: false, message: 'version 0.3.0 is gone' })),
    });
    await updates.refresh();
    updates.setInstallDialogOpen(true);
    await updates.install();
    expect(updates.installDialogOpen).toBe(true);
    expect(updates.installError).toBe('version 0.3.0 is gone');
    updates.setInstallDialogOpen(false);
    updates.setInstallDialogOpen(true);
    expect(updates.installError).toBe('');
  });

  test('installs nothing when no release is available', async () => {
    const { updates, client } = store();
    await updates.refresh();
    await updates.install();
    expect(client.installUpdate).not.toHaveBeenCalled();
  });
});

describe('UpdatesStore system notification', () => {
  test('announces a release once, and takes it back when it is being installed', async () => {
    let current = status({ state: 'available', availableVersion: '0.3.0' });
    const { updates, client } = store({ getUpdateStatus: async () => current });
    await updates.refresh();
    await updates.refresh();
    expect(client.showUpdateNotification).toHaveBeenCalledTimes(1);
    expect(client.showUpdateNotification).toHaveBeenCalledWith({
      version: '0.3.0',
      title: 'Update available',
      body: 'Antiwire 0.3.0',
      action: 'Install…',
    });
    expect(client.clearUpdateNotification).not.toHaveBeenCalled();

    current = status({ state: 'installing', availableVersion: '0.3.0' });
    await updates.refresh();
    expect(client.clearUpdateNotification).toHaveBeenCalledTimes(1);
  });

  test('announces each newer release', async () => {
    let current = status({ state: 'available', availableVersion: '0.3.0' });
    const { updates, client } = store({ getUpdateStatus: async () => current });
    await updates.refresh();
    current = status({ state: 'available', availableVersion: '0.3.1' });
    await updates.refresh();
    expect(client.showUpdateNotification).toHaveBeenCalledTimes(2);
  });

  test('says nothing without a release this install can update to', async () => {
    let current = status();
    const { updates, client } = store({ getUpdateStatus: async () => current });
    await updates.refresh();
    current = status({ state: 'unsupported', availableVersion: '0.3.0' });
    await updates.refresh();
    expect(client.showUpdateNotification).not.toHaveBeenCalled();
    expect(client.clearUpdateNotification).not.toHaveBeenCalled();
  });
});

describe('UpdatesStore status ordering', () => {
  test('a background refresh that began before a check does not undo its answer', async () => {
    let answerRefresh: (value: UpdateStatus) => void = () => {};
    const { updates } = store({
      getUpdateStatus: () => new Promise<UpdateStatus>((resolve) => (answerRefresh = resolve)),
    });
    const refreshing = updates.refresh();
    await updates.check();
    answerRefresh(status({ lastCheckedAt: 1 }));
    await refreshing;
    expect(updates.status?.lastCheckedAt).toBe(1_700_000_000);
  });
});

describe('UpdatesStore restart after an update', () => {
  const available = status({ state: 'available', availableVersion: '0.3.0' });
  const failed = status({ state: 'failed', detail: 'no space', availableVersion: '0.3.0' });
  const updated = status({ currentVersion: '0.3.0' });

  beforeEach(() => void jest.useFakeTimers());
  afterEach(() => void jest.useRealTimers());

  /** A store whose daemon reports `report`'s last status, and the restarts it makes by itself. */
  function following(client: Partial<UpdatesClient> = {}) {
    let current = available;
    const relaunchClient = mock(async () => ({ relaunched: true }));
    const made = store({ getUpdateStatus: async () => current, relaunchClient, ...client });
    const report = async (next: UpdateStatus) => {
      current = next;
      await made.updates.refresh();
    };
    const install = async () => {
      await report(available);
      current = status({ state: 'installing', availableVersion: '0.3.0' });
      await made.updates.install();
    };
    const restarts = (ms = AUTO_RESTART_MS) => {
      jest.advanceTimersByTime(ms);
      return relaunchClient.mock.calls.length;
    };
    return { ...made, report, install, restarts };
  }

  test('restarts by itself once, a moment after the update it installed is in', async () => {
    const { updates, report, install, restarts } = following();
    await install();
    await report(updated);
    expect(updates.restart).toBe('countdown');
    expect(restarts(AUTO_RESTART_MS - 1)).toBe(0);
    // A later poll must not push the restart back.
    await report(updated);
    expect(restarts(1)).toBe(1);

    // Until this client is gone it neither restarts again nor offers to.
    await report(updated);
    await updates.relaunch();
    expect(restarts()).toBe(1);
    expect(updates.restart).toBe('relaunching');
  });

  test('also restarts when a manual check is the first to see the new version', async () => {
    const { updates, install, restarts } = following({ checkForUpdates: async () => updated });
    await install();
    await updates.check();
    expect(restarts()).toBe(1);
  });

  test('offers a button after a cancelled restart, and keeps it there', async () => {
    const { updates, report, install, restarts } = following();
    await install();
    await report(updated);
    updates.cancelRestart();
    await report(updated);
    expect(restarts()).toBe(0);
    expect(updates.restart).toBe('offer');
    await updates.relaunch();
    expect(restarts()).toBe(1);
  });

  test('only offers a button for an update this client did not install', async () => {
    // As after a restart that started the old version again.
    const { updates, report, install, restarts } = following();
    await report(updated);
    expect(restarts()).toBe(0);
    expect(updates.restart).toBe('offer');

    await install();
    await report(updated);
    expect(restarts()).toBe(1);
  });

  test('forgets an install that failed, was rolled back, or was refused', async () => {
    const { updates, report, install, restarts } = following();
    await install();
    await report(failed);
    await report(updated);
    expect(updates.restart).toBe('offer');

    await install();
    await report(updated);
    expect(updates.restart).toBe('countdown');
    await report(failed);
    expect(restarts()).toBe(0);

    const refused = following({ installUpdate: async () => ({ success: false, message: 'no' }) });
    await refused.install();
    await refused.report(updated);
    expect(refused.restarts()).toBe(0);
  });

  test('never restarts by itself into a version a failed update left running', async () => {
    const stuck = { ...failed, currentVersion: '0.3.0' };
    const { updates, report, install, restarts } = following({
      relaunchClient: async () => ({ relaunched: false }),
    });
    const automatic = following();
    for (const before of [[], [updated]]) {
      await automatic.install();
      for (const next of [...before, stuck, updated]) await automatic.report(next);
      expect(automatic.restarts()).toBe(0);
      expect(automatic.updates.restart).toBe('offer');
    }

    // Asking for it by hand still works, and a failure to do so stays on screen.
    await install();
    await report(stuck);
    await updates.relaunch();
    await report(stuck);
    expect(updates.restart).toBe('manual');
    expect(restarts()).toBe(0);
  });

  test.each([
    ['finds nothing to start', async () => ({ relaunched: false })],
    ['fails', () => Promise.reject(new Error('cannot start the app'))],
  ])('asks to be reopened when the relaunch %s', async (_name, relaunchClient) => {
    const { updates, report } = following({ relaunchClient });
    await report(updated);
    await updates.relaunch();
    expect(updates.restart).toBe('manual');

    // A failure says nothing about the next update.
    await report(available);
    await report(updated);
    expect(updates.restart).toBe('offer');
  });
});
