import { afterEach, beforeEach, describe, expect, mock, spyOn, test } from 'bun:test';
import { api } from '#lib/api/daemon.ts';
import type { Rule, Stats } from '#lib/types/index.ts';
import { ACTIVITY_REFRESH_MS, DaemonStore } from './daemon.ts';

const globals = globalThis as { window?: unknown };

function stats(overrides: Partial<Stats> = {}): Stats {
  return {
    bytesSent: 100,
    bytesReceived: 200,
    activeConnections: 3,
    blockedConnections: 1,
    byteAccountingAvailable: true,
    collectorStatusDetail: '',
    activeConnectionsAvailable: true,
    activeConnectionsStale: false,
    activeApplications: 2,
    databaseSizeBytes: 4096,
    ...overrides,
  };
}

const rule = { id: 1, targetType: 'DOMAIN', targetValue: 'example.com' } as unknown as Rule;

let currentStats = stats();
const spies: Array<{ mockRestore(): void }> = [];

function stub<K extends keyof typeof api>(key: K, impl: (typeof api)[K]) {
  spies.push(spyOn(api, key).mockImplementation(impl as never));
}

/** Waits for pending promises and the coalesced notification. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

let store: DaemonStore;

beforeEach(() => {
  // `connect` only runs inside the app, which is detected by the preload bridge.
  globals.window = { antiwire: { invoke: mock(), on: () => () => {}, platform: 'win32' } };
  currentStats = stats();
  stub('connectDaemon', async () => true);
  stub('getStats', async () => currentStats);
  stub('getRulesState', async () => ({
    rules: [rule],
    countryRules: [],
    support: { applicationRules: true, enforcementWarning: '' },
  }));
  stub('getAppSummaries', async () => ({ applications: [], totalCount: 0, blockedCount: 0 }));
  stub('getActivityBuckets', async () => []);
  stub('getAlerts', async () => []);
  store = new DaemonStore();
});

afterEach(() => {
  store.dispose();
  for (const spy of spies.splice(0)) spy.mockRestore();
  delete globals.window;
});

describe('DaemonStore', () => {
  test('a firewall recovery alert refreshes the current enforcement warning', async () => {
    let enforcementWarning = 'Firewall rules incomplete';
    stub('getRulesState', async () => ({
      rules: [rule],
      countryRules: [],
      support: { applicationRules: true, enforcementWarning },
    }));
    await store.connect();
    await settle();
    expect(store.state.enforcementWarning).toBe(enforcementWarning);
    enforcementWarning = '';
    store.addNotifications([
      {
        id: 'recovery',
        title: 'Recovered',
        body: '',
        severity: 'info',
        timestamp: '',
        tag: 'FIREWALL_ENFORCEMENT',
      },
    ]);
    await settle();
    expect(store.state.enforcementWarning).toBe('');
  });

  test('connect loads a snapshot and replaces state instead of mutating it', async () => {
    const before = store.state;
    await store.connect();
    expect(store.state).not.toBe(before);
    expect(before.connected).toBe(false);
    expect(store.state.connected).toBe(true);
    expect(store.state.connecting).toBe(false);
    expect(store.state.rules).toEqual([rule]);
    expect(store.state.socketCount).toBe(3);
  });

  test('a poll that sees new numbers notifies once; an identical one does not notify', async () => {
    await store.connect();
    await settle();
    let calls = 0;
    store.subscribe(() => calls++);
    const rules = store.state.rules;

    // Hidden then visible polls at once instead of waiting for the timer.
    store.setWindowVisible(false);
    currentStats = stats({ bytesReceived: 5000, activeConnections: 4 });
    store.setWindowVisible(true);
    await settle();
    expect(calls).toBe(1);
    expect(store.state.stats.bytesReceived).toBe(5000);
    expect(store.state.socketCount).toBe(4);
    // Members the poll does not touch keep their identity.
    expect(store.state.rules).toBe(rules);

    // The same counters again: the computed rate is zero, which differs from
    // the last push once, then the following identical sample is skipped.
    store.setWindowVisible(false);
    store.setWindowVisible(true);
    await settle();
    calls = 0;
    const snapshot = store.state;
    store.setWindowVisible(false);
    store.setWindowVisible(true);
    await settle();
    expect(calls).toBe(0);
    expect(store.state).toBe(snapshot);
  });

  test('toasts are replaced arrays, capped, and dismissable', async () => {
    const empty = store.state.toasts;
    for (let i = 0; i < 7; i++) store.addToast(`t${i}`, 'body', 'var(--ok)');
    expect(empty).toEqual([]);
    expect(store.state.toasts.map((t) => t.title)).toEqual(['t2', 't3', 't4', 't5', 't6']);
    const id = store.state.toasts[0].id;
    store.dismissToast(id);
    expect(store.state.toasts.some((t) => t.id === id)).toBe(false);
    expect(store.state.toasts).toHaveLength(4);
  });

  test('notifications keep the alert count in step', () => {
    store.addNotifications([{ id: 'a', severity: 'bad', timestamp: 2 } as never]);
    store.addNotifications([{ id: 'b', severity: 'info', timestamp: 1 } as never]);
    store.addNotifications([{ id: 'a', severity: 'bad', timestamp: 2 } as never]);
    expect(store.state.notifications.map((n) => n.id)).toEqual(['b', 'a']);
    expect(store.state.alertCount).toBe(1);
  });

  test('a batch of notifications lands newest first, in one update', () => {
    store.addNotifications([{ id: 'held', severity: 'info', timestamp: 1 } as never]);
    const before = store.version();
    const added = store.addNotifications([
      { id: 'a', severity: 'bad', timestamp: 2 } as never,
      { id: 'held', severity: 'info', timestamp: 1 } as never,
      { id: 'b', severity: 'warn', timestamp: 3 } as never,
      { id: 'a', severity: 'bad', timestamp: 2 } as never,
    ]);
    expect(store.version()).toBe(before + 1);
    expect(added.map((n) => n.id)).toEqual(['a', 'b']);
    expect(store.state.notifications.map((n) => n.id)).toEqual(['b', 'a', 'held']);
    expect(store.state.alertCount).toBe(2);
    // Nothing new: no update at all.
    expect(store.addNotifications([{ id: 'b', severity: 'warn', timestamp: 3 } as never])).toEqual(
      [],
    );
    expect(store.version()).toBe(before + 1);
  });

  test('dispose stops the poll timer', async () => {
    await store.connect();
    const calls = (api.getStats as unknown as { mock: { calls: unknown[] } }).mock.calls.length;
    store.dispose();
    await new Promise((resolve) => setTimeout(resolve, 1100));
    expect((api.getStats as unknown as { mock: { calls: unknown[] } }).mock.calls.length).toBe(
      calls,
    );
  });

  test('activity buckets reload automatically on the 30-second cadence', async () => {
    let now = Date.now();
    spies.push(spyOn(Date, 'now').mockImplementation(() => now));

    const scheduled: Array<{ fn: () => void; delay: number }> = [];
    const realSetTimeout = globalThis.setTimeout;
    spies.push(
      spyOn(globalThis, 'setTimeout').mockImplementation(((
        fn: (...args: unknown[]) => void,
        delay?: number,
        ...args: unknown[]
      ) => {
        if (typeof delay === 'number' && delay > 5_000) {
          scheduled.push({ fn: () => fn(...args), delay });
          return scheduled.length as unknown as ReturnType<typeof setTimeout>;
        }
        return realSetTimeout(fn, delay, ...args);
      }) as typeof setTimeout),
    );

    const freshBucket = {
      bucketStart: Math.floor(now / 1000),
      eventCount: 12,
      bytesSent: 1024,
      bytesReceived: 4096,
      blockedCount: 1,
    };
    let fetchCount = 0;
    stub('getActivityBuckets', async () => {
      fetchCount += 1;
      return fetchCount === 1 ? [] : [freshBucket];
    });

    await store.connect();
    await settle();
    expect(fetchCount).toBe(1);
    expect(store.state.activityBuckets).toEqual([]);
    const timer = scheduled.at(-1);
    expect(timer?.delay).toBe(ACTIVITY_REFRESH_MS);

    now += ACTIVITY_REFRESH_MS;
    timer?.fn();
    await settle();

    expect(fetchCount).toBe(2);
    expect(store.state.activityBuckets).toEqual([freshBucket]);
    expect(store.state.activityWeekBuckets).toEqual([freshBucket]);
    expect(scheduled.at(-1)?.delay).toBe(ACTIVITY_REFRESH_MS);
  });

  test('activity buckets catch up immediately when shown after 30+ seconds hidden', async () => {
    let now = Date.now();
    spies.push(spyOn(Date, 'now').mockImplementation(() => now));

    const scheduledDelays: number[] = [];
    const realSetTimeout = globalThis.setTimeout;
    spies.push(
      spyOn(globalThis, 'setTimeout').mockImplementation(((
        fn: (...args: unknown[]) => void,
        delay?: number,
        ...args: unknown[]
      ) => {
        if (typeof delay === 'number' && delay > 5_000) {
          scheduledDelays.push(delay);
          return scheduledDelays.length as unknown as ReturnType<typeof setTimeout>;
        }
        return realSetTimeout(fn, delay, ...args);
      }) as typeof setTimeout),
    );

    let fetchCount = 0;
    const updatedBucket = {
      bucketStart: Math.floor(now / 1000),
      eventCount: 5,
      bytesSent: 500,
      bytesReceived: 1500,
      blockedCount: 0,
    };
    stub('getActivityBuckets', async () => {
      fetchCount += 1;
      return fetchCount === 1 ? [] : [updatedBucket];
    });

    await store.connect();
    await settle();
    expect(fetchCount).toBe(1);

    // Hidden for 10 seconds: showing again schedules only the remaining 20 seconds without refetching.
    store.setWindowVisible(false);
    now += 10_000;
    store.setWindowVisible(true);
    await settle();
    expect(fetchCount).toBe(1);
    expect(scheduledDelays.at(-1)).toBe(ACTIVITY_REFRESH_MS - 10_000);

    // Hidden for 2 hours: showing again refetches immediately.
    store.setWindowVisible(false);
    now += 2 * 60 * 60 * 1000;
    store.setWindowVisible(true);
    await settle();
    expect(fetchCount).toBe(2);
    expect(store.state.activityBuckets).toEqual([updatedBucket]);
  });
});
