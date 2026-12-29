import { afterEach, beforeEach, jest, mock, spyOn } from 'bun:test';
import { api } from '#lib/api/daemon.ts';
import type { ConnectionLog, Stats } from '#lib/types/index.ts';
import { ConnectionStore } from './connection.ts';
import { SavedHistory } from './saved-history.ts';
import { windowActivity } from './window-activity.ts';

const globals = globalThis as { window?: unknown; document?: unknown };
const spies: Array<{ mockRestore(): void }> = [];
let page: EventTarget & { visibilityState: string };
let stopWindow: () => void;

/**
 * Sets up every test of the calling file with a fake clock, a visible and focused app
 * window, and a daemon that accepts connections and deletions.
 */
export function installStoreFixture() {
  beforeEach(() => {
    jest.useFakeTimers();
    globals.window = Object.assign(new EventTarget(), {
      // The preload bridge is what tells the app from a browser.
      antiwire: { invoke: mock(), on: () => () => {}, platform: 'win32' },
    });
    page = Object.assign(new EventTarget(), {
      visibilityState: 'visible',
      hasFocus: () => true,
      documentElement: { dataset: {} },
    });
    globals.document = page;
    stopWindow = windowActivity.start();
    stub('connectDaemon', async () => true);
    stub('deleteHistory', async () => 1);
  });

  afterEach(() => {
    showWindow(true);
    focusWindow(true);
    stopWindow();
    for (const spy of spies.splice(0)) spy.mockRestore();
    jest.useRealTimers();
    delete globals.window;
    delete globals.document;
  });
}

/** Answers one daemon call with `impl`, and returns the spy that counts its calls. */
export function stub<K extends keyof typeof api>(key: K, impl: (typeof api)[K]) {
  const spy = spyOn(api, key).mockImplementation(impl as never);
  spies.push(spy);
  return spy;
}

/** A daemon call that answers when the test says so, oldest call first. */
export function deferred<T>() {
  const waiting: Array<ReturnType<typeof Promise.withResolvers<T>>> = [];
  const next = () => {
    const call = waiting.shift();
    if (!call) throw new Error('No call is waiting');
    return call;
  };
  return {
    call: () => {
      const call = Promise.withResolvers<T>();
      waiting.push(call);
      return call.promise;
    },
    answer: async (value: T) => {
      next().resolve(value);
      await settle();
    },
    fail: async (message: string) => {
      next().reject(new Error(message));
      await settle();
    },
  };
}

/** Runs what waits on promises, and the notifications of the stores; the clock stands still. */
export async function settle() {
  for (let i = 0; i < 20; i++) await null;
}

export async function advance(ms: number) {
  // As in the app, where what is already queued runs before any timer.
  await settle();
  jest.advanceTimersByTime(ms);
  await settle();
}

export function showWindow(visible: boolean) {
  page.visibilityState = visible ? 'visible' : 'hidden';
  page.dispatchEvent(new Event('visibilitychange'));
}

export function focusWindow(focused: boolean) {
  (globals.window as EventTarget).dispatchEvent(new Event(focused ? 'focus' : 'blur'));
}

/** What a store is built on, not connected yet. */
export function foundation() {
  const link = new ConnectionStore();
  const history = new SavedHistory();
  return {
    link,
    history,
    connect: async () => {
      await link.connect();
      await settle();
    },
  };
}

export function stats(overrides: Partial<Stats> = {}): Stats {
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

/** A page of saved connections with the given row ids. */
export function rowsPage(...ids: number[]) {
  return {
    logs: ids.map((id) => ({ id }) as ConnectionLog),
    totalCount: ids.length,
    blockedCount: 0,
  };
}
