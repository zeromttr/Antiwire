import { beforeEach, expect, test } from 'bun:test';
import { advance, foundation, settle, stats, stub, installStoreFixture } from './store-fixture.ts';
import { dashboardStatHistory } from './dashboard-stat-history.ts';
import { throughputChart } from './throughput-chart.ts';
import { TrafficStore } from './traffic.ts';

installStoreFixture();

let current = stats();
let daemon: ReturnType<typeof foundation>;
let store: TrafficStore;

beforeEach(async () => {
  current = stats();
  stub('getStats', async () => current);
  throughputChart.reset();
  daemon = foundation();
  store = new TrafficStore(daemon.link, daemon.history);
  await daemon.connect();
});

test('the rates are the difference between two readings', async () => {
  expect(store.stats).toEqual(stats());
  expect([store.downloadRate, store.uploadRate]).toEqual([0, 0]);

  current = stats({ bytesReceived: 5_200, bytesSent: 1_100 });
  await advance(1_000);
  expect([store.downloadRate, store.uploadRate]).toEqual([5_000, 1_000]);
  expect(throughputChart.samples.at(-1)).toMatchObject({ download: 5_000, upload: 1_000 });
});

test('a reading that changed nothing notifies nobody, and still enters the histories', async () => {
  current = stats({ bytesReceived: 5_200 });
  await advance(1_000);
  // The same counters again: the rate falls to zero, which is a change.
  await advance(1_000);
  let calls = 0;
  store.subscribe(() => calls++);
  const samples = throughputChart.samples;
  await advance(1_000);
  expect(calls).toBe(0);
  expect(throughputChart.samples).not.toBe(samples);

  current = stats({ bytesReceived: 5_200, databaseSizeBytes: 8_192 });
  await advance(1_000);
  expect(calls).toBe(1);
  expect(store.stats.databaseSizeBytes).toBe(8_192);
});

test('a socket count that could not be read repeats the last one in the history', async () => {
  expect(dashboardStatHistory.sockets).toEqual([3]);
  current = stats({ activeConnections: 0, activeConnectionsAvailable: false });
  await advance(1_000);
  expect(dashboardStatHistory.sockets).toEqual([3, 3]);
});

test('a reading that fails drops the connection, and a new one starts over', async () => {
  current = stats({ bytesReceived: 9_000 });
  await advance(1_000);
  stub('getStats', async () => {
    throw new Error('gone');
  });
  await advance(1_000);
  expect(daemon.link.connected).toBe(false);

  // A restarted daemon counts from zero again, which is no traffic.
  stub('getStats', async () => stats({ bytesReceived: 50_000 }));
  await advance(5_000);
  expect(daemon.link.connected).toBe(true);
  expect(store.downloadRate).toBe(0);
});

test('deleting history reads the counters again', async () => {
  current = stats({ blockedConnections: 0, databaseSizeBytes: 1_024 });
  await daemon.history.delete({ all: true });
  await settle();
  expect(store.stats.databaseSizeBytes).toBe(1_024);
});
