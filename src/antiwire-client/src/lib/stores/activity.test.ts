import { beforeEach, expect, test } from 'bun:test';
import { activityWeekStartSecForOffset } from '#lib/models/activity-heatmap.ts';
import { ACTIVITY_REFRESH_MS, ActivityStore } from './activity.ts';
import {
  advance,
  deferred,
  foundation,
  settle,
  stub,
  installStoreFixture,
} from './store-fixture.ts';

installStoreFixture();

function bucket(bucketStart: number, bytesReceived = 4_096) {
  return { bucketStart, eventCount: 12, bytesSent: 1_024, bytesReceived, blockedCount: 1 };
}

type Buckets = Array<ReturnType<typeof bucket>>;

/** What the daemon holds now, and in each past week by its start. */
let recent: Buckets;
let past: Map<number, Buckets>;
let daemon: ReturnType<typeof foundation>;
let store: ActivityStore;
let calls: ReturnType<typeof stub>;

beforeEach(async () => {
  recent = [];
  past = new Map();
  calls = stub('getActivityBuckets', async (range) =>
    range?.since === undefined ? recent : (past.get(range.since) ?? []),
  );
  daemon = foundation();
  store = new ActivityStore(daemon.link, daemon.history);
  await daemon.connect();
});

test('the buckets, the total of today and the current week follow the refresh', async () => {
  expect(store.buckets).toEqual([]);
  const now = bucket(Math.floor(Date.now() / 1000));
  recent = [now];
  await advance(ACTIVITY_REFRESH_MS - 1);
  expect(store.buckets).toEqual([]);
  await advance(1);
  expect(store.buckets).toEqual([now]);
  expect(store.bytesToday).toBe(5_120);
  expect(store.week).toMatchObject({ offset: 0, buckets: [now], loading: false });
});

test('a past week is read once and does not move with the refresh', async () => {
  const startSec = activityWeekStartSecForOffset(Date.now(), -2);
  past.set(startSec, [bucket(startSec)]);
  await store.showWeek(-2);
  const week = { offset: -2, startSec, buckets: [bucket(startSec)], loading: false };
  expect(store.week).toEqual(week);

  recent = [bucket(Math.floor(Date.now() / 1000))];
  await advance(ACTIVITY_REFRESH_MS);
  expect(store.week).toEqual(week);

  const reads = calls.mock.calls.length;
  await store.showWeek(0);
  expect(store.week).toMatchObject({ offset: 0, buckets: recent });
  await store.showWeek(-2);
  expect(store.week).toEqual(week);
  expect(calls.mock.calls.length).toBe(reads);
});

test('only the week asked for last is shown', async () => {
  const answers = deferred<Buckets>();
  stub('getActivityBuckets', answers.call);
  void store.showWeek(-1);
  void store.showWeek(-2);
  expect(store.week).toMatchObject({ offset: -2, loading: true });
  await answers.answer([bucket(1)]);
  expect(store.week.loading).toBe(true);
  await answers.fail('gone');
  expect(store.week).toMatchObject({ offset: -2, buckets: [], loading: false });
});

test('deleted history is gone before the daemon answers again', async () => {
  const now = Math.floor(Date.now() / 1000);
  const [before, across, after] = [now - 7_200, now - 4_000, now - 1_800].map((start) =>
    bucket(start),
  );
  recent = [before!, across!, after!];
  await advance(ACTIVITY_REFRESH_MS);
  expect(store.buckets).toEqual(recent);

  stub('getActivityBuckets', deferred<Buckets>().call);
  await daemon.history.delete({ all: false, since: now - 3_600 });
  expect(store.buckets).toEqual([before!]);
  await daemon.history.delete({ all: true });
  expect(store.buckets).toEqual([]);
  expect(store.bytesToday).toBe(0);
  expect(store.week.buckets).toEqual([]);
});

test('a past week on screen drops what was deleted while it is read again', async () => {
  const startSec = activityWeekStartSecForOffset(Date.now(), -1);
  past.set(startSec, [bucket(startSec), bucket(startSec + 86_400)]);
  await store.showWeek(-1);
  stub('getActivityBuckets', deferred<Buckets>().call);
  await daemon.history.delete({ all: false, since: startSec + 3_600 });
  expect(store.week).toEqual({
    offset: -1,
    startSec,
    buckets: [bucket(startSec)],
    loading: true,
  });
});

test('deleting history reads the buckets and the week on screen again', async () => {
  const startSec = activityWeekStartSecForOffset(Date.now(), -1);
  recent = [bucket(startSec)];
  past.set(startSec, [bucket(startSec)]);
  await store.showWeek(-1);
  expect(store.week.buckets).toHaveLength(1);

  recent = [];
  past.clear();
  await daemon.history.delete({ all: true });
  await settle();
  expect(store.buckets).toEqual([]);
  expect(store.week).toEqual({ offset: -1, startSec, buckets: [], loading: false });
});
