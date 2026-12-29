import { beforeEach, expect, test } from 'bun:test';
import type { AppSummary } from '#lib/types/index.ts';
import { RecordsStore, type RecordsRefresh } from './records.ts';
import {
  deferred,
  foundation,
  rowsPage,
  settle,
  stub,
  installStoreFixture,
} from './store-fixture.ts';

installStoreFixture();

const query = (overrides: Partial<RecordsRefresh> = {}): RecordsRefresh => ({
  offset: 0,
  limit: 200,
  refreshSummaries: false,
  ...overrides,
});
const summaries = [{ applicationName: 'Chrome' } as AppSummary];

let rows: ReturnType<typeof deferred<ReturnType<typeof rowsPage>>>;
let summaryCalls: ReturnType<typeof stub>;
let daemon: ReturnType<typeof foundation>;
let store: RecordsStore;
const shown = () => store.rows.map((row) => row.id);

beforeEach(async () => {
  rows = deferred();
  stub('getConnectionLogs', rows.call);
  summaryCalls = stub('getAppSummaries', async () => ({
    applications: summaries,
    totalCount: 1,
    blockedCount: 0,
  }));
  daemon = foundation();
  store = new RecordsStore(daemon.link, daemon.history);
  await daemon.connect();
});

test('only the newest call shows its rows, whichever answers last', async () => {
  const first = store.refresh(query());
  const second = store.refresh(query({ offset: 200 }));
  await rows.answer(rowsPage(1));
  await rows.answer(rowsPage(2, 3));
  expect(await first).toBe(false);
  expect(await second).toBe(true);
  expect(shown()).toEqual([2, 3]);
  expect(store.totalCount).toBe(2);
});

test('the summaries are read when asked for, or for another period or verdict', async () => {
  const refresh = async (overrides?: Partial<RecordsRefresh>) => {
    const done = store.refresh(query(overrides));
    await rows.answer(rowsPage(1));
    await done;
    return summaryCalls.mock.calls.length;
  };
  expect(await refresh()).toBe(1);
  expect(store.summaries).toBe(summaries);
  expect(await refresh({ offset: 200, searchQuery: 'example' })).toBe(1);
  expect(await refresh({ refreshSummaries: true })).toBe(2);
  expect(await refresh({ actionFilter: 'Blocked' })).toBe(3);
});

test('a failure reaches the newest caller only', async () => {
  const first = store.refresh(query());
  const second = store.refresh(query());
  void second.catch(() => {});
  await rows.fail('old');
  await rows.fail('new');
  expect(await first).toBe(false);
  await expect(second).rejects.toThrow('new');
  daemon.link.lost();
  await expect(store.refresh(query())).rejects.toThrow('Daemon not connected');
});

test('deleted history leaves with the rows that were being read', async () => {
  const before = store.refresh(query());
  await rows.answer(rowsPage(1));
  await before;
  const during = store.refresh(query());
  await daemon.history.delete({ all: true });
  expect(shown()).toEqual([]);
  expect(store.summaries).toEqual([]);
  await rows.answer(rowsPage(1));
  expect(await during).toBe(true);
  await settle();
  expect(shown()).toEqual([]);
});
