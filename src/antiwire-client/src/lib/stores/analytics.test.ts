import { expect, test } from 'bun:test';
import { computeRegionStats } from '#lib/utils/region-stats.ts';
import { AnalyticsStore } from './analytics.ts';
import { deferred, foundation, rowsPage, stub, installStoreFixture } from './store-fixture.ts';

installStoreFixture();

test('deleted history leaves with the sample that was being read', async () => {
  const rows = deferred<ReturnType<typeof rowsPage>>();
  stub('getConnectionLogs', rows.call);
  stub('getCountryStatistics', async () => ({
    ...computeRegionStats([]),
    countryCounts: { US: 1 },
    totalCount: 1,
  }));
  const { history } = foundation();
  const store = new AnalyticsStore(history);

  void store.load();
  await rows.answer(rowsPage(1));
  expect(store.logs).toHaveLength(1);
  expect(store.regionStats.totalCount).toBe(1);

  void store.load();
  await history.delete({ all: true });
  await rows.answer(rowsPage(1));
  expect(store.logs).toEqual([]);
  expect(store.regionStats.totalCount).toBe(0);
});
