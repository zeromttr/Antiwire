import { expect, test } from 'bun:test';
import { activeApps } from './active-apps.ts';
import { connection } from './connection.ts';
import { advance, settle, stub, installStoreFixture } from './store-fixture.ts';

installStoreFixture();

test('one poll serves every view, and a view that comes back starts a new history', async () => {
  let rate = 0;
  const calls = stub(
    'getActiveApplications',
    async () =>
      ({
        available: true,
        applications: [
          {
            name: 'Chrome',
            path: 'chrome',
            connections: 1,
            downloadRate: ++rate,
            uploadRate: 0,
            scripts: [],
          },
        ],
      }) as never,
  );
  await connection.connect();
  await settle();
  expect(calls).toHaveBeenCalledTimes(0);

  const releases = [activeApps.retain(), activeApps.retain()];
  await settle();
  const points = () => [...activeApps.history.values()][0]?.length;
  const first = points();
  await advance(2_000);
  expect(points()).toBe((first ?? 0) + 1);

  releases[0]();
  releases[0]();
  const reads = calls.mock.calls.length;
  await advance(2_000);
  expect(calls.mock.calls.length).toBe(reads + 1);
  releases[1]();
  await advance(10_000);
  expect(calls.mock.calls.length).toBe(reads + 1);

  const release = activeApps.retain();
  await settle();
  expect(points()).toBe(1);
  release();
  connection.lost();
});
