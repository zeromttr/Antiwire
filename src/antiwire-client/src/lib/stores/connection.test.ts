import { expect, test } from 'bun:test';
import { ConnectionStore } from './connection.ts';
import { advance, settle, stub, installStoreFixture } from './store-fixture.ts';

installStoreFixture();

test('a connection calls what waits for it, and what registers later at once', async () => {
  const link = new ConnectionStore();
  const opened: string[] = [];
  link.onOpen(() => opened.push('early'));
  expect(link.connected).toBe(false);

  const attempt = link.connect();
  expect(link.connecting).toBe(true);
  await attempt;
  expect(link.connected).toBe(true);
  expect(link.connecting).toBe(false);
  expect(opened).toEqual(['early']);

  const stop = link.onOpen(() => opened.push('late'));
  expect(opened).toEqual(['early', 'late']);

  stop();
  link.lost();
  await link.connect();
  expect(opened).toEqual(['early', 'late', 'early']);
});

test('failed attempts are retried, each wait twice the one before', async () => {
  const connect = stub('connectDaemon', async () => false);
  const link = new ConnectionStore();
  await link.connect();
  expect(link.connected).toBe(false);
  expect(link.error).toBe('Daemon not connected');
  expect(link.nextReconnectAt).toBe(Date.now() + 5_000);

  await advance(5_000);
  expect(connect).toHaveBeenCalledTimes(2);
  expect(link.nextReconnectAt).toBe(Date.now() + 10_000);
  await advance(9_999);
  expect(connect).toHaveBeenCalledTimes(2);

  stub('connectDaemon', async () => true);
  await advance(1);
  expect(link.connected).toBe(true);
  expect(link.error).toBeNull();
  expect(link.nextReconnectAt).toBeNull();

  // Back to the first wait after a connection that worked.
  link.lost();
  expect(link.connected).toBe(false);
  expect(link.nextReconnectAt).toBe(Date.now() + 5_000);
});

test('an attempt the user starts replaces the one that waits', async () => {
  const connect = stub('connectDaemon', async () => false);
  const link = new ConnectionStore();
  await link.connect();
  await link.connect();
  await settle();
  expect(connect).toHaveBeenCalledTimes(2);
  await advance(5_000);
  expect(connect).toHaveBeenCalledTimes(3);
});
