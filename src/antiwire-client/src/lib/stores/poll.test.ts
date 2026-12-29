import { afterEach, beforeEach, expect, test } from 'bun:test';
import { Poll } from './poll.ts';
import {
  advance,
  deferred,
  focusWindow,
  foundation,
  settle,
  showWindow,
  installStoreFixture,
} from './store-fixture.ts';
import { livePace } from './window-activity.ts';

installStoreFixture();

let daemon: ReturnType<typeof foundation>;
let calls: ReturnType<typeof deferred<string>>;
let reads: number;
let seen: string[];
let poll: Poll<string>;

beforeEach(() => {
  daemon = foundation();
  calls = deferred<string>();
  reads = 0;
  seen = [];
  poll = new Poll({
    connection: daemon.link,
    read: () => {
      reads += 1;
      return calls.call();
    },
    apply: (answer) => seen.push(answer),
    failed: (error) => seen.push(String(error)),
    pace: () => livePace(1_000, 3_000),
  });
  poll.start();
});

afterEach(() => poll.stop());

test('reads on connecting, and then a pace after each answer', async () => {
  await advance(10_000);
  expect(reads).toBe(0);
  await daemon.connect();
  expect(reads).toBe(1);

  // A slow answer stacks no second read on top of the first.
  await advance(10_000);
  expect(reads).toBe(1);
  await calls.answer('a');
  await advance(999);
  expect(reads).toBe(1);
  await advance(1);
  expect(reads).toBe(2);
  await calls.fail('b');
  await advance(1_000);
  expect(reads).toBe(3);
  expect(seen).toEqual(['a', 'Error: b']);
});

test('a hidden window reads nothing, and catches up when it is shown', async () => {
  await daemon.connect();
  await calls.answer('a');
  showWindow(false);
  await advance(400);
  showWindow(true);
  await settle();
  expect(reads).toBe(1);
  await advance(599);
  expect(reads).toBe(1);
  await advance(1);
  expect(reads).toBe(2);

  await calls.answer('b');
  showWindow(false);
  await advance(60_000);
  expect(reads).toBe(2);
  showWindow(true);
  await settle();
  expect(reads).toBe(3);
});

test('losing the focus slows the reads and gaining it reads at once when due', async () => {
  await daemon.connect();
  await calls.answer('a');
  focusWindow(false);
  await advance(2_000);
  expect(reads).toBe(1);
  focusWindow(true);
  await settle();
  expect(reads).toBe(2);
});

test('an answer from before a reconnect is dropped, and so is a failure', async () => {
  await daemon.connect();
  daemon.link.lost();
  await daemon.connect();
  expect(reads).toBe(2);
  await calls.fail('of the old connection');
  await calls.answer('of the new connection');
  expect(seen).toEqual(['of the new connection']);
  await advance(1_000);
  expect(reads).toBe(3);
});

test('a lost connection stops the reads', async () => {
  await daemon.connect();
  await calls.answer('a');
  daemon.link.lost();
  await advance(4_000);
  expect(reads).toBe(1);
});

test('stopping drops the read under way and reads no more', async () => {
  await daemon.connect();
  poll.stop();
  await calls.answer('a');
  await advance(10_000);
  expect(reads).toBe(1);
  expect(seen).toEqual([]);
});
