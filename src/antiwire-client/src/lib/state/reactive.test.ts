import { describe, expect, test } from 'bun:test';
import { flushChanges, Reactive, readSelection, shallowEqual, type Selection } from './reactive.ts';

class Counter extends Reactive {
  count = 0;
  bump() {
    this.count++;
    this.changed();
  }
}

describe('Reactive', () => {
  test('coalesces a burst of changes into one notification', async () => {
    const counter = new Counter();
    let calls = 0;
    counter.subscribe(() => calls++);
    counter.bump();
    counter.bump();
    counter.bump();
    expect(calls).toBe(0);
    await Promise.resolve();
    expect(calls).toBe(1);
    expect(counter.count).toBe(3);
  });

  test('flushChanges notifies at once, and the microtask does not notify again', async () => {
    const counter = new Counter();
    let calls = 0;
    counter.subscribe(() => calls++);
    counter.bump();
    counter.bump();
    flushChanges();
    expect(calls).toBe(1);
    await Promise.resolve();
    expect(calls).toBe(1);
  });

  test('a change after flushChanges is still notified', async () => {
    const counter = new Counter();
    let calls = 0;
    counter.subscribe(() => calls++);
    counter.bump();
    flushChanges();
    counter.bump();
    await Promise.resolve();
    expect(calls).toBe(2);
    flushChanges();
    expect(calls).toBe(2);
  });

  test('version changes on every change and unsubscribe stops notifications', async () => {
    const counter = new Counter();
    let calls = 0;
    const off = counter.subscribe(() => calls++);
    const before = counter.version();
    counter.bump();
    expect(counter.version()).not.toBe(before);
    off();
    await Promise.resolve();
    expect(calls).toBe(0);
  });
});

describe('shallowEqual', () => {
  test('compares one level deep', () => {
    expect(shallowEqual({ a: 1, b: 'x' }, { a: 1, b: 'x' })).toBe(true);
    expect(shallowEqual({ a: 1 }, { a: 2 })).toBe(false);
    expect(shallowEqual([1, 2], [1, 2])).toBe(true);
    expect(shallowEqual({ a: {} }, { a: {} })).toBe(false);
    expect(shallowEqual([1], { 0: 1 })).toBe(false);
  });
});

describe('readSelection', () => {
  class Entries extends Reactive {
    values = new Map([
      ['a', 1],
      ['b', 2],
    ]);
  }

  test('runs a selector for a new key even when the store did not change', () => {
    const store = new Entries();
    const cache: { current: Selection<Entries, number | undefined> | null } = { current: null };
    const forKey = (key: string) => (s: Entries) => s.values.get(key);
    expect(readSelection(cache, store, forKey('a'), Object.is)).toBe(1);
    expect(readSelection(cache, store, forKey('b'), Object.is)).toBe(2);
  });

  test('reuses the value while the store and selector are unchanged', () => {
    const store = new Entries();
    const cache: { current: Selection<Entries, number[]> | null } = { current: null };
    let runs = 0;
    const select = (s: Entries) => (runs++, [...s.values.values()]);
    const first = readSelection(cache, store, select, shallowEqual);
    expect(readSelection(cache, store, select, shallowEqual)).toBe(first);
    expect(runs).toBe(1);
    // A new selector that picks an equal value keeps the old identity.
    expect(readSelection(cache, store, (s) => [...s.values.values()], shallowEqual)).toBe(first);
  });
});
