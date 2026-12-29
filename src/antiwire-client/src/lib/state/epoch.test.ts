import { expect, test } from 'bun:test';
import { Epoch } from './epoch.ts';

test('only the newest request is current', () => {
  const requests = new Epoch();
  const first = requests.begin();
  expect(first()).toBe(true);
  const second = requests.begin();
  expect(first()).toBe(false);
  expect(second()).toBe(true);
});

test('a request that joins the epoch replaces nothing and ends with it', () => {
  const requests = new Epoch();
  const first = requests.begin();
  const joined = requests.current();
  expect(first()).toBe(true);
  expect(joined()).toBe(true);
  requests.end();
  expect(first()).toBe(false);
  expect(joined()).toBe(false);
});
