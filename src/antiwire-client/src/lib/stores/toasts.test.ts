import { expect, test } from 'bun:test';
import { advance, installStoreFixture } from './store-fixture.ts';
import { TOAST_DURATION_MS, ToastStore } from './toasts.ts';

installStoreFixture();

test('toasts are capped, dismissable, and leave by themselves', async () => {
  const store = new ToastStore();
  const empty = store.shown;
  for (let i = 0; i < 7; i++) store.add(`t${i}`, 'body', 'var(--ok)');
  expect(empty).toEqual([]);
  const titles = () => store.shown.map((toast) => toast.title);
  expect(titles()).toEqual(['t2', 't3', 't4', 't5', 't6']);
  store.dismiss(store.shown[0].id);
  expect(titles()).toEqual(['t3', 't4', 't5', 't6']);

  await advance(TOAST_DURATION_MS - 1);
  store.add('late', 'body', 'var(--ok)');
  await advance(1);
  expect(titles()).toEqual(['late']);
});
