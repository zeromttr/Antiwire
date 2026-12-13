import { expect, test } from 'bun:test';
import { MAX_VISIBLE_TOASTS } from '#lib/stores/daemon.ts';
import { mergeEntries } from './ToastHost';

test('stalled toast animations give way to the newest exits', () => {
  const batch = (prefix: string) =>
    Array.from({ length: MAX_VISIBLE_TOASTS }, (_, index) => ({
      id: prefix + index,
      title: '',
      body: '',
      color: '',
    }));
  const first = batch('old');
  const second = batch('recent');
  const live = batch('live');
  const retiring = mergeEntries(mergeEntries([], first), second);
  const entries = mergeEntries(retiring, live);
  expect(entries.filter((e) => e.leaving).map((e) => e.toast)).toEqual(second);
  expect(entries.filter((e) => !e.leaving).map((e) => e.toast)).toEqual(live);
});
