import { beforeEach, expect, test } from 'bun:test';
import type { SignerChange } from '#lib/models/signer-changes.ts';
import { FirewallRulesStore } from './firewall-rules.ts';
import { SignerChangesStore } from './signer-changes.ts';
import { deferred, foundation, installStoreFixture, settle, stub } from './store-fixture.ts';

installStoreFixture();

const change = (id: number, block: SignerChange['block'] = 'none') =>
  ({ id, revision: 1, block }) as SignerChange;

let daemon: ReturnType<typeof foundation>;
let store: SignerChangesStore;
let ruleReads: ReturnType<typeof stub>;
const ids = () => store.changes.map((item) => item.id);

beforeEach(() => {
  ruleReads = stub('getRulesState', async () => ({
    rules: [],
    countryRules: [],
    support: { applicationRules: true, enforcementWarning: '' },
  }));
  daemon = foundation();
  store = new SignerChangesStore(daemon.link, new FirewallRulesStore(daemon.link));
});

test('the changes are read on connecting and when the user looks at them', async () => {
  const reads = stub('getSignerChanges', async () => [change(1)]);
  await daemon.connect();
  expect(ids()).toEqual([1]);
  store.setReviewing(true);
  store.setReviewing(true);
  store.setReviewing(false);
  expect(reads).toHaveBeenCalledTimes(2);
});

test('an answer that a later one overtook is not shown', async () => {
  const answers = deferred<SignerChange[]>();
  stub('getSignerChanges', answers.call);
  await daemon.connect();
  store.refreshQuietly();
  await answers.answer([change(1)]);
  expect(ids()).toEqual([]);
  await answers.answer([change(2)]);
  expect(ids()).toEqual([2]);
});

test('a decision reads the changes again, and the rules when they were given away', async () => {
  let saved = [change(1)];
  stub('getSignerChanges', async () => saved);
  const decided = stub('decideSignerChange', async () => {
    saved = [];
  });
  await daemon.connect();
  const before = ruleReads.mock.calls.length;
  await store.decide(change(1), 'acknowledge', false);
  await settle();
  expect(ids()).toEqual([]);
  expect(ruleReads).toHaveBeenCalledTimes(before);

  await store.decide(change(1), 'trust_signer', true);
  await settle();
  expect(decided).toHaveBeenLastCalledWith(change(1), 'trust_signer', true);
  expect(ruleReads).toHaveBeenCalledTimes(before + 1);
});

test('every block is removed, even after one that cannot be', async () => {
  let saved = [change(1, 'installed'), change(2), change(3, 'failed'), change(4, 'inactive')];
  stub('getSignerChanges', async () => saved);
  await daemon.connect();
  const decided = stub('decideSignerChange', async ({ id }: Pick<SignerChange, 'id'>) => {
    if (id === 1) throw new Error('the firewall is busy');
    saved = saved.filter((item) => item.id !== id);
  });
  await expect(store.removeBlocks()).rejects.toThrow('busy');
  await settle();
  expect(decided.mock.calls.map(([{ id }, decision]) => [id, decision])).toEqual([
    [1, 'remove_block'],
    [3, 'remove_block'],
    [4, 'remove_block'],
  ]);
  expect(ids()).toEqual([1, 2]);
});

test('a refused decision says why and shows what is there now', async () => {
  let saved = [change(1)];
  stub('getSignerChanges', async () => saved);
  await daemon.connect();
  stub('decideSignerChange', async () => {
    saved = [change(2)];
    throw new Error('the program was replaced');
  });
  await expect(store.decide(change(1), 'trust_signer', false)).rejects.toThrow('replaced');
  await settle();
  expect(ids()).toEqual([2]);
});
