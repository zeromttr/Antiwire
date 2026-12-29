import { beforeEach, expect, test } from 'bun:test';
import type { NotificationEvent } from '#lib/types/index.ts';
import { AlertFeedStore } from './alert-feed.ts';
import { FirewallRulesStore } from './firewall-rules.ts';
import { SignerChangesStore } from './signer-changes.ts';
import { deferred, foundation, settle, stub, installStoreFixture } from './store-fixture.ts';

installStoreFixture();

function alert(id: string, timestamp: number, tag = ''): NotificationEvent {
  return { id, title: id, body: '', severity: 'warn', timestamp: String(timestamp), tag };
}

let enforcementWarning = '';
let daemon: ReturnType<typeof foundation>;
let rules: FirewallRulesStore;
let feed: AlertFeedStore;
const ids = () => feed.alerts.map((item) => item.id);

beforeEach(() => {
  enforcementWarning = '';
  stub('getRulesState', async () => ({
    rules: [],
    countryRules: [],
    support: { applicationRules: true, enforcementWarning },
  }));
  stub('getAlerts', async () => []);
  stub('getSignerChanges', async () => []);
  daemon = foundation();
  rules = new FirewallRulesStore(daemon.link);
  feed = new AlertFeedStore(
    daemon.link,
    daemon.history,
    rules,
    new SignerChangesStore(daemon.link, rules),
  );
});

test('a batch lands newest first, in one update, without the ones already held', () => {
  feed.add([alert('held', 1)]);
  const before = feed.version();
  const added = feed.add([alert('a', 2), alert('held', 1), alert('b', 3), alert('a', 2)]);
  expect(feed.version()).toBe(before + 1);
  expect(added.map((item) => item.id)).toEqual(['a', 'b']);
  expect(ids()).toEqual(['b', 'a', 'held']);

  // Nothing new: no update at all.
  expect(feed.add([alert('b', 3)])).toEqual([]);
  expect(feed.version()).toBe(before + 1);
});

test('the saved alerts join the ones the stream brought while they were read', async () => {
  const answers = deferred<NotificationEvent[]>();
  stub('getAlerts', answers.call);
  await daemon.connect();
  feed.add([alert('live', 5)]);
  await answers.answer([alert('old', 1), alert('older', 0)]);
  expect(ids()).toEqual(['live', 'old', 'older']);
});

test('an alert about a changed signer reads what there is to decide on again', async () => {
  const reads = stub('getSignerChanges', async () => []);
  await daemon.connect();
  feed.add([alert('other', 1, 'NEW_APP')]);
  expect(reads).toHaveBeenCalledTimes(1);
  feed.add([alert('signer', 2, 'APP_SIGNER_CHANGED')]);
  expect(reads).toHaveBeenCalledTimes(2);
});

test('an enforcement alert reads the state of the firewall again', async () => {
  enforcementWarning = 'Firewall rules incomplete';
  await daemon.connect();
  expect(rules.enforcementWarning).toBe(enforcementWarning);
  enforcementWarning = '';
  feed.add([alert('recovery', 1, 'FIREWALL_ENFORCEMENT')]);
  await settle();
  expect(rules.enforcementWarning).toBe('');
});

test('a read under way does not bring a dismissed or cleared alert back', async () => {
  const [a, b] = [alert('a', 1), alert('b', 2)];
  const answers = deferred<NotificationEvent[]>();
  stub('getAlerts', answers.call);
  stub('dismissAlert', async () => true);
  stub('clearAlerts', async () => true);
  await daemon.connect();
  feed.add([a, b]);

  await feed.dismiss('a');
  await answers.answer([b, a]);
  expect(ids()).toEqual(['b']);

  await feed.clear();
  await answers.answer([b]);
  expect(ids()).toEqual([]);
  await answers.answer([]);
  expect(ids()).toEqual([]);
});

test('deleted history takes its alerts along', async () => {
  feed.add([alert('a', 100), alert('b', 200)]);
  await daemon.history.delete({ all: false, since: 150 });
  expect(ids()).toEqual(['a']);
  await daemon.history.delete({ all: true });
  expect(ids()).toEqual([]);
});
