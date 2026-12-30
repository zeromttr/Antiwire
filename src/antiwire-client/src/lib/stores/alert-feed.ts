import { api } from '#lib/api/daemon.ts';
import { Epoch } from '#lib/state/epoch.ts';
import { Reactive } from '#lib/state/reactive.ts';
import { isSignerAlert } from '#lib/models/alerts.ts';
import type { NotificationEvent } from '#lib/types/index.ts';
import { debugError } from '#lib/utils/index.ts';
import { connection, type ConnectionStore } from './connection.ts';
import { firewallRules, type FirewallRulesStore } from './firewall-rules.ts';
import { savedHistory, type SavedHistory } from './saved-history.ts';
import { signerChanges, type SignerChangesStore } from './signer-changes.ts';

const MAX_ALERTS = 100;

/** The newest alerts, newest first: the saved ones, and those the live stream brings. */
export class AlertFeedStore extends Reactive {
  readonly #rules: FirewallRulesStore;
  readonly #signerChanges: SignerChangesStore;
  readonly #loads = new Epoch();
  #alerts: NotificationEvent[] = [];

  constructor(
    link: ConnectionStore,
    history: SavedHistory,
    rules: FirewallRulesStore,
    changes: SignerChangesStore,
  ) {
    super();
    this.#rules = rules;
    this.#signerChanges = changes;
    link.onOpen(() => void this.#load());
    history.onDeleted((range) =>
      this.#keep((alert) => !range.all && Number(alert.timestamp) < range.since),
    );
  }

  get alerts(): NotificationEvent[] {
    return this.#alerts;
  }

  #set(alerts: NotificationEvent[]) {
    this.#alerts = alerts.slice(0, MAX_ALERTS);
    this.changed();
  }

  /**
   * Drops the alerts the daemon has deleted, all but those `kept` says stay. The saved ones
   * are read again, in place of a read under way, whose answer may still hold a deleted one.
   */
  #keep(kept: (alert: NotificationEvent) => boolean) {
    this.#set(this.#alerts.filter(kept));
    void this.#load();
  }

  /** Merges the saved alerts in: the stream may have brought one after they were read. */
  async #load() {
    const newest = this.#loads.begin();
    try {
      const saved = await api.getAlerts();
      if (!newest()) return;
      const byId = new Map([...this.#alerts, ...saved].map((alert) => [alert.id, alert]));
      this.#set([...byId.values()].sort((a, b) => Number(b.timestamp) - Number(a.timestamp)));
    } catch (error) {
      if (newest()) debugError('alerts', 'load-failed', error);
    }
  }

  /**
   * Adds alerts from the live stream, given in arrival order, in one update. Returns
   * the ones added, in the same order; alerts already held are skipped.
   */
  readonly add = (incoming: readonly NotificationEvent[]): NotificationEvent[] => {
    const held = new Set(this.#alerts.map((alert) => alert.id));
    const added: NotificationEvent[] = [];
    for (const alert of incoming) {
      if (held.has(alert.id)) continue;
      held.add(alert.id);
      added.push(alert);
    }
    if (added.length > 0) this.#set([...added].reverse().concat(this.#alerts));
    // The daemon started or stopped enforcing something, which the rules state shows.
    if (added.some((alert) => alert.tag === 'FIREWALL_ENFORCEMENT')) this.#rules.refreshQuietly();
    if (added.some(isSignerAlert)) this.#signerChanges.refreshQuietly();
    return added;
  };

  readonly dismiss = async (id: string) => {
    if (!(await api.dismissAlert(id))) throw new Error('The alert could not be dismissed');
    this.#keep((alert) => alert.id !== id);
  };

  readonly clear = async () => {
    if (!(await api.clearAlerts())) throw new Error('The alerts could not be cleared');
    this.#keep(() => false);
  };
}

export const alertFeed = new AlertFeedStore(connection, savedHistory, firewallRules, signerChanges);
