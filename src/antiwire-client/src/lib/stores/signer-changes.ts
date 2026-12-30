import { api } from '#lib/api/daemon.ts';
import type { SignerChange, SignerDecision } from '#lib/models/signer-changes.ts';
import { Epoch } from '#lib/state/epoch.ts';
import { Reactive } from '#lib/state/reactive.ts';
import { debugError } from '#lib/utils/index.ts';
import { connection, type ConnectionStore } from './connection.ts';
import { firewallRules, type FirewallRulesStore } from './firewall-rules.ts';

/** Programs that are not signed by whoever had signed their application, the latest first. */
export class SignerChangesStore extends Reactive {
  readonly #rules: FirewallRulesStore;
  readonly #loads = new Epoch();
  #changes: SignerChange[] = [];
  #reviewing = false;

  constructor(link: ConnectionStore, rules: FirewallRulesStore) {
    super();
    this.#rules = rules;
    link.onOpen(this.refreshQuietly);
  }

  /** Those the user has not decided on, and the latest of those they have. */
  get changes(): SignerChange[] {
    return this.#changes;
  }

  /** Whether the user is looking at them. */
  get reviewing(): boolean {
    return this.#reviewing;
  }

  readonly setReviewing = (reviewing: boolean): void => {
    if (this.#reviewing === reviewing) return;
    this.#reviewing = reviewing;
    this.changed();
    // An alert says only that there is news, and what the rules are changes without one.
    if (reviewing) this.refreshQuietly();
  };

  readonly refreshQuietly = (): void => {
    this.#load().catch((error) => debugError('signer-changes', 'load-failed', error));
  };

  /**
   * Has the daemon carry out what the user decided on `change`. Rejects with its reason when it
   * does not, and what there is to decide on is read again either way.
   */
  readonly decide = async (
    change: SignerChange,
    decision: SignerDecision,
    giveAllowRules: boolean,
  ): Promise<void> => {
    try {
      await api.decideSignerChange(change, decision, giveAllowRules);
    } finally {
      this.refreshQuietly();
      if (giveAllowRules) this.#rules.refreshQuietly();
    }
  };

  async #load() {
    const newest = this.#loads.begin();
    const changes = await api.getSignerChanges();
    if (!newest()) return;
    this.#changes = changes;
    this.changed();
  }
}

export const signerChanges = new SignerChangesStore(connection, firewallRules);
