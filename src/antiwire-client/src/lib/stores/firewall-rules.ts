import { api } from '#lib/api/daemon.ts';
import { Epoch } from '#lib/state/epoch.ts';
import { Reactive } from '#lib/state/reactive.ts';
import type { CountryRule, Rule } from '#lib/types/index.ts';
import { debugError } from '#lib/utils/index.ts';
import { connection, type ConnectionStore } from './connection.ts';

/** The saved firewall rules, and what the daemon says about enforcing them. */
export class FirewallRulesStore extends Reactive {
  readonly #connection: ConnectionStore;
  readonly #reads = new Epoch();
  #rules: Rule[] = [];
  #countryRules: CountryRule[] = [];
  #loaded = false;
  #applicationRulesSupported = true;
  #enforcementWarning = '';

  constructor(link: ConnectionStore) {
    super();
    this.#connection = link;
    link.onOpen(this.refreshQuietly);
  }

  get rules(): Rule[] {
    return this.#rules;
  }

  get countryRules(): CountryRule[] {
    return this.#countryRules;
  }

  /**
   * Whether the daemon has answered. Until it has, the lists are empty because nothing is
   * known yet, not because there are no rules.
   */
  get loaded(): boolean {
    return this.#loaded;
  }

  /** Whether the daemon can enforce a rule on an application; true until it says otherwise. */
  get applicationRulesSupported(): boolean {
    return this.#applicationRulesSupported;
  }

  get enforcementWarning(): string {
    return this.#enforcementWarning;
  }

  /** Reads everything a rule change moves. Rejects when the daemon does not answer. */
  readonly refresh = async (): Promise<void> => {
    if (!this.#connection.connected) return;
    const newest = this.#reads.begin();
    const { rules, countryRules, support } = await api.getRulesState();
    if (!newest()) return;
    this.#rules = rules;
    this.#countryRules = countryRules;
    this.#loaded = true;
    this.#applicationRulesSupported = support.applicationRules;
    this.#enforcementWarning = support.enforcementWarning;
    this.changed();
  };

  /** `refresh` for a caller with nobody to tell: a failure keeps the rules already read. */
  readonly refreshQuietly = (): void => {
    this.refresh().catch((error) => debugError('firewall-rules', 'load-failed', error));
  };
}

export const firewallRules = new FirewallRulesStore(connection);
