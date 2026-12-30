import { api } from '#lib/api/daemon.ts';
import {
  ACTIVE_APPS_BACKGROUND_POLL_MS,
  ACTIVE_APPS_POLL_MS,
  activeRows,
  appendRateHistory,
  sameActiveApps,
  type ActiveAppsPage,
} from '#lib/models/active-apps.ts';
import { Reactive } from '#lib/state/reactive.ts';
import { connection } from '#lib/stores/connection.ts';
import { Poll } from '#lib/stores/poll.ts';
import { livePace } from '#lib/stores/window-activity.ts';
import { debugError } from '#lib/utils/index.ts';

function sameHistory(
  a: ReadonlyMap<string, readonly number[]>,
  b: ReadonlyMap<string, readonly number[]>,
): boolean {
  if (a.size !== b.size) return false;
  for (const [key, points] of a) {
    const other = b.get(key);
    if (!other || other.length !== points.length) return false;
    if (points.some((point, index) => point !== other[index])) return false;
  }
  return true;
}

/**
 * Applications with live connections, shared by every view that shows them
 * (Dashboard "Active now", the Records applications panel). One poll runs
 * while at least one view holds it (`retain`).
 *
 * `retain` keeps the polling alive; `subscribe` belongs to `Reactive`
 * (change listeners). A view does both:
 * `useEffect(() => activeApps.retain(), [])` and
 * `useSelector(activeApps, (a) => a.page)`.
 */
class ActiveAppsStore extends Reactive {
  #page: ActiveAppsPage | null = null;
  #history: ReadonlyMap<string, readonly number[]> = new Map();
  #fetchedAt = 0;
  #holders = 0;
  readonly #poll = new Poll({
    connection,
    read: () => api.getActiveApplications(),
    apply: (page) => this.#apply(page),
    failed: (error) => debugError('active-apps', 'load-failed', error),
    pace: () => livePace(ACTIVE_APPS_POLL_MS, ACTIVE_APPS_BACKGROUND_POLL_MS),
  });

  get page(): ActiveAppsPage | null {
    return this.#page;
  }

  /** The recent throughput of each of `activeRows`, one point per poll, keyed by `activeRowKey`. */
  get history(): ReadonlyMap<string, readonly number[]> {
    return this.#history;
  }

  /** When `page` was last refreshed (ms), for "new in the last minute" checks. */
  get fetchedAt(): number {
    return this.#fetchedAt;
  }

  #apply(next: ActiveAppsPage) {
    const at = Date.now();
    const history = appendRateHistory(this.#history, activeRows(next.applications));
    if (
      this.#page !== null &&
      sameActiveApps(this.#page, next, this.#fetchedAt, at) &&
      sameHistory(this.#history, history)
    ) {
      return;
    }
    this.#page = next;
    this.#history = history;
    this.#fetchedAt = at;
    this.changed();
  }

  /** Starts polling for the caller; the returned function releases it. */
  readonly retain = (): (() => void) => {
    this.#holders += 1;
    if (this.#holders === 1) this.#poll.start();
    else void this.#poll.readNow();
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.#holders -= 1;
      if (this.#holders > 0) return;
      this.#poll.stop();
      // Reads stop here, so a later view would otherwise join old points to new ones.
      this.#history = new Map();
    };
  };
}

export const activeApps = new ActiveAppsStore();
