import { api } from '#lib/api/daemon.ts';
import {
  ACTIVE_APPS_BACKGROUND_POLL_MS,
  ACTIVE_APPS_POLL_MS,
  appendRateHistory,
  sameActiveApps,
  type ActiveAppsPage,
} from '#lib/models/active-apps.ts';
import { Reactive } from '#lib/state/reactive.ts';
import { daemon } from '#lib/stores/daemon.ts';
import { livePace, windowActivity } from '#lib/stores/window-activity.ts';
import { debugError } from '#lib/utils/index.ts';

/**
 * Applications with live connections, shared by every view that shows them
 * (Dashboard "Active now", the Records applications panel). One poll runs
 * while at least one view holds it (`retain`); it slows while the window is
 * in the background, pauses while it is hidden or the daemon is disconnected,
 * and refreshes at once when the window comes back.
 *
 * `retain` keeps the polling alive; `subscribe` belongs to `Reactive`
 * (change listeners). A view does both:
 * `useEffect(() => activeApps.retain(), [])` and
 * `useSelector(activeApps, (a) => a.page)`.
 */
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

class ActiveAppsStore extends Reactive {
  #page: ActiveAppsPage | null = null;
  #history: ReadonlyMap<string, readonly number[]> = new Map();
  #fetchedAt = 0;
  #holders = 0;
  #timer: ReturnType<typeof setInterval> | null = null;
  #stopForeground: (() => void) | null = null;
  #stopWindowWatch: (() => void) | null = null;
  #inFlight = false;
  #lastLoad = 0;

  get page(): ActiveAppsPage | null {
    return this.#page;
  }

  /** Each listed application's recent throughput, one point per poll, keyed by `activeAppKey`. */
  get history(): ReadonlyMap<string, readonly number[]> {
    return this.#history;
  }

  /** When `page` was last refreshed (ms), for "new in the last minute" checks. */
  get fetchedAt(): number {
    return this.#fetchedAt;
  }

  #load = async () => {
    if (this.#inFlight || !windowActivity.visible || !daemon.state.connected) return;
    this.#inFlight = true;
    this.#lastLoad = Date.now();
    try {
      const next = await api.getActiveApplications();
      if (this.#holders > 0) {
        const at = Date.now();
        const history = appendRateHistory(this.#history, next.applications);
        const unchanged =
          this.#page !== null &&
          sameActiveApps(this.#page, next, this.#fetchedAt, at) &&
          sameHistory(this.#history, history);
        if (unchanged) return;
        this.#page = next;
        this.#history = history;
        this.#fetchedAt = at;
        this.changed();
      }
    } catch (error) {
      debugError('active-apps', 'load-failed', error);
    } finally {
      this.#inFlight = false;
    }
  };

  /**
   * Runs the timer only while the window is on screen, so a window minimized or hidden to
   * the tray does not wake every 2 s, and fetches at once when it comes back.
   * `document.hidden` alone misses the tray (see window-activity.ts).
   */
  #onWindowChange = () => {
    const visible = windowActivity.visible;
    if (visible && !this.#timer) {
      this.#timer = setInterval(this.#tick, ACTIVE_APPS_POLL_MS);
      void this.#load();
    } else if (!visible && this.#timer) {
      clearInterval(this.#timer);
      this.#timer = null;
    }
  };

  /** Ticks at the foreground pace; a background window skips ticks until its own pace is due. */
  #tick = () => {
    const pace = livePace(ACTIVE_APPS_POLL_MS, ACTIVE_APPS_BACKGROUND_POLL_MS);
    if (Date.now() - this.#lastLoad < pace - ACTIVE_APPS_POLL_MS / 2) return;
    void this.#load();
  };

  #start() {
    void this.#load();
    if (windowActivity.visible) this.#timer = setInterval(this.#tick, ACTIVE_APPS_POLL_MS);
    this.#stopWindowWatch = windowActivity.subscribe(this.#onWindowChange);
    this.#stopForeground = windowActivity.onForeground(() => void this.#load());
  }

  #stop() {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = null;
    this.#stopWindowWatch?.();
    this.#stopWindowWatch = null;
    this.#stopForeground?.();
    this.#stopForeground = null;
    // Polls stop here, so a later view would otherwise join old points to new ones.
    this.#history = new Map();
  }

  /** Starts polling for the caller; the returned function releases it. */
  readonly retain = (): (() => void) => {
    this.#holders += 1;
    if (this.#holders === 1) this.#start();
    else void this.#load();
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.#holders -= 1;
      if (this.#holders === 0) this.#stop();
    };
  };

  /** Fetch now, e.g. right after the daemon reconnects. */
  readonly refresh = () => this.#load();
}

export const activeApps = new ActiveAppsStore();
