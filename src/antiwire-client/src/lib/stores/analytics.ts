import { api } from '#lib/api/daemon.ts';
import { Epoch } from '#lib/state/epoch.ts';
import { Reactive } from '#lib/state/reactive.ts';
import type { ConnectionLog } from '#lib/types/index.ts';
import { debugError } from '#lib/utils/index.ts';
import { computeRegionStats, type RegionStats } from '#lib/utils/region-stats.ts';
import { savedHistory, type SavedHistory } from './saved-history.ts';

/** How many of the newest connections the hosts, ports and DNS panels summarize. */
const SAMPLE_ROWS = 300;

/** What the Analytics tab shows, apart from any filter on the Records tab. */
export class AnalyticsStore extends Reactive {
  readonly #loads = new Epoch();
  #logs: ConnectionLog[] = [];
  #regionStats = computeRegionStats([]);

  constructor(history: SavedHistory) {
    super();
    history.onDeleted(() => {
      this.#loads.end();
      this.#set([], computeRegionStats([]));
    });
  }

  get logs(): ConnectionLog[] {
    return this.#logs;
  }

  /** Country totals across all saved records, not only the sample. */
  get regionStats(): RegionStats {
    return this.#regionStats;
  }

  #set(logs: ConnectionLog[], regionStats: RegionStats) {
    this.#logs = logs;
    this.#regionStats = regionStats;
    this.changed();
  }

  /** Reads a new sample. A failure keeps the one on screen. */
  readonly load = async (): Promise<void> => {
    const newest = this.#loads.begin();
    try {
      const [page, regionStats] = await Promise.all([
        api.getConnectionLogs({ offset: 0, limit: SAMPLE_ROWS }),
        api.getCountryStatistics(),
      ]);
      if (newest()) this.#set(page.logs, regionStats);
    } catch (error) {
      if (newest()) debugError('analytics', 'load-failed', error);
    }
  };
}

export const analytics = new AnalyticsStore(savedHistory);
