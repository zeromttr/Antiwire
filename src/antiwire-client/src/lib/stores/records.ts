import { api } from '#lib/api/daemon.ts';
import { Epoch } from '#lib/state/epoch.ts';
import { Reactive } from '#lib/state/reactive.ts';
import type { AppSummary, ConnectionLog } from '#lib/types/index.ts';
import { debugError } from '#lib/utils/index.ts';
import { connection, type ConnectionStore } from './connection.ts';
import { savedHistory, type SavedHistory } from './saved-history.ts';

type RecordsQuery = Parameters<typeof api.getConnectionLogs>[0];

export type RecordsRefresh = RecordsQuery & {
  /** Reads the application summaries too, though they are for the same period and verdict. */
  refreshSummaries: boolean;
};

/** The page of saved connections the Records tab shows, and the applications beside it. */
export class RecordsStore extends Reactive {
  readonly #connection: ConnectionStore;
  readonly #rowReads = new Epoch();
  readonly #summaryReads = new Epoch();
  readonly #deletions = new Epoch();
  #rows: ConnectionLog[] = [];
  #totalCount = 0;
  #summaries: AppSummary[] = [];
  /** The period and verdict `#summaries` are for; null while none were read. */
  #summaryKey: string | null = null;

  constructor(link: ConnectionStore, history: SavedHistory) {
    super();
    this.#connection = link;
    history.onDeleted(() => {
      this.#deletions.end();
      this.#rows = [];
      this.#totalCount = 0;
      this.#summaries = [];
      this.#summaryKey = null;
      this.changed();
    });
  }

  get rows(): ConnectionLog[] {
    return this.#rows;
  }

  /** Every row that matches the query, on this page or not. */
  get totalCount(): number {
    return this.#totalCount;
  }

  get summaries(): AppSummary[] {
    return this.#summaries;
  }

  /**
   * Loads the page `query` describes. Resolves to false when a newer call replaced this
   * one, whose answer is dropped. Rejects when the rows cannot be read.
   */
  readonly refresh = async ({ refreshSummaries, ...query }: RecordsRefresh): Promise<boolean> => {
    if (!this.#connection.connected) throw new Error('Daemon not connected');
    const { actionFilter, timeFilterSeconds, timeWindowStart, timeWindowEnd } = query;
    const scope = { actionFilter, timeFilterSeconds, timeWindowStart, timeWindowEnd };
    const [newest] = await Promise.all([
      this.#loadRows(query),
      refreshSummaries || JSON.stringify(scope) !== this.#summaryKey
        ? this.#loadSummaries(scope)
        : undefined,
    ]);
    return newest;
  };

  async #loadRows(query: RecordsQuery): Promise<boolean> {
    const newest = this.#rowReads.begin();
    const kept = this.#deletions.current();
    try {
      const page = await api.getConnectionLogs(query);
      if (!newest()) return false;
      // Rows deleted while they were read: the empty page is the answer now.
      if (!kept()) return true;
      this.#rows = page.logs;
      this.#totalCount = page.totalCount;
      this.changed();
      return true;
    } catch (error) {
      if (!newest()) return false;
      throw error;
    }
  }

  async #loadSummaries(scope: Parameters<typeof api.getAppSummaries>[0]): Promise<void> {
    const newest = this.#summaryReads.begin();
    const kept = this.#deletions.current();
    try {
      const { applications } = await api.getAppSummaries(scope);
      if (!newest() || !kept()) return;
      this.#summaries = applications;
      this.#summaryKey = JSON.stringify(scope);
      this.changed();
    } catch (error) {
      debugError('records', 'summaries-failed', error);
    }
  }
}

export const records = new RecordsStore(connection, savedHistory);
