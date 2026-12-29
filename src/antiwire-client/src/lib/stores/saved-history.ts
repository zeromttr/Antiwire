import { api } from '#lib/api/daemon.ts';
import type { HistoryDeletionRange } from '#lib/utils/history-deletion.ts';

/** The daemon's saved history, as far as deleting it goes. */
export class SavedHistory {
  #onDeleted = new Set<(range: HistoryDeletionRange) => void>();

  /**
   * Calls `callback` after each deletion. Whatever holds a copy of the history drops it
   * there, with the answer of any read under way, which may still hold what was deleted.
   */
  onDeleted(callback: (range: HistoryDeletionRange) => void): void {
    this.#onDeleted.add(callback);
  }

  /** Deletes history in the daemon and then every local copy of it. Resolves to the rows removed. */
  readonly delete = async (range: HistoryDeletionRange): Promise<number> => {
    const deleted = await api.deleteHistory(range);
    for (const callback of this.#onDeleted) callback(range);
    return deleted;
  };
}

export const savedHistory = new SavedHistory();
