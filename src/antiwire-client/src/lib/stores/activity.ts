import { api } from '#lib/api/daemon.ts';
import {
  ACTIVITY_BUCKET_SECONDS,
  MAX_ACTIVITY_HISTORY_WEEKS,
  activityWeekRangeSec,
  activityWeekStartSecForOffset,
  sumActivityBytesForLocalDay,
  type ActivityBucket,
} from '#lib/models/activity-heatmap.ts';
import { Epoch } from '#lib/state/epoch.ts';
import { Reactive } from '#lib/state/reactive.ts';
import { debugError } from '#lib/utils/index.ts';
import { connection, type ConnectionStore } from './connection.ts';
import { Poll } from './poll.ts';
import { savedHistory, type SavedHistory } from './saved-history.ts';

/** Four weeks of 30-minute buckets: the heatmap shows one week, the records
 *  quick filters scrub back three more. Retention drops what it cannot keep. */
const FETCH_DAYS = 28;
/** The daemon aggregates 30-minute slots, so the numbers move slowly. */
export const ACTIVITY_REFRESH_MS = 30_000;

/** One calendar week (Mon-Sun, local) of the heatmap. */
export interface ActivityWeek {
  /** 0 for the current week, negative for past ones. */
  offset: number;
  startSec: number;
  buckets: ActivityBucket[];
  loading: boolean;
}

/**
 * The current week, taken from the rolling buckets so that it stays fresh without a call
 * of its own. The start is worked out each time: a Monday that arrives while the app is
 * open moves the week forward.
 */
function currentWeek(buckets: ActivityBucket[]): ActivityWeek {
  const startSec = activityWeekStartSecForOffset(Date.now(), 0);
  const { since, until } = activityWeekRangeSec(startSec);
  return {
    offset: 0,
    startSec,
    buckets: buckets.filter(({ bucketStart }) => bucketStart >= since && bucketStart < until),
    loading: false,
  };
}

/** Saved activity in 30-minute buckets, and the week of it the heatmap shows. */
export class ActivityStore extends Reactive {
  #buckets: ActivityBucket[] = [];
  #bytesToday = 0;
  #week = currentWeek([]);
  /** Past weeks by their start. They no longer change, so each is read once. */
  #pastWeeks = new Map<number, ActivityBucket[]>();
  readonly #weekReads = new Epoch();

  constructor(link: ConnectionStore, history: SavedHistory) {
    super();
    const poll = new Poll({
      connection: link,
      read: () => api.getActivityBuckets({ days: FETCH_DAYS }),
      apply: this.#apply,
      failed: (error) => debugError('activity', 'load-failed', error),
      pace: () => ACTIVITY_REFRESH_MS,
    });
    link.onOpen(() => {
      this.#pastWeeks.clear();
      void this.showWeek(0);
    });
    history.onDeleted((range) => {
      const kept = (buckets: ActivityBucket[]) =>
        buckets.filter(
          ({ bucketStart }) => !range.all && bucketStart + ACTIVITY_BUCKET_SECONDS <= range.since,
        );
      this.#pastWeeks.clear();
      this.#week = { ...this.#week, buckets: kept(this.#week.buckets) };
      this.#apply(kept(this.#buckets));
      void poll.readNow();
      // The current week comes with the buckets.
      if (this.#week.offset !== 0) void this.showWeek(this.#week.offset);
    });
    poll.start();
  }

  get buckets(): ActivityBucket[] {
    return this.#buckets;
  }

  get bytesToday(): number {
    return this.#bytesToday;
  }

  get week(): ActivityWeek {
    return this.#week;
  }

  readonly #apply = (buckets: ActivityBucket[]) => {
    this.#buckets = buckets;
    this.#bytesToday = sumActivityBytesForLocalDay(buckets);
    if (this.#week.offset === 0) this.#week = currentWeek(buckets);
    this.changed();
  };

  #setWeek(week: ActivityWeek) {
    this.#week = week;
    this.changed();
  }

  /** Shows the week `offsetWeeks` from the current one. A week that was purged is empty. */
  readonly showWeek = async (offsetWeeks: number): Promise<void> => {
    const offset = Math.max(-MAX_ACTIVITY_HISTORY_WEEKS, Math.min(0, offsetWeeks));
    const newest = this.#weekReads.begin();
    if (offset === 0) {
      this.#setWeek(currentWeek(this.#buckets));
      return;
    }
    const startSec = activityWeekStartSecForOffset(Date.now(), offset);
    const read = this.#pastWeeks.get(startSec);
    if (read) {
      this.#setWeek({ offset, startSec, buckets: read, loading: false });
      return;
    }
    // The week shown before stays up until this one arrives.
    this.#setWeek({ ...this.#week, offset, startSec, loading: true });
    try {
      const buckets = await api.getActivityBuckets(activityWeekRangeSec(startSec));
      if (!newest()) return;
      this.#pastWeeks.set(startSec, buckets);
      this.#setWeek({ offset, startSec, buckets, loading: false });
    } catch (error) {
      if (!newest()) return;
      debugError('activity', 'load-week-failed', error);
      this.#setWeek({ ...this.#week, loading: false });
    }
  };
}

export const activity = new ActivityStore(connection, savedHistory);
