import { formatEveryHours } from '#lib/utils/format.ts';

/**
 * Hours between update checks the daemon accepts.
 * Mirrors `antiwire_tuning::UPDATE_CHECK_INTERVAL_HOURS`.
 */
export const UPDATE_CHECK_INTERVAL_HOURS = [1, 2, 4, 12, 24] as const;

export type UpdateCheckIntervalHours = (typeof UPDATE_CHECK_INTERVAL_HOURS)[number];

const DEFAULT_UPDATE_CHECK_INTERVAL_HOURS: UpdateCheckIntervalHours = 2;

/** A supported interval, or the default for anything else, such as an unset value. */
export function normalizeUpdateCheckInterval(hours: number): UpdateCheckIntervalHours {
  return (
    UPDATE_CHECK_INTERVAL_HOURS.find((option) => option === hours) ??
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
  );
}

/** Dropdown options; values are hour counts as strings. */
export function updateCheckIntervalOptions(): { value: string; label: string }[] {
  return UPDATE_CHECK_INTERVAL_HOURS.map((hours) => ({
    value: String(hours),
    label: formatEveryHours(hours),
  }));
}
