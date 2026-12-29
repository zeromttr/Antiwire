import { recordDomainLabel } from '#lib/models/record-domain.ts';
import type { ConnectionLog } from '#lib/types/index.ts';

/** The Dashboard's Recent blocks panel lists blocked connections from this window. */
export const RECENT_BLOCKS_WINDOW_SECONDS = 24 * 60 * 60;
export const RECENT_BLOCKS_LIMIT = 50;
/** Rows the list shows at least; it grows with the panel's height beyond that. */
export const RECENT_BLOCKS_MIN_ROWS = 4;
/** How often the panel checks whether to fetch, and refreshes its "ago" labels. */
export const RECENT_BLOCKS_TICK_MS = 5_000;
/** Fetch at least this often even when nothing new was blocked, so old rows leave the window. */
export const RECENT_BLOCKS_MAX_AGE_MS = 60_000;

/** What the connection tried to reach: its host name, or its address and port without one. */
export function blockedTarget(
  log: Pick<ConnectionLog, 'domain' | 'domainInferred' | 'destinationIp' | 'port'>,
): string {
  const domain = recordDomainLabel(log);
  if (domain) return domain;
  if (!log.destinationIp) return '';
  if (log.port <= 0) return log.destinationIp;
  const host = log.destinationIp.includes(':') ? `[${log.destinationIp}]` : log.destinationIp;
  return `${host}:${log.port}`;
}

export interface RecentBlocksFetch {
  /** The daemon's blocked-today count when the list was fetched. */
  blockedCount: number;
  /** When it was fetched (ms). */
  at: number;
}

/**
 * True when the list should be fetched again: never fetched, the daemon has
 * counted a block since, or the last fetch is older than `RECENT_BLOCKS_MAX_AGE_MS`.
 * Fetching only then keeps an idle dashboard from querying the history every tick.
 */
export function recentBlocksStale(
  last: RecentBlocksFetch | null,
  blockedCount: number,
  now: number,
): boolean {
  if (!last) return true;
  return blockedCount !== last.blockedCount || now - last.at >= RECENT_BLOCKS_MAX_AGE_MS;
}
