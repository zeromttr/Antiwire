import { normalizeScript, type Script } from '#lib/models/origins.ts';
import { list, record } from '#lib/utils/untyped.ts';

/** What some live connections amount to right now. */
interface LiveTraffic {
  connections: number;
  /** Bytes per second. */
  downloadRate: number;
  uploadRate: number;
  /** Busiest destinations first, at most three. */
  destinations: string[];
  destinationCount: number;
  /** Unix seconds when the newest live connection opened; 0 when unknown. */
  newestOpenedAt: number;
}

/** The live connections of one script; without one, those of no known script. */
interface ActiveScript extends LiveTraffic {
  script?: Script;
}

/** An application with live connections right now, from the daemon's flow tracker. */
interface ActiveApp extends LiveTraffic {
  name: string;
  path: string;
  /** The same by script. Empty when none of the connections is a known script's. */
  scripts: ActiveScript[];
}

/** What a list of live connections shows as one: an application, or one script of a runtime. */
export interface ActiveRow extends ActiveScript {
  /** The application's, for a script as well. */
  name: string;
  path: string;
}

export interface ActiveAppsPage {
  applications: ActiveApp[];
  /** False when the daemon cannot attribute connections, so empty is not "nothing connected". */
  available: boolean;
}

/** Rows the list shows at least; it grows with the panel's height beyond that. */
export const ACTIVE_APPS_MIN_ROWS = 5;
/** Polls each row's throughput sparkline keeps: a minute at the foreground pace. */
export const ACTIVE_APP_HISTORY_POINTS = 30;
/** How often the Dashboard refreshes the list; also the daemon's rate window. */
export const ACTIVE_APPS_POLL_MS = 2_000;
/** Poll pace while the window is unfocused. */
export const ACTIVE_APPS_BACKGROUND_POLL_MS = 6_000;
/** A connection opened this recently marks its application as new. */
export const NEW_CONNECTION_WINDOW_SECONDS = 60;

/** The applications as a list shows them, with a row for each script of a runtime. */
export function activeRows(apps: readonly ActiveApp[]): ActiveRow[] {
  return apps.flatMap((app): ActiveRow[] =>
    app.scripts.length === 0
      ? [app]
      : app.scripts.map((part) => ({ ...part, name: app.name, path: app.path })),
  );
}

/**
 * Identifies a row across polls: the application's path, or its name when the path is
 * unknown, and the script.
 */
export function activeRowKey({ path, name, script }: ActiveRow): string {
  const application = path || name;
  return script ? [application, script.kind, script.name, script.path].join('\0') : application;
}

/**
 * Appends each row's current throughput (down plus up) to its history,
 * keeping the newest `limit` points. Rows no longer in `rows` are dropped,
 * so the map holds only what the list shows.
 */
export function appendRateHistory(
  history: ReadonlyMap<string, readonly number[]>,
  rows: readonly ActiveRow[],
  limit: number = ACTIVE_APP_HISTORY_POINTS,
): Map<string, number[]> {
  const next = new Map<string, number[]>();
  for (const row of rows) {
    const key = activeRowKey(row);
    const points = [...(history.get(key) ?? []), row.downloadRate + row.uploadRate];
    next.set(key, points.slice(-limit));
  }
  return next;
}

function num(value: unknown): number {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function normalizeLiveTraffic(raw: Record<string, unknown>): LiveTraffic {
  const destinations = Array.isArray(raw.topDestinations)
    ? raw.topDestinations.map(String).filter(Boolean)
    : [];
  return {
    connections: num(raw.connectionCount),
    downloadRate: num(raw.downloadRate),
    uploadRate: num(raw.uploadRate),
    destinations,
    destinationCount: Math.max(num(raw.destinationCount), destinations.length),
    newestOpenedAt: num(raw.newestOpenedAt),
  };
}

export function normalizeActiveApps(raw: unknown): ActiveAppsPage {
  const page = record(raw);
  return {
    available: page.available === true,
    applications: list(page.applications).map((app) => ({
      name: String(app.appName ?? ''),
      path: String(app.appPath ?? ''),
      ...normalizeLiveTraffic(app),
      scripts: list(app.scripts).map((part) => ({
        ...normalizeLiveTraffic(part),
        script: normalizeScript(part.script),
      })),
    })),
  };
}

/**
 * Busiest right now first, then most connections, then name. The daemon
 * already sends this order; ranking here keeps the panel right for any source.
 */
export function rankActiveRows(
  rows: readonly ActiveRow[],
  limit: number = Number.POSITIVE_INFINITY,
): ActiveRow[] {
  return [...rows]
    .sort(
      (a, b) =>
        b.downloadRate + b.uploadRate - (a.downloadRate + a.uploadRate) ||
        b.connections - a.connections ||
        a.name.localeCompare(b.name),
    )
    .slice(0, limit);
}

/** The busiest destination plus how many others there are, e.g. `api.example.com` +3. */
export function destinationSummary(live: LiveTraffic): { primary: string; more: number } {
  const primary = live.destinations[0] ?? '';
  return { primary, more: primary ? Math.max(0, live.destinationCount - 1) : 0 };
}

/** True when one of the connections was opened within the last minute. */
export function isNewlyActive(live: LiveTraffic, nowMs: number = Date.now()): boolean {
  if (live.newestOpenedAt <= 0) return false;
  const age = nowMs / 1000 - live.newestOpenedAt;
  return age >= 0 && age < NEW_CONNECTION_WINDOW_SECONDS;
}

function sameRow(a: ActiveRow, b: ActiveRow): boolean {
  return (
    a.name === b.name &&
    activeRowKey(a) === activeRowKey(b) &&
    a.connections === b.connections &&
    a.downloadRate === b.downloadRate &&
    a.uploadRate === b.uploadRate &&
    a.destinationCount === b.destinationCount &&
    a.newestOpenedAt === b.newestOpenedAt &&
    a.destinations.length === b.destinations.length &&
    a.destinations.every((destination, index) => destination === b.destinations[index])
  );
}

/**
 * Whether two polls show the same thing, including which applications and
 * scripts count as newly active (that moves with the clock). An idle system
 * answers every poll the same, and its views need not render again.
 */
export function sameActiveApps(
  previous: ActiveAppsPage,
  next: ActiveAppsPage,
  previousAt: number,
  nextAt: number,
): boolean {
  const same = (before: readonly ActiveRow[], after: readonly ActiveRow[]) =>
    before.length === after.length &&
    before.every(
      (row, index) =>
        sameRow(row, after[index]) && isNewlyActive(row, previousAt) === isNewlyActive(row, nextAt),
    );
  return (
    previous.available === next.available &&
    same(previous.applications, next.applications) &&
    same(activeRows(previous.applications), activeRows(next.applications))
  );
}
