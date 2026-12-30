import { describe, expect, it } from 'bun:test';
import {
  activeRowKey,
  activeRows,
  appendRateHistory,
  destinationSummary,
  isNewlyActive,
  normalizeActiveApps,
  sameActiveApps,
  rankActiveRows,
} from './active-apps';

const ran = (name: string) => ({
  script: { name, path: `/work/${name}`, runtime: 'bun', kind: 'file' },
});

describe('active applications', () => {
  it('normalizes the daemon page defensively', () => {
    const page = normalizeActiveApps({
      available: true,
      applications: [
        {
          appName: 'Code',
          appPath: 'C:\\Code.exe',
          connectionCount: 3,
          downloadRate: 1500,
          uploadRate: -4,
          topDestinations: ['git.example.org', ''],
          destinationCount: 1,
          newestOpenedAt: 1_700_000_000,
        },
        null,
      ],
    });
    expect(page.available).toBe(true);
    expect(page.applications[0]).toEqual({
      name: 'Code',
      path: 'C:\\Code.exe',
      connections: 3,
      downloadRate: 1500,
      uploadRate: 0,
      destinations: ['git.example.org'],
      destinationCount: 1,
      newestOpenedAt: 1_700_000_000,
      scripts: [],
    });
    expect(page.applications[1]).toMatchObject({ name: '', connections: 0, destinations: [] });
    expect(normalizeActiveApps(undefined)).toEqual({ applications: [], available: false });
  });

  it('summarizes destinations as the busiest plus a count of the rest', () => {
    const app = normalizeActiveApps({
      applications: [{ topDestinations: ['a.example', 'b.example'], destinationCount: 5 }],
    }).applications[0];
    expect(destinationSummary(app)).toEqual({ primary: 'a.example', more: 4 });
    const none = normalizeActiveApps({ applications: [{}] }).applications[0];
    expect(destinationSummary(none)).toEqual({ primary: '', more: 0 });
  });

  it('ranks by current throughput, then connections, then name', () => {
    const { applications } = normalizeActiveApps({
      applications: [
        { appName: 'Idle', connectionCount: 9 },
        { appName: 'Busy', downloadRate: 900, uploadRate: 100 },
        { appName: 'Beta', downloadRate: 10, connectionCount: 1 },
        { appName: 'Alpha', downloadRate: 10, connectionCount: 1 },
      ],
    });
    expect(rankActiveRows(applications).map((app) => app.name)).toEqual([
      'Busy',
      'Alpha',
      'Beta',
      'Idle',
    ]);
    expect(rankActiveRows(applications, 2)).toHaveLength(2);
  });

  it('flags applications that opened a connection in the last minute', () => {
    const now = 1_700_000_100_000;
    const app = (openedAt: number) =>
      normalizeActiveApps({ applications: [{ newestOpenedAt: openedAt }] }).applications[0];
    expect(isNewlyActive(app(1_700_000_070), now)).toBe(true);
    expect(isNewlyActive(app(1_700_000_000), now)).toBe(false);
    expect(isNewlyActive(app(0), now)).toBe(false);
  });

  it('keys an application by its path, or its name without one', () => {
    const [known, unknown] = normalizeActiveApps({
      applications: [{ appPath: '/usr/bin/a', appName: 'A' }, { appName: 'A' }],
    }).applications;
    expect(activeRowKey(known)).toBe('/usr/bin/a');
    expect(activeRowKey(unknown)).toBe('A');
  });

  it('has a row for each script of a runtime, and one for the rest of it', () => {
    const { applications } = normalizeActiveApps({
      applications: [
        { appName: 'Code', connectionCount: 1 },
        {
          appName: 'Bun',
          appPath: '/bin/bun',
          connectionCount: 6,
          scripts: [
            { ...ran('a.mjs'), connectionCount: 3, topDestinations: ['a.example'] },
            { ...ran('b.mjs'), connectionCount: 2 },
            { script: null, connectionCount: 1 },
          ],
        },
      ],
    });
    expect(applications.map((app) => app.connections)).toEqual([1, 6]);
    const rows = activeRows(applications);
    expect(rows.map((row) => [row.name, row.script?.name, row.connections])).toEqual([
      ['Code', undefined, 1],
      ['Bun', 'a.mjs', 3],
      ['Bun', 'b.mjs', 2],
      ['Bun', undefined, 1],
    ]);
    expect(rows[1]).toMatchObject({ path: '/bin/bun', destinations: ['a.example'] });
    expect(new Set(rows.map(activeRowKey)).size).toBe(4);
  });

  it('tells polls apart by their scripts', () => {
    const page = (...scripts: object[]) =>
      normalizeActiveApps({ available: true, applications: [{ appName: 'Bun', scripts }] });
    const same = (a: ReturnType<typeof page>, b: ReturnType<typeof page>) =>
      sameActiveApps(a, b, 0, 0);
    expect(same(page(ran('a.mjs')), page(ran('a.mjs')))).toBe(true);
    expect(same(page(ran('a.mjs')), page(ran('b.mjs')))).toBe(false);
    expect(same(page(ran('a.mjs')), page({ ...ran('a.mjs'), connectionCount: 1 }))).toBe(false);
    expect(same(page(ran('a.mjs')), page())).toBe(false);
  });

  it('keeps a bounded rate history per row and drops departed ones', () => {
    const page = (rates: Record<string, number>) =>
      normalizeActiveApps({
        applications: Object.entries(rates).map(([appName, downloadRate]) => ({
          appName,
          downloadRate,
          uploadRate: 1,
        })),
      }).applications;
    let history = appendRateHistory(new Map(), page({ A: 9, B: 4 }), 2);
    history = appendRateHistory(history, page({ A: 19, B: 0 }), 2);
    history = appendRateHistory(history, page({ A: 29 }), 2);
    expect([...history]).toEqual([['A', [20, 30]]]);
  });

  it('treats an unchanged poll as the same, unless an app stops counting as new', () => {
    const page = (connectionCount: number) =>
      normalizeActiveApps({
        available: true,
        applications: [
          { appName: 'A', connectionCount, topDestinations: ['a.example'], newestOpenedAt: 1_000 },
        ],
      });
    expect(sameActiveApps(page(2), page(2), 1_010_000, 1_020_000)).toBe(true);
    expect(sameActiveApps(page(2), page(3), 1_010_000, 1_020_000)).toBe(false);
    // Opened at 1,000 s: new at 1,010 s, no longer at 1,070 s.
    expect(sameActiveApps(page(2), page(2), 1_010_000, 1_070_000)).toBe(false);
  });
});
