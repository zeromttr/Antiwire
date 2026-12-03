import { describe, expect, it } from 'bun:test';
import {
  activeAppKey,
  appendRateHistory,
  destinationSummary,
  isNewlyActive,
  normalizeActiveApps,
  sameActiveApps,
  rankActiveApps,
} from './active-apps';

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
    expect(rankActiveApps(applications).map((app) => app.name)).toEqual([
      'Busy',
      'Alpha',
      'Beta',
      'Idle',
    ]);
    expect(rankActiveApps(applications, 2)).toHaveLength(2);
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
    expect(activeAppKey({ path: '/usr/bin/a', name: 'A' })).toBe('/usr/bin/a');
    expect(activeAppKey({ path: '', name: 'A' })).toBe('A');
  });

  it('keeps a bounded rate history per application and drops departed ones', () => {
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
