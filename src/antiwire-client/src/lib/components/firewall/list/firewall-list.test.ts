import { beforeAll, describe, expect, test } from 'bun:test';
import type { AppSummary, CountryRule, Rule } from '#lib/types/index.ts';
import { loadMessages, m } from '#lib/i18n/messages.ts';
import { normalizeSignerChanges } from '#lib/models/signer-changes.ts';
import {
  addTargetInitialType,
  appSummaryKey,
  canRemoveFirewallRules,
  countryLabel,
  filterCountryRules,
  filterFirewallAppRows,
  firewallAppRows,
  filterNetworkRules,
  firewallAppKey,
  firewallColumnDefs,
  firewallCountryRuleKey,
  firewallListEmptyText,
  firewallRuleKey,
  pageAppKeys,
  resolveAppRuleAction,
  showingApplications,
  visibleFirewallCount,
} from './firewall-list';

function summary(overrides: Partial<AppSummary>): AppSummary {
  return {
    applicationId: 1,
    applicationName: 'Chrome',
    applicationPath: 'C:\\Apps\\chrome.exe',
    connectionCount: 2,
    blockedCount: 0,
    totalBytes: 100,
    bytesSent: 40,
    bytesReceived: 60,
    ...overrides,
  };
}

function rule(overrides: Partial<Rule>): Rule {
  return {
    id: 1,
    targetType: 'DNS',
    targetValue: 'example.com',
    action: 'BLOCK',
    direction: 'OUTBOUND',
    ...overrides,
  };
}

function country(overrides: Partial<CountryRule>): CountryRule {
  return {
    id: 8,
    countryCode: 'US',
    action: 'BLOCK',
    direction: 'BOTH',
    cidrCount: 12,
    ...overrides,
  };
}

beforeAll(async () => {
  await loadMessages('en');
});

describe('firewall list keys', () => {
  test('app keys join name and path', () => {
    expect(appSummaryKey('Chrome', 'C:\\Apps\\chrome.exe')).toBe('Chrome::C:\\Apps\\chrome.exe');
    expect(firewallAppKey({ key: 'Chrome::C:\\Apps\\chrome.exe' })).toBe(
      'Chrome::C:\\Apps\\chrome.exe',
    );
  });

  test('rule keys prefer a real id and fall back to type, target, and direction', () => {
    expect(firewallRuleKey(rule({ id: 4 }))).toBe(4);
    expect(firewallRuleKey(rule({ id: 0, targetType: 'IP', targetValue: '1.1.1.1' }))).toBe(
      'IP\u00001.1.1.1\u0000OUTBOUND',
    );
  });

  test('country keys prefer a real id and fall back to code and direction', () => {
    expect(firewallCountryRuleKey(country({ id: 9 }))).toBe(9);
    expect(firewallCountryRuleKey(country({ id: 0, countryCode: 'DE' }))).toBe('DE\0BOTH');
  });
});

describe('resolveAppRuleAction', () => {
  test('defaults to allow, and blocks while any rule on the path blocks', () => {
    const path = 'C:\\Apps\\chrome.exe';
    const block = rule({ targetType: 'APPLICATION', targetValue: path, action: 'BLOCK' });
    const allow = rule({ id: 2, targetType: 'APPLICATION', targetValue: path, action: 'ALLOW' });
    expect(resolveAppRuleAction('Chrome::' + path, path, [], {})).toBe('allow');
    expect(resolveAppRuleAction('Chrome::' + path, path, [block], {})).toBe('block');
    // The host firewall holds both rules, and there the block wins.
    expect(resolveAppRuleAction('Chrome::' + path, path, [block, allow], {})).toBe('block');
    expect(resolveAppRuleAction('Chrome::' + path, path, [allow], {})).toBe('allow');
  });

  test('optimistic overrides win until the daemon row is refreshed', () => {
    const path = 'C:\\Apps\\chrome.exe';
    const key = appSummaryKey('Chrome', path);
    expect(resolveAppRuleAction(key, path, [], { [key]: 'block' })).toBe('block');
  });
});

describe('firewallAppRows', () => {
  test('sorts by total bytes and maps display fields', () => {
    const rows = firewallAppRows(
      [
        summary({ applicationName: 'Small', totalBytes: 10, bytesReceived: 1536 }),
        summary({ applicationName: 'Big', totalBytes: 50, bytesReceived: 2048 }),
      ],
      [],
      {},
      [],
    );
    expect(rows.map((row) => row.name)).toEqual(['Big', 'Small']);
    expect(rows[0]?.allow).toBe(true);
    expect(rows[0]?.ruleLabel).toBe(m.firewall_badge_allowed());
    expect(rows[1]?.inbound).toBe('1.5 KB');
  });

  test('filters by path query and allowed/blocked action', () => {
    const chrome = summary({ applicationName: 'Chrome' });
    const edge = summary({
      applicationName: 'Edge',
      applicationPath: 'C:\\Apps\\edge.exe',
      totalBytes: 10,
    });
    const blocked = [
      rule({
        targetType: 'APPLICATION',
        targetValue: chrome.applicationPath,
        action: 'BLOCK',
      }),
    ];

    const rows = firewallAppRows([chrome, edge], blocked, {}, []);
    expect(filterFirewallAppRows(rows, 'edge', 'all').map((row) => row.name)).toEqual(['Edge']);
    expect(filterFirewallAppRows(rows, '', 'blocked').map((row) => row.name)).toEqual(['Chrome']);
    expect(filterFirewallAppRows(rows, '', 'allowed').map((row) => row.name)).toEqual(['Edge']);
  });
});

describe('firewallAppRows for rules without traffic', () => {
  test('lists an application only a rule names, so its block can be seen and removed', () => {
    const chrome = summary({ applicationName: 'Chrome' });
    const rules = [
      rule({ id: 1, targetType: 'APPLICATION', targetValue: 'C:\\APPS\\Chrome.exe' }),
      rule({ id: 2, targetType: 'APPLICATION', targetValue: 'c:\\tools\\sync.exe' }),
      rule({ id: 3, targetType: 'APPLICATION', targetValue: 'c:\\tools\\sync.exe' }),
      rule({ id: 4, targetType: 'DNS', targetValue: 'c:\\tools\\other.exe' }),
    ];
    const rows = firewallAppRows([chrome], rules, {}, []);
    expect(rows.map((row) => [row.name, row.path, row.allow, row.conns])).toEqual([
      ['Chrome', 'C:\\Apps\\chrome.exe', false, 2],
      ['sync.exe', 'c:\\tools\\sync.exe', false, 0],
    ]);
  });

  test('keeps blocked applications listed after the history is deleted', () => {
    const rules = [
      rule({ id: 1, targetType: 'APPLICATION', targetValue: '/usr/bin/curl', action: 'BLOCK' }),
    ];
    expect(firewallAppRows([], rules, {}, []).map((row) => row.name)).toEqual(['curl']);
  });
});

describe('firewallAppRows for changed signers', () => {
  const chrome = summary({ applicationName: 'Chrome' });
  const changed = (appPath: string, block: string) =>
    normalizeSignerChanges([{ id: 1, appName: 'Chrome', appPath, block }]);

  test('a blocked program is blocked whatever its rules say', () => {
    const allow = rule({
      targetType: 'APPLICATION',
      targetValue: chrome.applicationPath,
      action: 'ALLOW',
    });
    const rows = firewallAppRows(
      [chrome],
      [allow],
      {},
      changed('c:\\apps\\CHROME.exe', 'installed'),
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      signerBlocked: true,
      allow: false,
      ruleLabel: m.firewall_badge_blocked(),
    });
    expect(filterFirewallAppRows(rows, '', 'blocked')).toHaveLength(1);
    expect(filterFirewallAppRows(rows, '', 'allowed')).toHaveLength(0);
  });

  test('a block that is not in the firewall blocks nothing', () => {
    for (const block of ['none', 'failed', 'inactive', 'unknown']) {
      const rows = firewallAppRows([chrome], [], {}, changed(chrome.applicationPath, block));
      expect(rows.map((row) => [row.signerBlocked, row.allow])).toEqual([[false, true]]);
    }
  });

  test('a rule of the user is told from a block for a changed signer', () => {
    const block = rule({ targetType: 'APPLICATION', targetValue: chrome.applicationPath });
    const rows = firewallAppRows([chrome], [block], {}, []);
    expect(rows.map((row) => [row.signerBlocked, row.allow])).toEqual([[false, false]]);
  });

  test('lists a blocked program that is not the one its application is known by', () => {
    const copy = 'C:\\Downloads\\chrome.exe';
    const rows = firewallAppRows([chrome], [], {}, changed(copy, 'installed'));
    expect(rows.map((row) => [row.name, row.path, row.signerBlocked])).toEqual([
      ['Chrome', chrome.applicationPath, false],
      ['Chrome', copy, true],
    ]);
  });
});

describe('filterNetworkRules', () => {
  test('keeps only the selected type and action, and matches query text', () => {
    const domainBlock = rule({ id: 1, targetType: 'DNS', targetValue: 'ads.example' });
    const domainAllow = rule({
      id: 2,
      targetType: 'DNS',
      targetValue: 'ok.example',
      action: 'ALLOW',
    });
    const ip = rule({ id: 3, targetType: 'IP', targetValue: '1.1.1.1' });

    expect(filterNetworkRules([domainBlock, domainAllow, ip], 'Application', 'all', '')).toEqual(
      [],
    );
    expect(
      filterNetworkRules([domainBlock, domainAllow, ip], 'Domain', 'blocked', '').map((r) => r.id),
    ).toEqual([1]);
    expect(
      filterNetworkRules([domainBlock, domainAllow, ip], 'IP', 'all', '1.1').map((r) => r.id),
    ).toEqual([3]);
  });
});

describe('filterCountryRules', () => {
  test('filters by action and country label', () => {
    const us = country({ id: 1, countryCode: 'US' });
    const de = country({ id: 2, countryCode: 'DE', action: 'ALLOW' });
    expect(filterCountryRules([us, de], 'blocked', '').map((r) => r.countryCode)).toEqual(['US']);
    expect(filterCountryRules([us, de], 'all', 'germany').map((r) => r.countryCode)).toEqual([
      'DE',
    ]);
  });
});

describe('countryLabel', () => {
  test('includes the country name when the code is known', () => {
    expect(countryLabel(country({ countryCode: 'US' }))).toBe('US — United States');
    expect(countryLabel(country({ countryCode: 'ZZ' }))).toBe('ZZ');
  });
});

describe('firewallListEmptyText', () => {
  test('covers application, country, and network empty states', () => {
    expect(
      firewallListEmptyText({
        listType: 'Application',
        query: '',
        filter: 'all',
        summaryCount: 0,
        summaryWithPathCount: 0,
      }),
    ).toBe(m.firewall_empty_no_apps_recorded());

    expect(
      firewallListEmptyText({
        listType: 'Application',
        query: 'zz',
        filter: 'all',
        summaryCount: 2,
        summaryWithPathCount: 2,
      }),
    ).toBe(m.firewall_empty_no_app_match({ query: 'zz' }));

    expect(
      firewallListEmptyText({
        listType: 'Country',
        query: '',
        filter: 'allowed',
        summaryCount: 0,
        summaryWithPathCount: 0,
      }),
    ).toBe(m.firewall_empty_no_rules_configured({ type: 'country' }));

    expect(
      firewallListEmptyText({
        listType: 'Domain',
        query: 'ads',
        filter: 'all',
        summaryCount: 0,
        summaryWithPathCount: 0,
      }),
    ).toBe(m.firewall_empty_no_rules_match({ type: 'domain', query: 'ads' }));
  });
});

describe('list chrome helpers', () => {
  test('derive toolbar and add-dialog state from the selected list', () => {
    expect(showingApplications('Application')).toBe(true);
    expect(canRemoveFirewallRules('Domain')).toBe(true);
    expect(canRemoveFirewallRules('Country')).toBe(false);
    expect(addTargetInitialType('Domain')).toBe('Domain');
    expect(addTargetInitialType('Country')).toBe('IP');
    expect(visibleFirewallCount('Application', [1, 2], [3], [])).toBe(2);
    expect(visibleFirewallCount('Country', [], [], [1])).toBe(1);
    expect(
      [...pageAppKeys([summary({ applicationName: '', applicationPath: 'C:\\a.exe' })])][0],
    ).toBe(`${m.firewall_unknown_app()}::C:\\a.exe`);
  });

  test('column defs carry the sortable keys for each list', () => {
    expect(firewallColumnDefs('Application').map((col) => col.key)).toEqual([
      'app',
      'conns',
      'traffic',
      'action',
    ]);
    expect(firewallColumnDefs('Country').map((col) => col.key)).toEqual([
      'country',
      'action',
      'direction',
      'networks',
    ]);
    expect(firewallColumnDefs('IP').map((col) => col.key)).toEqual([
      'target',
      'action',
      'direction',
      'type',
    ]);
  });
});
