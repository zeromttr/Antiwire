import { describe, expect, it } from 'bun:test';
import type { ConnectionLog, Rule } from '#lib/types/index.ts';
import {
  canTargetRecordRule,
  normalizeDomainTarget,
  normalizeIpTarget,
  planRecordRuleToggle,
  recordBlockingRules,
} from './record-rules';

function log(overrides: Partial<ConnectionLog> = {}): ConnectionLog {
  return {
    id: 1,
    applicationName: 'Chrome',
    applicationPath: 'C:\\Program Files\\Google\\Chrome\\chrome.exe',
    domain: 'ads.example.com',
    domainInferred: false,
    sourceIp: '192.168.1.10',
    sourcePort: 0,
    applicationId: 0,
    destinationIp: '93.184.216.34',
    port: 443,
    protocol: 'TCP',
    action: 'Allowed',
    bytesSent: 1024,
    bytesReceived: 4096,
    timestamp: 1_700_000_000,
    lastSeen: 1_700_000_100,
    closedAt: 0,
    countryCode: 'US',
    blocklistNames: [],
    ...overrides,
  };
}

function rule(overrides: Partial<Rule>): Rule {
  return {
    id: 1,
    targetType: 'DNS',
    targetValue: 'ads.example.com',
    action: 'BLOCK',
    direction: 'OUTBOUND',
    ...overrides,
  };
}

describe('normalize targets', () => {
  it('strips trailing dots and whitespace from domains', () => {
    expect(normalizeDomainTarget('  Ads.Example.COM. ')).toBe('ads.example.com');
  });

  it('compares an internationalized domain in the punycode the daemon stores', () => {
    expect(normalizeDomainTarget('пример.рф')).toBe('xn--e1afmkfd.xn--p1ai');
  });

  it('treats host IPs and /32 networks as the same target', () => {
    expect(normalizeIpTarget('93.184.216.34/32')).toBe('93.184.216.34');
    expect(normalizeIpTarget('93.184.216.34')).toBe('93.184.216.34');
  });
});

describe('canTargetRecordRule', () => {
  it('rejects empty or invalid domain and IP values', () => {
    expect(canTargetRecordRule('domain', log())).toBe(true);
    expect(canTargetRecordRule('domain', log({ domain: '' }))).toBe(false);
    expect(canTargetRecordRule('ip', log({ destinationIp: '' }))).toBe(false);
    expect(canTargetRecordRule('ip', log({ destinationIp: 'foo:bar' }))).toBe(false);
    expect(canTargetRecordRule('ip', log({ destinationIp: '::1' }))).toBe(true);
    expect(
      canTargetRecordRule('application', log({ applicationName: '', applicationPath: '' })),
    ).toBe(false);
    expect(
      canTargetRecordRule('application', log({ applicationName: 'Chrome', applicationPath: '—' })),
    ).toBe(false);
  });
});

describe('recordBlockingRules', () => {
  const path = 'C:\\Program Files\\Google\\Chrome\\chrome.exe';

  it('matches an application rule by exact executable path only', () => {
    const pathRule = rule({ id: 4, targetType: 'APPLICATION', targetValue: path });
    const nameRule = rule({ id: 5, targetType: 'APPLICATION', targetValue: 'chrome.exe' });
    expect(recordBlockingRules('application', log(), [nameRule, pathRule])).toEqual([pathRule]);
    expect(recordBlockingRules('application', log(), [nameRule])).toEqual([]);
  });

  it('counts an application as blocked by an older block under a newer allow', () => {
    const block = rule({ id: 1, targetType: 'APPLICATION', targetValue: path });
    const allow = rule({ id: 2, targetType: 'APPLICATION', targetValue: path, action: 'ALLOW' });
    expect(recordBlockingRules('application', log(), [block, allow])).toEqual([block]);
  });

  it('takes the newest rule on a domain, the same way the daemon does', () => {
    const allow = rule({ id: 1, action: 'ALLOW' });
    const block = rule({ id: 2, action: 'BLOCK' });
    expect(
      recordBlockingRules('domain', log({ domain: 'ADS.example.com.' }), [allow, block]),
    ).toEqual([block]);
    expect(recordBlockingRules('domain', log(), [block, allow])).toEqual([]);
  });

  it('matches an internationalized domain against its punycode rule', () => {
    const block = rule({ id: 3, targetValue: 'xn--e1afmkfd.xn--p1ai' });
    expect(recordBlockingRules('domain', log({ domain: 'пример.рф' }), [block])).toEqual([block]);
  });

  it('matches a host IP against a stored /32 rule', () => {
    const ipRule = rule({ id: 9, targetType: 'IP', targetValue: '93.184.216.34/32' });
    expect(recordBlockingRules('ip', log(), [ipRule])).toEqual([ipRule]);
  });
});

describe('planRecordRuleToggle', () => {
  it('adds an outbound DNS block when the domain is not blocked', () => {
    expect(planRecordRuleToggle('domain', log(), [])).toEqual({
      op: 'add',
      kind: 'domain',
      targetType: 'DNS',
      targetValue: 'ads.example.com',
      action: 'BLOCK',
      direction: 'OUTBOUND',
    });
  });

  it('adds a both-direction application block from the executable path', () => {
    const record = log();
    expect(planRecordRuleToggle('application', record, [])).toEqual({
      op: 'add',
      kind: 'application',
      targetType: 'APPLICATION',
      targetValue: record.applicationPath,
      action: 'BLOCK',
      direction: 'BOTH',
    });
  });

  it('adds an outbound IP block for the destination', () => {
    expect(planRecordRuleToggle('ip', log(), [])).toEqual({
      op: 'add',
      kind: 'ip',
      targetType: 'IP',
      targetValue: '93.184.216.34',
      action: 'BLOCK',
      direction: 'OUTBOUND',
    });
  });

  it('removes the matching block rule when the target is already blocked', () => {
    const existing = rule({ id: 12, targetType: 'DNS', targetValue: 'ads.example.com' });
    expect(planRecordRuleToggle('domain', log(), [existing])).toEqual({
      op: 'remove',
      kind: 'domain',
      rules: [existing],
    });
  });

  it('returns null when the record has no usable target', () => {
    expect(planRecordRuleToggle('domain', log({ domain: '' }), [])).toBeNull();
    expect(
      planRecordRuleToggle(
        'application',
        log({ applicationName: 'Chrome', applicationPath: '' }),
        [],
      ),
    ).toBeNull();
  });

  it('removes every block on the path, not a name-only chrome.exe rule', () => {
    const path = 'C:\\Program Files\\Google\\Chrome\\chrome.exe';
    const nameRule = rule({ id: 3, targetType: 'APPLICATION', targetValue: 'chrome.exe' });
    const inbound = rule({
      id: 4,
      targetType: 'APPLICATION',
      targetValue: path,
      direction: 'INBOUND',
    });
    const outbound = rule({ id: 5, targetType: 'APPLICATION', targetValue: path });
    expect(planRecordRuleToggle('application', log(), [nameRule, inbound, outbound])).toEqual({
      op: 'remove',
      kind: 'application',
      rules: [inbound, outbound],
    });
  });
});
