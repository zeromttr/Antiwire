import { describe, expect, it } from 'bun:test';
import type { Rule } from '#lib/types/index.ts';
import {
  applicationRuleTarget,
  blockingRules,
  findApplicationRules,
  hasExecutablePath,
  indexApplicationRules,
  lookupApplicationRules,
} from './application-rule-match';

function rule(overrides: Partial<Rule>): Rule {
  return {
    id: 1,
    targetType: 'APPLICATION',
    targetValue: 'C:\\Program Files\\Google\\Chrome\\chrome.exe',
    action: 'BLOCK',
    direction: 'BOTH',
    ...overrides,
  };
}

describe('application-rule-match', () => {
  it('rejects empty and em-dash paths', () => {
    expect(hasExecutablePath('')).toBe(false);
    expect(hasExecutablePath('—')).toBe(false);
    expect(applicationRuleTarget('Chrome')).toBeNull();
    expect(applicationRuleTarget('C:\\Apps\\app.exe')).toBe('C:\\Apps\\app.exe');
  });

  it('finds every rule on the exact path, oldest first', () => {
    const path = 'C:\\Apps\\app.exe';
    const nameRule = rule({ id: 1, targetValue: 'app.exe' });
    const older = rule({ id: 2, targetValue: path, action: 'ALLOW' });
    const newer = rule({ id: 3, targetValue: path, action: 'BLOCK' });
    expect(findApplicationRules([nameRule, older, newer], path)).toEqual([older, newer]);
  });

  it('answers many lookups from one index, ignoring case and other rule types', () => {
    const chrome = rule({ id: 1, targetValue: '/opt/apps/Chrome' });
    const edge = rule({ id: 2, targetValue: '/opt/apps/edge', action: 'ALLOW' });
    const domain = rule({ id: 3, targetType: 'DNS', targetValue: '/opt/apps/code' });
    const index = indexApplicationRules([chrome, edge, domain]);
    expect(lookupApplicationRules(index, '/OPT/apps/chrome')).toEqual([chrome]);
    expect(lookupApplicationRules(index, '/opt/apps/edge')).toEqual([edge]);
    expect(lookupApplicationRules(index, '/opt/apps/code')).toEqual([]);
    expect(lookupApplicationRules(index, 'Chrome')).toEqual([]);
  });

  it('keeps every blocking rule, whichever direction and wherever an allow sits', () => {
    const inbound = rule({ id: 1, direction: 'INBOUND' });
    const allow = rule({ id: 2, action: 'ALLOW' });
    const outbound = rule({ id: 3, direction: 'OUTBOUND' });
    expect(blockingRules([inbound, allow, outbound])).toEqual([inbound, outbound]);
    expect(blockingRules([allow])).toEqual([]);
  });
});
