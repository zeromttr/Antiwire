import {
  applicationRuleTarget,
  blockingRules,
  findApplicationRules,
  hasExecutablePath,
  isBlockingRule,
} from '#lib/components/firewall/rules/application-rule-match.ts';
import { canonicalDomain, isValidDomain, isValidIp } from '#lib/utils/network-target.ts';
import type { ConnectionLog, Rule, RuleDirection } from '#lib/types/index.ts';

export type RecordRuleKind = 'application' | 'domain' | 'ip';

export type RecordRulePlan =
  | {
      op: 'add';
      kind: RecordRuleKind;
      targetType: 'APPLICATION' | 'DNS' | 'IP';
      targetValue: string;
      action: 'BLOCK';
      direction: RuleDirection;
    }
  | {
      op: 'remove';
      kind: RecordRuleKind;
      /** Every rule that blocks the target; removing only some would leave it blocked. */
      rules: Rule[];
    };

function ruleTypeOf(rule: Rule): string {
  return (rule.targetType || '').toUpperCase();
}

/** A domain the way the daemon stores a rule's: lowercase punycode, no trailing dot. */
export function normalizeDomainTarget(value: string): string {
  return canonicalDomain(value) ?? value.trim().replace(/\.+$/, '').toLowerCase();
}

export function normalizeIpTarget(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/\/32$/, '')
    .replace(/\/128$/, '');
}

export function recordRuleTarget(kind: RecordRuleKind, record: ConnectionLog): string {
  if (kind === 'application') {
    return applicationRuleTarget(record.applicationPath) ?? '';
  }
  if (kind === 'domain') return normalizeDomainTarget(record.domain);
  return normalizeIpTarget(record.destinationIp);
}

export function canTargetRecordRule(kind: RecordRuleKind, record: ConnectionLog): boolean {
  if (kind === 'application') return hasExecutablePath(record.applicationPath);
  const target = recordRuleTarget(kind, record);
  if (!target) return false;
  if (kind === 'domain') return isValidDomain(target);
  if (kind === 'ip') return isValidIp(target);
  return true;
}

function rulesOn(
  rules: readonly Rule[],
  type: 'DNS' | 'IP',
  matches: (value: string) => boolean,
): Rule[] {
  return rules.filter((rule) => ruleTypeOf(rule) === type && matches(rule.targetValue));
}

/**
 * The rules that block the record's application, domain or address; empty when it is not
 * blocked. An application or address is blocked by any blocking rule on it, as the host
 * firewall decides. A domain rule never reaches the host firewall, and the daemon takes
 * the newest rule on the name, so a domain is blocked only when that one blocks.
 */
export function recordBlockingRules(
  kind: RecordRuleKind,
  record: ConnectionLog,
  rules: readonly Rule[],
): Rule[] {
  if (kind === 'application') {
    return blockingRules(findApplicationRules(rules, record.applicationPath));
  }
  if (kind === 'ip') {
    const wanted = normalizeIpTarget(record.destinationIp);
    if (!wanted) return [];
    return blockingRules(rulesOn(rules, 'IP', (value) => normalizeIpTarget(value) === wanted));
  }
  const wanted = normalizeDomainTarget(record.domain);
  if (!wanted) return [];
  const onDomain = rulesOn(rules, 'DNS', (value) => normalizeDomainTarget(value) === wanted);
  const newest = onDomain.at(-1);
  return newest && isBlockingRule(newest) ? blockingRules(onDomain) : [];
}

export function planRecordRuleToggle(
  kind: RecordRuleKind,
  record: ConnectionLog,
  rules: readonly Rule[],
): RecordRulePlan | null {
  if (!canTargetRecordRule(kind, record)) return null;

  const blocking = recordBlockingRules(kind, record, rules);
  if (blocking.length > 0) {
    return { op: 'remove', kind, rules: blocking };
  }

  const targetValue = recordRuleTarget(kind, record);
  if (kind === 'application') {
    return {
      op: 'add',
      kind,
      targetType: 'APPLICATION',
      targetValue,
      action: 'BLOCK',
      direction: 'BOTH',
    };
  }
  if (kind === 'domain') {
    return {
      op: 'add',
      kind,
      targetType: 'DNS',
      targetValue,
      action: 'BLOCK',
      direction: 'OUTBOUND',
    };
  }
  return {
    op: 'add',
    kind,
    targetType: 'IP',
    targetValue,
    action: 'BLOCK',
    direction: 'OUTBOUND',
  };
}
