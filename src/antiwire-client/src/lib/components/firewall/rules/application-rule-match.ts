import type { Rule } from '#lib/types/index.ts';
import { hasApplicationPath } from '#lib/utils/application-path.ts';

/** True when a record/summary has a filesystem path the daemon can enforce. */
export function hasExecutablePath(path: string): boolean {
  return hasApplicationPath(path);
}

/** Canonical APPLICATION target: the executable path, or null if unusable. */
export function applicationRuleTarget(path: string): string | null {
  if (!hasExecutablePath(path)) return null;
  return path.trim();
}

function ruleTypeOf(rule: Rule): string {
  return (rule.targetType || '').toUpperCase();
}

/** The form two application targets are compared in: the daemon ignores case too. */
export function normalizeApplicationTarget(value: string): string {
  return value.trim().toLowerCase();
}

const NO_RULES: readonly Rule[] = [];

/**
 * Every target's APPLICATION rules, oldest first, so looking up many applications costs
 * one pass over the rules instead of one per application.
 */
export function indexApplicationRules(rules: readonly Rule[]): ReadonlyMap<string, Rule[]> {
  const index = new Map<string, Rule[]>();
  for (const rule of rules) {
    if (ruleTypeOf(rule) !== 'APPLICATION') continue;
    const target = normalizeApplicationTarget(rule.targetValue);
    const held = index.get(target);
    if (held) held.push(rule);
    else index.set(target, [rule]);
  }
  return index;
}

/**
 * The rules `indexApplicationRules` holds for the path, oldest first. Any target is
 * looked up, enforceable or not: a rule typed in with only a file name exists all the
 * same, and has to be found to be removed.
 */
export function lookupApplicationRules(
  index: ReadonlyMap<string, readonly Rule[]>,
  path: string,
): readonly Rule[] {
  return index.get(normalizeApplicationTarget(path)) ?? NO_RULES;
}

/** Every APPLICATION rule whose target equals the path, oldest first. */
export function findApplicationRules(rules: readonly Rule[], path: string): readonly Rule[] {
  return lookupApplicationRules(indexApplicationRules(rules), path);
}

export function isBlockingRule(rule: Rule): boolean {
  return rule.action.toLowerCase().includes('block');
}

/**
 * The rules that block, out of the rules on one application or address. The host firewall
 * holds every one of them, and there a block beats an allow whichever came last: the target
 * is blocked while this is not empty, and unblocking it takes removing them all.
 */
export function blockingRules(rules: readonly Rule[]): Rule[] {
  return rules.filter(isBlockingRule);
}
