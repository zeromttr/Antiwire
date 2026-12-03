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

function normalizeApplicationTarget(value: string): string {
  return value.trim().toLowerCase();
}

/**
 * Every target's last APPLICATION rule, matching the daemon's last-wins, so looking up
 * many applications costs one pass over the rules instead of one per application.
 */
export function indexApplicationRules(rules: readonly Rule[]): ReadonlyMap<string, Rule> {
  const index = new Map<string, Rule>();
  for (const rule of rules) {
    if (ruleTypeOf(rule) === 'APPLICATION') {
      index.set(normalizeApplicationTarget(rule.targetValue), rule);
    }
  }
  return index;
}

/** The rule `indexApplicationRules` holds for the path, if any. */
export function lookupApplicationRule(
  index: ReadonlyMap<string, Rule>,
  path: string,
): Rule | undefined {
  const wanted = applicationRuleTarget(path);
  return wanted ? index.get(normalizeApplicationTarget(wanted)) : undefined;
}

/** Last APPLICATION rule whose target equals the path. Matches daemon last-wins. */
export function findApplicationRule(rules: readonly Rule[], path: string): Rule | undefined {
  return lookupApplicationRule(indexApplicationRules(rules), path);
}
