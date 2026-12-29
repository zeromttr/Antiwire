import { m } from '#lib/i18n/messages.ts';
import type { ConnectionLog } from '#lib/types/index.ts';

/** The record's domain as shown, saying so when it is only inferred. `''` without one. */
export function recordDomainLabel(
  record: Pick<ConnectionLog, 'domain' | 'domainInferred'>,
): string {
  const domain = record.domain.trim();
  return domain && record.domainInferred ? m.records_domain_inferred({ domain }) : domain;
}
