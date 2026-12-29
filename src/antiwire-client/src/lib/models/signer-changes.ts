/** Programs that are not signed by whoever had signed their application, to decide on. */

import { SIGNATURE_STATUSES, type SignatureStatus } from '#lib/models/application-history.ts';
import { count, list, oneOf, text } from '#lib/utils/untyped.ts';

const STATES = ['open', 'accepted', 'acknowledged', 'unknown'] as const;

/** What the user can decide on a change. */
export type SignerDecision = 'trust_signer' | 'accept_unsigned' | 'acknowledge';

/** Times are unix seconds; 0 when unknown. */
export type SignerChange = {
  id: number;
  /** Goes with a decision, which the daemon refuses when the change is no longer as shown. */
  revision: number;
  state: (typeof STATES)[number];
  appName: string;
  /** The program it was found on. */
  appPath: string;
  /** What was expected; `unknown` when nothing was. */
  previousStatus: SignatureStatus;
  previousSigner: string;
  /** 0 when something else is expected by now. */
  previousAcceptedAt: number;
  previousAcceptedByUser: boolean;
  /** `unknown` when the program could not be checked. */
  foundStatus: SignatureStatus;
  foundSigner: string;
  /** Of a program that no signer vouches for. */
  sha256: string;
  /** The program is certainly not by the signer that was expected. */
  certain: boolean;
  firstSeen: number;
  lastSeen: number;
  /** Allow rules on this very path, which are in effect for the program. */
  allowRulesHere: number;
  /** The application's allow rules that were given to somebody else than the signer found. */
  allowRulesOfOthers: number;
};

export function normalizeSignerChanges(raw: unknown): SignerChange[] {
  return list(raw)
    .map((item) => ({
      id: count(item.id),
      revision: count(item.revision),
      state: oneOf(item.state, STATES, 'unknown'),
      appName: text(item.appName),
      appPath: text(item.appPath),
      previousStatus: oneOf(item.previousStatus, SIGNATURE_STATUSES, 'unknown'),
      previousSigner: text(item.previousSigner),
      previousAcceptedAt: count(item.previousAcceptedAt),
      previousAcceptedByUser: item.previousAcceptedByUser === true,
      foundStatus: oneOf(item.foundStatus, SIGNATURE_STATUSES, 'unknown'),
      foundSigner: text(item.foundSigner),
      sha256: text(item.sha256),
      certain: item.certain === true,
      firstSeen: count(item.firstSeen),
      lastSeen: count(item.lastSeen),
      allowRulesHere: count(item.allowRulesHere),
      allowRulesOfOthers: count(item.allowRulesOfOthers),
    }))
    .filter((change) => change.id > 0);
}

/**
 * What can be decided on `change`. Only a verified signer can be trusted, and only a program
 * without one can be accepted as that: a bad signature never becomes the expected one.
 */
export function signerDecisions({
  state,
  foundStatus,
}: Pick<SignerChange, 'state' | 'foundStatus'>): SignerDecision[] {
  if (state !== 'open' && state !== 'acknowledged') return [];
  const decisions: SignerDecision[] = [];
  if (foundStatus === 'verified') decisions.push('trust_signer');
  if (foundStatus === 'unsigned' || foundStatus === 'ad_hoc') decisions.push('accept_unsigned');
  if (state === 'open') decisions.push('acknowledge');
  return decisions;
}
