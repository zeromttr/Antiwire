/** Programs that are not signed by whoever had signed their application, to decide on. */

import { SIGNATURE_STATUSES, type SignatureStatus } from '#lib/models/application-history.ts';
import { count, list, oneOf, text } from '#lib/utils/untyped.ts';

const STATES = ['open', 'accepted', 'acknowledged', 'past', 'unknown'] as const;
const BLOCKS = ['none', 'installed', 'failed', 'inactive', 'unknown'] as const;

/** What the user can decide on a change. */
export type SignerDecision =
  | 'trust_signer'
  | 'accept_unsigned'
  | 'acknowledge'
  | 'block'
  | 'remove_block'
  | 'never_block'
  | 'may_block';

/** Times are unix seconds; 0 when unknown. */
export type SignerChange = {
  id: number;
  /** Goes with a decision, which the daemon refuses when the change is no longer as shown. */
  revision: number;
  /** `past` when another took its place; it is only listed while its program is blocked. */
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
  /** The block on this program: in the firewall, not in it yet, or switched off by a setting. */
  block: (typeof BLOCKS)[number];
  /** Whether the program can be blocked. */
  canBlock: boolean;
  /** Whether the application is never to be blocked without asking. */
  neverBlock: boolean;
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
      block: oneOf(item.block, BLOCKS, 'none'),
      canBlock: item.canBlock === true,
      neverBlock: item.neverBlock === true,
    }))
    .filter((change) => change.id > 0);
}

export const isBlocked = ({ block }: Pick<SignerChange, 'block'>): boolean => block !== 'none';

/**
 * What can be decided on `change`, besides whether its application may be blocked. Only a
 * verified signer can be trusted, and only a program without one can be accepted as that: a bad
 * signature never becomes the expected one. A block can be removed whatever became of the change.
 */
export function signerDecisions(
  change: Pick<SignerChange, 'state' | 'foundStatus' | 'block' | 'canBlock'>,
): SignerDecision[] {
  const { state, foundStatus, canBlock } = change;
  const decisions: SignerDecision[] = [];
  if (state === 'open' || state === 'acknowledged') {
    if (foundStatus === 'verified') decisions.push('trust_signer');
    if (foundStatus === 'unsigned' || foundStatus === 'ad_hoc') decisions.push('accept_unsigned');
    // To keep a block that was made without asking is a decision too.
    if (canBlock && (state === 'open' || !isBlocked(change))) decisions.push('block');
    if (state === 'open') decisions.push('acknowledge');
  }
  if (isBlocked(change)) decisions.push('remove_block');
  return decisions;
}
