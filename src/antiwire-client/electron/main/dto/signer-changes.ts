import type { SignerChange } from '../daemon/messages';
import { signatureStatusName } from './application-history';
import { pick } from './pick';

const STATE_NAMES: Record<string, string> = {
  SIGNER_CHANGE_STATE_OPEN: 'open',
  SIGNER_CHANGE_STATE_ACCEPTED: 'accepted',
  SIGNER_CHANGE_STATE_ACKNOWLEDGED: 'acknowledged',
  SIGNER_CHANGE_STATE_PAST: 'past',
};

const BLOCK_NAMES: Record<string, string> = {
  PROGRAM_BLOCK_STATE_UNSPECIFIED: 'none',
  PROGRAM_BLOCK_STATE_INSTALLED: 'installed',
  PROGRAM_BLOCK_STATE_FAILED: 'failed',
  PROGRAM_BLOCK_STATE_INACTIVE: 'inactive',
};

/** The daemon's name for each decision the renderer may ask for. */
export const DECISIONS = {
  trust_signer: 'SIGNER_DECISION_TRUST_SIGNER',
  accept_unsigned: 'SIGNER_DECISION_ACCEPT_UNSIGNED',
  acknowledge: 'SIGNER_DECISION_ACKNOWLEDGE',
  block: 'SIGNER_DECISION_BLOCK',
  remove_block: 'SIGNER_DECISION_REMOVE_BLOCK',
  never_block: 'SIGNER_DECISION_NEVER_BLOCK',
  may_block: 'SIGNER_DECISION_MAY_BLOCK',
} as const;

export function signerChangeToDto(change: SignerChange) {
  return {
    ...pick(change, [
      'id',
      'revision',
      'appName',
      'appPath',
      'previousSigner',
      'previousAcceptedAt',
      'previousAcceptedByUser',
      'foundSigner',
      'sha256',
      'certain',
      'firstSeen',
      'lastSeen',
      'allowRulesHere',
      'allowRulesOfOthers',
      'canBlock',
      'neverBlock',
    ] as const),
    // One this proto does not know is `unknown`, which nothing can be decided on.
    state: STATE_NAMES[change.state] ?? 'unknown',
    previousStatus: signatureStatusName(change.previousStatus),
    foundStatus: signatureStatusName(change.foundStatus),
    // Of one this proto does not know, only that there is a block is known.
    block: BLOCK_NAMES[change.block] ?? 'unknown',
  };
}
