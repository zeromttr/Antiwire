import type { SignerChange } from '../daemon/messages';
import { signatureStatusName } from './application-history';
import { pick } from './pick';

const STATE_NAMES: Record<string, string> = {
  SIGNER_CHANGE_STATE_OPEN: 'open',
  SIGNER_CHANGE_STATE_ACCEPTED: 'accepted',
  SIGNER_CHANGE_STATE_ACKNOWLEDGED: 'acknowledged',
};

/** The daemon's name for each decision the renderer may ask for. */
export const DECISIONS = {
  trust_signer: 'SIGNER_DECISION_TRUST_SIGNER',
  accept_unsigned: 'SIGNER_DECISION_ACCEPT_UNSIGNED',
  acknowledge: 'SIGNER_DECISION_ACKNOWLEDGE',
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
    ] as const),
    // One this proto does not know is `unknown`, which nothing can be decided on.
    state: STATE_NAMES[change.state] ?? 'unknown',
    previousStatus: signatureStatusName(change.previousStatus),
    foundStatus: signatureStatusName(change.foundStatus),
  };
}
