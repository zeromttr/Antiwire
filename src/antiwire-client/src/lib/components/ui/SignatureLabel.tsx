import { Status } from '#lib/components/ui/Status.tsx';
import type { StatusTone } from '#lib/components/ui/status-tone.ts';
import { m } from '#lib/i18n/messages.ts';
import type { SignatureStatus } from '#lib/models/application-history.ts';
import { displayText } from '#lib/utils/index.ts';
import styles from './SignatureLabel.module.css';

const STATUS_TONES: Record<SignatureStatus, StatusTone> = {
  verified: 'ok',
  expired: 'warn',
  unsigned: 'idle',
  ad_hoc: 'idle',
  invalid: 'bad',
  untrusted: 'warn',
  distrusted: 'bad',
  unknown: 'idle',
};

function statusLabel(status: SignatureStatus): string {
  switch (status) {
    case 'verified':
      return m.app_history_status_verified();
    case 'expired':
      return m.app_history_status_expired();
    case 'unsigned':
      return m.app_history_status_unsigned();
    case 'ad_hoc':
      return m.app_history_status_ad_hoc();
    case 'invalid':
      return m.app_history_status_invalid();
    case 'untrusted':
      return m.app_history_status_untrusted();
    case 'distrusted':
      return m.app_history_status_distrusted();
    case 'unknown':
      return m.app_history_status_unknown();
  }
}

interface Props {
  status: SignatureStatus;
  /** Empty when the signature names nobody, or in a way the daemon cannot read. */
  signer: string;
}

/** What a check said about a program's signature, and whom it names. */
export function SignatureLabel({ status, signer }: Props) {
  // Only these two vouch for a signer, so only they can lack the name of one.
  const named = status === 'verified' || status === 'expired';
  return (
    <span className={styles.signature}>
      <Status tone={STATUS_TONES[status]}>{statusLabel(status)}</Status>
      {signer ? (
        <span className={styles.signer}>{displayText(signer)}</span>
      ) : (
        named && <span className={styles.note}>{m.app_history_signer_unreadable()}</span>
      )}
    </span>
  );
}

export default SignatureLabel;
