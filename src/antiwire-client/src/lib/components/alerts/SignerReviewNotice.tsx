import { Button } from '#lib/components/ui/Button.tsx';
import { m } from '#lib/i18n/messages.ts';
import { isBlocked } from '#lib/models/signer-changes.ts';
import { navigate } from '#lib/navigation.ts';
import { useSelector } from '#lib/state/reactive.ts';
import { signerChanges } from '#lib/stores/signer-changes.ts';
import styles from './SignerReviewNotice.module.css';

/** Leads to the review of changed signers while there is something to decide on or to unblock. */
export function SignerReviewNotice({ onlyBlocked = false }: { onlyBlocked?: boolean }) {
  const changes = useSelector(signerChanges, (store) => store.changes);
  const undecided = onlyBlocked ? 0 : changes.filter((change) => change.state === 'open').length;
  const blocked = changes.filter(isBlocked).length;
  if (undecided + blocked === 0) return null;

  return (
    <div className={styles.notice} role="status">
      <span>
        {undecided > 0
          ? m.signer_review_notice({ count: undecided })
          : m.signer_review_blocked_notice({ count: blocked })}
      </span>
      <Button
        size="sm"
        onClick={() => {
          // The review is shown there.
          navigate('/alerts');
          signerChanges.setReviewing(true);
        }}
      >
        {m.signer_review_open()}
      </Button>
    </div>
  );
}

export default SignerReviewNotice;
