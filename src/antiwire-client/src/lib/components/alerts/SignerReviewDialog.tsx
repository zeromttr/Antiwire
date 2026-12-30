import clsx from 'clsx';
import { FileKey } from 'lucide-react';
import { useState } from 'react';
import { AppAvatar } from '#lib/components/ui/AppAvatar.tsx';
import { Button } from '#lib/components/ui/Button.tsx';
import { Checkbox } from '#lib/components/ui/Checkbox.tsx';
import { DialogModal } from '#lib/components/ui/DialogModal.tsx';
import { EmptyState } from '#lib/components/ui/EmptyState.tsx';
import { SignatureLabel } from '#lib/components/ui/SignatureLabel.tsx';
import { Spinner } from '#lib/components/ui/Spinner.tsx';
import { m } from '#lib/i18n/messages.ts';
import {
  isBlocked,
  signerDecisions,
  type SignerChange,
  type SignerDecision,
} from '#lib/models/signer-changes.ts';
import { useSelector } from '#lib/state/reactive.ts';
import { signerChanges } from '#lib/stores/signer-changes.ts';
import { displayText, formatDateTime, formatErrorMessage } from '#lib/utils/index.ts';
import styles from './SignerReviewDialog.module.css';

const BLOCK_NOTES: Record<SignerChange['block'], (() => string) | undefined> = {
  none: undefined,
  installed: () => m.signer_review_blocked(),
  failed: () => m.signer_review_block_failed(),
  inactive: () => m.signer_review_block_inactive(),
  unknown: undefined,
};

const STATE_NOTES: Record<SignerChange['state'], (() => string) | undefined> = {
  open: undefined,
  accepted: () => m.signer_review_state_accepted(),
  acknowledged: () => m.signer_review_state_acknowledged(),
  past: () => m.signer_review_state_past(),
  unknown: undefined,
};

/** Who was expected, and who says so. */
function Expected({ change }: { change: SignerChange }) {
  if (change.previousStatus === 'unknown') {
    return <span className={styles.note}>{m.signer_review_expected_nothing()}</span>;
  }
  const date = formatDateTime(change.previousAcceptedAt);
  return (
    <>
      <SignatureLabel status={change.previousStatus} signer={change.previousSigner} />
      {date && (
        <span className={styles.note}>
          {change.previousAcceptedByUser
            ? m.signer_review_expected_by_user({ date })
            : m.signer_review_expected_first_seen({ date })}
        </span>
      )}
    </>
  );
}

interface CardProps {
  change: SignerChange;
  /** A decision is being carried out, on this change or on another. */
  busy: boolean;
  ondecide: (change: SignerChange, decision: SignerDecision, giveAllowRules: boolean) => void;
}

function ChangeCard({ change, busy, ondecide }: CardProps) {
  const [giveAllowRules, setGiveAllowRules] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const offered = signerDecisions(change);
  const canTrust = offered.includes('trust_signer');
  const blocked = isBlocked(change);
  const blockNote = BLOCK_NOTES[change.block]?.();
  const stateNote = STATE_NOTES[change.state]?.();

  return (
    <li className={styles.card}>
      <header className={styles.head}>
        <AppAvatar name={change.appName} path={change.appPath} size={32} />
        <div className={styles.what}>
          <h3>{displayText(change.appName)}</h3>
          <span className={clsx('mono', styles.path)}>{displayText(change.appPath)}</span>
        </div>
        {stateNote && <span className={styles.note}>{stateNote}</span>}
      </header>

      <dl className={styles.signers}>
        <div>
          <dt>{m.signer_review_expected()}</dt>
          <dd>
            <Expected change={change} />
          </dd>
        </div>
        <div>
          <dt>{m.signer_review_found()}</dt>
          <dd>
            <SignatureLabel status={change.foundStatus} signer={change.foundSigner} />
            <span className={styles.note}>{formatDateTime(change.firstSeen)}</span>
          </dd>
        </div>
      </dl>

      {canTrust && !change.certain && <p className={styles.note}>{m.signer_review_doubtful()}</p>}
      {blockNote && <p className={styles.blocked}>{blockNote}</p>}
      {/* While the program is blocked they have no effect. */}
      {!blocked && change.allowRulesHere > 0 && (
        <p className={styles.note}>
          {m.signer_review_rules_here({ count: change.allowRulesHere })}
        </p>
      )}
      {canTrust && change.allowRulesOfOthers > 0 && (
        <label className={styles.option}>
          <Checkbox
            checked={giveAllowRules}
            disabled={busy}
            ariaLabel={m.signer_review_give_rules({ count: change.allowRulesOfOthers })}
            onCheckedChange={setGiveAllowRules}
          />
          <span>{m.signer_review_give_rules({ count: change.allowRulesOfOthers })}</span>
        </label>
      )}
      {change.canBlock && (
        <label className={styles.option}>
          <Checkbox
            checked={change.neverBlock}
            disabled={busy}
            ariaLabel={m.signer_review_never_block()}
            onCheckedChange={(never) =>
              ondecide(change, never ? 'never_block' : 'may_block', false)
            }
          />
          <span>{m.signer_review_never_block()}</span>
        </label>
      )}

      {confirming ? (
        <div className={styles.confirm} role="alert">
          <p>{m.signer_review_accept_unsigned_warning()}</p>
          <div className={styles.actions}>
            <Button
              variant="destructive"
              size="sm"
              disabled={busy}
              onClick={() => ondecide(change, 'accept_unsigned', false)}
            >
              {m.signer_review_accept_unsigned_confirm()}
            </Button>
            <Button size="sm" disabled={busy} onClick={() => setConfirming(false)}>
              {m.common_cancel()}
            </Button>
          </div>
        </div>
      ) : (
        offered.length > 0 && (
          <div className={styles.actions}>
            {canTrust && (
              <Button
                size="sm"
                disabled={busy}
                onClick={() => ondecide(change, 'trust_signer', giveAllowRules)}
              >
                {blocked ? m.signer_review_trust_unblock() : m.signer_review_trust()}
              </Button>
            )}
            {offered.includes('accept_unsigned') && (
              <Button size="sm" disabled={busy} onClick={() => setConfirming(true)}>
                {m.signer_review_accept_unsigned()}
              </Button>
            )}
            {offered.includes('block') && (
              <Button size="sm" disabled={busy} onClick={() => ondecide(change, 'block', false)}>
                {blocked ? m.signer_review_keep_blocked() : m.signer_review_block()}
              </Button>
            )}
            {offered.includes('remove_block') && (
              <Button
                size="sm"
                disabled={busy}
                onClick={() => ondecide(change, 'remove_block', false)}
              >
                {m.signer_review_remove_block()}
              </Button>
            )}
            {offered.includes('acknowledge') && (
              <Button
                variant="ghost"
                size="sm"
                disabled={busy}
                onClick={() => ondecide(change, 'acknowledge', false)}
              >
                {blocked ? m.signer_review_acknowledge_unblock() : m.signer_review_acknowledge()}
              </Button>
            )}
          </div>
        )
      )}
    </li>
  );
}

/**
 * The programs that are not signed by whoever had signed their application, and what to do about
 * each. Names and paths come from files on disk, so they are only ever text.
 */
export function SignerReviewDialog() {
  const open = useSelector(signerChanges, (store) => store.reviewing);
  const changes = useSelector(signerChanges, (store) => store.changes);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const undecided = changes.filter((change) => change.state === 'open');
  const decided = changes.filter((change) => change.state !== 'open');
  const blocks = changes.filter(isBlocked).length;

  async function carryOut(work: () => Promise<void>) {
    setBusy(true);
    setProblem('');
    try {
      await work();
    } catch (error) {
      setProblem(formatErrorMessage(error));
    } finally {
      setBusy(false);
    }
  }

  const cards = (list: SignerChange[]) => (
    <ul className={styles.cards}>
      {list.map((change) => (
        <ChangeCard
          key={`${change.id}.${change.revision}`}
          change={change}
          busy={busy}
          ondecide={(...decision) => void carryOut(() => signerChanges.decide(...decision))}
        />
      ))}
    </ul>
  );

  return (
    <DialogModal
      open={open}
      onOpenChange={signerChanges.setReviewing}
      onClose={() => setProblem('')}
      title={m.signer_review_title()}
      icon={FileKey}
      iconVariant="warn"
      describedBy="signer-review-desc"
      maxWidth="640px"
      submitting={busy}
    >
      <div className={styles.body}>
        <div id="signer-review-desc" className={styles.intro}>
          <p>{m.signer_review_intro()}</p>
          <p>{m.signer_review_choices()}</p>
        </div>
        {problem && (
          <p className={styles.problem} role="alert">
            {m.signer_review_failed({ reason: problem })}
          </p>
        )}
        {busy && (
          <p className={styles.checking} role="status">
            <Spinner size={14} />
            {m.signer_review_checking()}
          </p>
        )}
        {blocks > 1 && (
          <div className={styles.actions}>
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void carryOut(signerChanges.removeBlocks)}
            >
              {m.signer_review_remove_blocks({ count: blocks })}
            </Button>
          </div>
        )}
        {undecided.length > 0 ? (
          cards(undecided)
        ) : (
          <EmptyState text={m.signer_review_empty()} compact />
        )}
        {decided.length > 0 && (
          <section className={styles.decided}>
            <h3>{m.signer_review_decided()}</h3>
            {cards(decided)}
          </section>
        )}
      </div>
    </DialogModal>
  );
}

export default SignerReviewDialog;
