import clsx from 'clsx';
import { useEffect, useId, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { api } from '#lib/api/daemon.ts';
import AppAvatar from '#lib/components/ui/AppAvatar.tsx';
import Button from '#lib/components/ui/Button.tsx';
import EmptyState from '#lib/components/ui/EmptyState.tsx';
import Spinner from '#lib/components/ui/Spinner.tsx';
import Status from '#lib/components/ui/Status.tsx';
import type { StatusTone } from '#lib/components/ui/status-tone.ts';
import { m } from '#lib/i18n/messages.ts';
import type {
  ApplicationHistory,
  ApplicationSignature,
  SignatureStatus,
} from '#lib/models/application-history.ts';
import { displayText, formatDateTime, formatErrorMessage } from '#lib/utils/index.ts';
import styles from './ApplicationHistoryPage.module.css';

type Load =
  | { state: 'loading' }
  | { state: 'error'; message: string }
  | { state: 'done'; history: ApplicationHistory };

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

function Seen({ label, at }: { label: string; at: number }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{formatDateTime(at) || m.common_em_dash()}</dd>
    </div>
  );
}

function Section({ title, note, children }: { title: string; note?: string; children: ReactNode }) {
  const titleId = useId();
  return (
    <section className={styles.section} aria-labelledby={titleId}>
      <h2 id={titleId}>{title}</h2>
      {note && <p className={styles.note}>{note}</p>}
      {children}
    </section>
  );
}

/** One row of a list: a program's path, what is known of it, and when. */
function Row({ path, head, side }: { path: string; head?: ReactNode; side: ReactNode }) {
  return (
    <li className={styles.row}>
      <div className={styles.what}>
        {head}
        <span className={clsx('mono', styles.path)}>{displayText(path)}</span>
      </div>
      {side}
    </li>
  );
}

function Period({ firstSeen, lastSeen }: { firstSeen: number; lastSeen: number }) {
  return (
    <dl className={styles.times}>
      <Seen label={m.records_detail_field_first_seen()} at={firstSeen} />
      <Seen label={m.records_detail_field_last_seen()} at={lastSeen} />
    </dl>
  );
}

function SignatureHead({ signature }: { signature: ApplicationSignature }) {
  const { status, signer } = signature;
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

function Signatures({ history }: { history: ApplicationHistory }) {
  if (!history.signatures.length) {
    // Never "not signed": nothing on record means that nothing could be checked.
    return (
      <p className={styles.note}>
        {history.signaturesSupported
          ? m.app_history_signatures_unchecked()
          : m.app_history_signatures_unsupported()}
      </p>
    );
  }
  return (
    <ul className={styles.rows}>
      {history.signatures.map((signature, index) => (
        <Row
          key={index}
          path={signature.appPath}
          head={<SignatureHead signature={signature} />}
          side={<Period firstSeen={signature.firstSeen} lastSeen={signature.lastSeen} />}
        />
      ))}
    </ul>
  );
}

function History({
  history,
  onselect,
}: {
  history: ApplicationHistory;
  onselect: (applicationId: number) => void;
}) {
  return (
    <>
      <header className={styles.head}>
        <AppAvatar name={history.applicationName} path={history.applicationPath} size={36} />
        <div className={styles.what}>
          <h1>{displayText(history.applicationName)}</h1>
          <span className={clsx('mono', styles.path)}>{displayText(history.applicationPath)}</span>
        </div>
        <dl className={styles.times}>
          <Seen label={m.records_detail_field_first_seen()} at={history.firstSeen} />
        </dl>
      </header>

      <Section title={m.app_history_signatures()}>
        <Signatures history={history} />
      </Section>

      <Section title={m.app_history_locations()}>
        {history.locations.length ? (
          <ul className={styles.rows}>
            {history.locations.map((location, index) => (
              <Row
                key={index}
                path={location.appPath}
                side={<Period firstSeen={location.firstSeen} lastSeen={location.lastSeen} />}
              />
            ))}
          </ul>
        ) : (
          <p className={styles.note}>{m.app_history_locations_empty()}</p>
        )}
      </Section>

      {history.sameName.length > 0 && (
        <Section title={m.app_history_same_name()} note={m.app_history_same_name_hint()}>
          <ul className={styles.rows}>
            {history.sameName.map((app) => (
              <Row
                key={app.appId}
                path={app.appPath}
                side={
                  <>
                    <dl className={styles.times}>
                      <Seen label={m.records_detail_field_first_seen()} at={app.firstSeen} />
                    </dl>
                    <Button size="sm" onClick={() => onselect(app.appId)}>
                      {m.app_history_show()}
                    </Button>
                  </>
                }
              />
            ))}
          </ul>
        </Section>
      )}
    </>
  );
}

function ApplicationHistoryView({
  applicationId,
  onselect,
}: {
  applicationId: number;
  onselect: (applicationId: number) => void;
}) {
  const [load, setLoad] = useState<Load>({ state: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let wanted = true;
    api.getApplicationHistory(applicationId).then(
      (history) => {
        if (wanted) setLoad({ state: 'done', history });
      },
      (error: unknown) => {
        if (wanted) setLoad({ state: 'error', message: formatErrorMessage(error) });
      },
    );
    return () => {
      wanted = false;
    };
  }, [applicationId, attempt]);

  function retry() {
    setLoad({ state: 'loading' });
    setAttempt((count) => count + 1);
  }

  if (load.state === 'loading') {
    return (
      <EmptyState className={styles.fill}>
        <Spinner size={18} label={m.app_history_loading()} />
      </EmptyState>
    );
  }
  if (load.state === 'error') {
    return (
      <EmptyState className={styles.fill} text={m.app_history_failed()} detail={load.message}>
        <Button className={styles.retry} size="sm" onClick={retry}>
          {m.error_retry()}
        </Button>
      </EmptyState>
    );
  }
  return <History history={load.history} onselect={onselect} />;
}

/**
 * The application history window: where an application has run from and what signatures its
 * programs carried. Paths and signer names come from files on disk, so they are only ever text.
 */
export default function ApplicationHistoryPage() {
  const [params, setParams] = useSearchParams();
  const applicationId = Number(params.get('app'));

  return (
    <div className={styles.page} data-testid="page-application-history" data-page-motion="history">
      <ApplicationHistoryView
        key={applicationId}
        applicationId={applicationId}
        onselect={(id) => setParams({ app: String(id) })}
      />
    </div>
  );
}
