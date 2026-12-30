import clsx from 'clsx';
import { useId } from 'react';
import SignatureLabel from '#lib/components/ui/SignatureLabel.tsx';
import { m } from '#lib/i18n/messages.ts';
import { processChain, scriptName, type Origin } from '#lib/models/origins.ts';
import type { ConnectionLog } from '#lib/types/index.ts';
import { displayText } from '#lib/utils/index.ts';
import styles from './RecordOrigin.module.css';

interface Props {
  record: ConnectionLog;
}

/** The script behind a record, if any, and the processes that led to it with who signed each. */
export function RecordOrigin({ record }: Props) {
  const chainId = useId();
  const { origin } = record;
  if (!origin) return null;
  return (
    <>
      <RecordScript origin={origin} />
      <section className={styles.section} aria-labelledby={chainId}>
        <h3 id={chainId}>{m.process_chain_title()}</h3>
        <ol className={styles.chain}>
          {processChain(origin, record.applicationName, record.applicationPath).map(
            (process, index) => (
              <li key={index} className={styles.entry}>
                <span className={styles.process}>
                  <span className={clsx('mono', styles.name)}>{displayText(process.name)}</span>
                  {process.script && (
                    <span className={styles.running}>
                      {m.process_chain_running({ script: displayText(process.script) })}
                    </span>
                  )}
                </span>
                {process.path && (
                  <span className={clsx('mono', styles.path)}>{displayText(process.path)}</span>
                )}
                {process.signatureStatus !== 'unknown' && (
                  <SignatureLabel status={process.signatureStatus} signer={process.signer} />
                )}
              </li>
            ),
          )}
        </ol>
        <p className={styles.note}>{m.process_chain_note()}</p>
      </section>
    </>
  );
}

function RecordScript({ origin }: { origin: Origin }) {
  const titleId = useId();
  const { script } = origin;
  if (!script) return null;
  return (
    <section className={styles.section} aria-labelledby={titleId}>
      <h3 id={titleId}>{m.script_title()}</h3>
      <div className={styles.entry}>
        <span className={clsx('mono', styles.name)}>{displayText(scriptName(script))}</span>
        {script.path && (
          <span className={clsx('mono', styles.path)}>{displayText(script.path)}</span>
        )}
        {origin.scriptSignatureStatus !== 'unknown' && (
          <SignatureLabel status={origin.scriptSignatureStatus} signer={origin.scriptSigner} />
        )}
      </div>
      <p className={styles.note}>{m.script_note()}</p>
    </section>
  );
}

export default RecordOrigin;
