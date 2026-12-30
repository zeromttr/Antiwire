import clsx from 'clsx';
import { useId } from 'react';
import SignatureLabel from '#lib/components/ui/SignatureLabel.tsx';
import { m } from '#lib/i18n/messages.ts';
import { processChain, scriptName } from '#lib/models/scripts.ts';
import type { ConnectionLog } from '#lib/types/index.ts';
import { displayText } from '#lib/utils/index.ts';
import styles from './RecordScript.module.css';

interface Props {
  record: ConnectionLog;
}

/** The script behind a record, and the processes that led to it with who signed each. */
export function RecordScript({ record }: Props) {
  const titleId = useId();
  const chainId = useId();
  const run = record.scriptRun;
  if (!run) return null;
  const { script } = run;
  return (
    <section className={styles.script} aria-labelledby={titleId}>
      <h3 id={titleId}>{m.script_title()}</h3>
      <div className={styles.entry}>
        <span className={clsx('mono', styles.name)}>{displayText(scriptName(script))}</span>
        {script.path && (
          <span className={clsx('mono', styles.path)}>{displayText(script.path)}</span>
        )}
        {run.scriptSignatureStatus !== 'unknown' && (
          <SignatureLabel status={run.scriptSignatureStatus} signer={run.scriptSigner} />
        )}
      </div>

      <h4 id={chainId}>{m.script_chain()}</h4>
      <ol className={styles.chain} aria-labelledby={chainId}>
        {processChain(run, record.applicationName, record.applicationPath).map((process, index) => (
          <li key={index} className={styles.entry}>
            <span className={styles.process}>
              <span className={clsx('mono', styles.name)}>{displayText(process.name)}</span>
              {process.script && (
                <span className={styles.running}>
                  {m.script_running({ script: displayText(process.script) })}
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
        ))}
      </ol>
      <p className={styles.note}>{m.script_note()}</p>
    </section>
  );
}

export default RecordScript;
