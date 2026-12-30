import { connectionOrigin, type Script } from '#lib/models/origins.ts';
import { displayText } from '#lib/utils/index.ts';
import styles from './ConnectionOrigin.module.css';

interface Props {
  application: string;
  /** What the application was running, when that is known. */
  script: Script | undefined;
}

/** Who a connection is from, on one line. Its parent sets the type of the name and clips it. */
export function ConnectionOrigin({ application, script }: Props) {
  const { name, via } = connectionOrigin(application, script);
  return (
    <>
      {displayText(name)}
      {via && <span className={styles.via}>{displayText(via)}</span>}
    </>
  );
}

export default ConnectionOrigin;
