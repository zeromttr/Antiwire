import type { ReactNode } from 'react';
import styles from './AppearanceField.module.css';

interface Props {
  label: string;
  description: string;
  children: ReactNode;
}

/** One Settings > General appearance choice: a bold label, a description, and its control. */
export function AppearanceField({ label, description, children }: Props) {
  return (
    <div className={styles.field}>
      <div>
        <div className={styles.label}>{label}</div>
        <div className={styles.desc}>{description}</div>
      </div>
      {children}
    </div>
  );
}

export default AppearanceField;
