import clsx from 'clsx';
import { memo } from 'react';
import Shimmer from '#lib/components/ui/Shimmer.tsx';
import styles from './RecordsPanelSkeleton.module.css';

interface Props {
  variant: 'sidebar' | 'grid';
  rows?: number;
}

/** One placeholder per column of `.grid-row`. */
const GRID_CELLS = Array.from({ length: 11 }, (_, index) => index);

export const RecordsPanelSkeleton = memo(function RecordsPanelSkeleton({
  variant,
  rows = variant === 'sidebar' ? 8 : 10,
}: Props) {
  const indexes = Array.from({ length: rows }, (_, index) => index);
  if (variant === 'sidebar') {
    return (
      <div className={styles.skeletonList} aria-hidden="true">
        {indexes.map((index) => (
          <div key={index} className={clsx(styles.skeletonRow, styles.sidebarRow)}>
            <Shimmer className={styles.avatar} />
            <Shimmer className={clsx(styles.line, styles.name)} />
            <Shimmer className={clsx(styles.line, styles.count)} />
          </div>
        ))}
      </div>
    );
  }
  return (
    <div className={styles.skeletonList} aria-hidden="true">
      {indexes.map((index) => (
        <div key={index} className={clsx(styles.skeletonRow, styles.gridRow)}>
          {GRID_CELLS.map((cell) => (
            <Shimmer key={cell} className={styles.cell} />
          ))}
        </div>
      ))}
    </div>
  );
});

export default RecordsPanelSkeleton;
