import clsx from 'clsx';
import { memo } from 'react';
import Shimmer from '#lib/components/ui/Shimmer.tsx';
import styles from './RecordsPanelSkeleton.module.css';

interface Props {
  variant: 'sidebar' | 'grid';
  rows?: number;
}

const GRID_CELLS = [
  'app',
  'host',
  'sip',
  'ip',
  'port',
  'proto',
  'state',
  'up',
  'down',
  'seen',
  'geo',
];

export const RecordsPanelSkeleton = memo(function RecordsPanelSkeleton({
  variant,
  rows = variant === 'sidebar' ? 8 : 10,
}: Props) {
  const indexes = Array.from({ length: rows }, (_, index) => index);
  if (variant === 'sidebar') {
    return (
      <div className={clsx(styles.skeletonList, styles.sidebar)} aria-hidden="true">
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
    <div className={clsx(styles.skeletonList, styles.grid)} aria-hidden="true">
      {indexes.map((index) => (
        <div key={index} className={clsx(styles.skeletonRow, styles.gridRow)}>
          {GRID_CELLS.map((cell) => (
            <Shimmer key={cell} className={clsx(styles.cell, styles[cell])} />
          ))}
        </div>
      ))}
    </div>
  );
});

export default RecordsPanelSkeleton;
