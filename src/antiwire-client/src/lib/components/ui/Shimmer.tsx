import clsx from 'clsx';
import styles from './Shimmer.module.css';

/**
 * A placeholder that shimmers where content is still loading. `className` gives it its size
 * and shape. Hide the placeholder group from assistive technology (`aria-hidden`).
 */
export default function Shimmer({ className }: { className?: string }) {
  return <span className={clsx(styles.shimmer, className)}></span>;
}
