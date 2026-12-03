/**
 * A pause for long synchronous work on the UI thread: call it between steps.
 * It returns nothing until `budgetMs` has passed since the work last yielded,
 * then a promise that resolves on a later task, so the window can paint and
 * handle input before the work continues.
 */
export function timeSlicer(budgetMs: number): () => Promise<void> | undefined {
  let sliceStart = performance.now();
  return () => {
    if (performance.now() - sliceStart < budgetMs) return undefined;
    return new Promise((resolve) =>
      setTimeout(() => {
        sliceStart = performance.now();
        resolve();
      }, 0),
    );
  };
}
