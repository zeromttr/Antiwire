/**
 * Says whether the answer to a request is still wanted.
 *
 * A request takes a check when it starts and asks it when the answer arrives. The check
 * is true until the epoch ends, which is when a newer request begins or when whatever the
 * answer was for went away.
 */
export class Epoch {
  #count = 0;

  /** Ends the epoch: every check taken so far answers false from now on. */
  end(): void {
    this.#count += 1;
  }

  /** A check for a request that belongs to the epoch under way. */
  current(): () => boolean {
    const count = this.#count;
    return () => count === this.#count;
  }

  /** Starts a request that replaces the ones before it, and returns its check. */
  begin(): () => boolean {
    this.end();
    return this.current();
  }
}
