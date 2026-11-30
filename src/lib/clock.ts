/**
 * The decision-time clock for consent and break-glass.
 *
 * Consent windows and break-glass lifetimes are evaluated against `now()` at
 * the moment of each access decision. Nothing expires a grant in the
 * background, so the only thing a test needs to control to probe the exact
 * expiry boundary is this function.
 *
 * Only consent / break-glass code reads it. Every pre-existing time check
 * (care-relationship `endedAt`, sessions, audit timestamps) still uses the
 * real clock, so injecting a clock cannot change their behaviour.
 *
 * `setClock` refuses to run in production: a frozen clock there would keep
 * an expired grant alive.
 */

type ClockSource = () => Date;

const systemClock: ClockSource = () => new Date();

let source: ClockSource = systemClock;

export function now(): Date {
  return new Date(source().getTime());
}

/** Tests only. Returns a function that restores the previous clock. */
export function setClock(next: ClockSource | Date): () => void {
  if (process.env.NODE_ENV === "production") {
    throw new Error("The clock cannot be replaced in production.");
  }
  const previous = source;
  source = next instanceof Date ? () => next : next;
  return () => {
    source = previous;
  };
}

export function resetClock(): void {
  source = systemClock;
}
