import type { Transition, Variants } from "framer-motion";

/**
 * Shared motion vocabulary.
 *
 * Two rules keep this from becoming decoration: motion only ever signals a
 * state change the user caused, and every duration stays under ~400ms so the
 * interface never makes anyone wait on an animation.
 */

/** Default easing: a gentle deceleration, no overshoot. */
export const EASE_OUT: Transition = {
  duration: 0.28,
  ease: [0.16, 1, 0.3, 1],
};

/** For verdicts — a little spring, so the result feels decisive. */
export const SPRING: Transition = {
  type: "spring",
  stiffness: 420,
  damping: 32,
  mass: 0.8,
};

export const fadeUp: Variants = {
  hidden: { opacity: 0, y: 8 },
  visible: { opacity: 1, y: 0, transition: EASE_OUT },
  exit: { opacity: 0, y: -6, transition: { duration: 0.16 } },
};

export const fade: Variants = {
  hidden: { opacity: 0 },
  visible: { opacity: 1, transition: EASE_OUT },
  exit: { opacity: 0, transition: { duration: 0.14 } },
};

/** Staggers children into view; pair with `fadeUp` on each child. */
export const stagger = (delayChildren = 0): Variants => ({
  hidden: {},
  visible: {
    transition: { staggerChildren: 0.05, delayChildren },
  },
});

/** A step sliding in from the given direction, for the login wizard. */
export const slideStep = (direction: 1 | -1): Variants => ({
  hidden: { opacity: 0, x: 24 * direction },
  visible: { opacity: 1, x: 0, transition: EASE_OUT },
  exit: {
    opacity: 0,
    x: -24 * direction,
    transition: { duration: 0.18 },
  },
});
