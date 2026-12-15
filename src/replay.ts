import { fail } from './errors.js';
import type { ReplayState } from './types.js';

export const MAX_REPLAY_ENTRIES = 10_000;

export function createReplayState(): ReplayState {
  return { seen: {} };
}

/** Drop entries whose retention time has passed. Returns a new state. */
export function pruneReplayState(state: ReplayState, now: number): ReplayState {
  const seen: Record<string, number> = {};
  for (const [k, until] of Object.entries(state.seen)) if (until >= now) seen[k] = until;
  return { seen };
}

/**
 * Record `key` as used until `retainUntil`. Throws REPLAY if already present.
 * Pure: returns a new state, never mutates the input.
 */
export function recordOnce(state: ReplayState, key: string, retainUntil: number, now: number): ReplayState {
  const pruned = pruneReplayState(state, now);
  if (Object.prototype.hasOwnProperty.call(pruned.seen, key)) fail('REPLAY', 'already seen');
  if (Object.keys(pruned.seen).length >= MAX_REPLAY_ENTRIES) fail('REPLAY', 'replay ledger full; refusing rather than forgetting');
  return { seen: { ...pruned.seen, [key]: retainUntil } };
}
