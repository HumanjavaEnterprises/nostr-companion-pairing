/**
 * Non-throwing wrappers, for callers who prefer the `{ ok, ... }` result shape.
 * The throwing functions remain the primary API: callers branch on many typed
 * codes, which a bare reason string cannot carry without string matching.
 */
import { acceptPairResponse, acceptNewPairing, authoriseRecovery, openEpochAnchor, verifyPairedState, verifyTransition } from './pairing.js';
import { parseRecoveryCode } from './recovery.js';
import { openApprovalRequest, verifyApprovalResponse } from './approval.js';
import { PairingError, type PairingErrorCode } from './errors.js';

export type PairingResult<T> = { ok: true; value: T } | { ok: false; code: PairingErrorCode; reason: string };

/** Run `fn`, mapping a PairingError to `{ ok: false, code, reason }`. Never throws. */
export function toResult<T>(fn: () => T): PairingResult<T> {
  try {
    return { ok: true, value: fn() };
  } catch (e) {
    if (e instanceof PairingError) return { ok: false, code: e.code, reason: e.message };
    return { ok: false, code: 'MALFORMED', reason: e instanceof Error ? e.message : String(e) };
  }
}

function wrap<A extends unknown[], T>(f: (...args: A) => T): (...args: A) => PairingResult<T> {
  return (...args: A) => toResult(() => f(...args));
}

export const tryAcceptPairResponse = wrap(acceptPairResponse);
export const tryVerifyPairedState = wrap(verifyPairedState);
export const tryVerifyTransition = wrap(verifyTransition);
export const tryAcceptNewPairing = wrap(acceptNewPairing);
export const tryOpenEpochAnchor = wrap(openEpochAnchor);
export const tryOpenApprovalRequest = wrap(openApprovalRequest);
export const tryVerifyApprovalResponse = wrap(verifyApprovalResponse);
export const tryParseRecoveryCode = wrap(parseRecoveryCode);
export const tryAuthoriseRecovery = wrap(authoriseRecovery);
