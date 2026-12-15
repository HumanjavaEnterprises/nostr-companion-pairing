import { describe, expect, it } from 'vitest';
import {
  DEFAULT_RECOVERY_DELAYS,
  acceptNewPairing,
  authoriseRecovery,
  createEpochAnchor,
  generateSecretKey,
  openEpochAnchor,
} from '../src/index.js';
import { T0, expectCode, newActors, pair } from './helpers.js';

const RECOVERY_DELAY = DEFAULT_RECOVERY_DELAYS.identityOnly;

describe('checker: identity-key-only takeover', () => {
  it('a forged anchor cannot override a verified local pairing', () => {
    const a = newActors();
    const p0 = pair(a);
    // Attacker holds only the identity key: mints its own approver and an epoch 1 record chained from p0.
    const evil = pair({ ...a, approver: generateSecretKey() }, p0.record, T0 + 20);
    const anchor = openEpochAnchor(createEpochAnchor({ paired: evil, status: 'active', identitySecretKey: a.identity, now: T0 + 60 }), a.identity);
    expectCode(() => acceptNewPairing(p0, evil, undefined, T0 + 61, { anchor }), 'UNAUTHORISED_TRANSITION');
  });

  it('a forged revoked anchor cannot drop a verified local pairing', () => {
    const a = newActors();
    const p0 = pair(a);
    const evil1 = pair({ ...a, approver: generateSecretKey() }, p0.record, T0 + 20);
    const anchor = openEpochAnchor(createEpochAnchor({ paired: evil1, status: 'revoked', identitySecretKey: a.identity, now: T0 + 60 }), a.identity);
    const evil2 = pair({ ...a, approver: generateSecretKey() }, evil1.record, T0 + 30);
    expectCode(() => acceptNewPairing(p0, evil2, undefined, T0 + 61, { anchor }), 'UNAUTHORISED_TRANSITION');
  });

  it('a backdated recover cannot skip the delay', () => {
    const a = newActors();
    const p0 = pair(a);
    const newPhone = generateSecretKey();
    const next = pair({ ...a, approver: newPhone }, p0.record, T0 + 50);
    const backdated = T0 + 100;
    const rec = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'identity', now: backdated });
    // First seen by the extension only now, long after its claimed createdAt.
    const seen = backdated + RECOVERY_DELAY;
    expectCode(() => acceptNewPairing(p0, next, rec, seen + 1, { recoverySeenAt: seen }), 'NOT_YET_VALID');
    expectCode(() => acceptNewPairing(p0, next, rec, seen + 1), 'MALFORMED');
    // Delay is counted from when it was first seen.
    expect(acceptNewPairing(p0, next, rec, seen + RECOVERY_DELAY, { recoverySeenAt: seen })).toBe(next);
  });
});
