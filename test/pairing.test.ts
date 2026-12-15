import { describe, expect, it } from 'vitest';
import {
  acceptNewPairing,
    applyRevocation,
  authoriseTransition,
  canonicalJson,
  computeSas,
  createPairResponse,
  createPairingOffer,
  createPairingRecord,
  encodePairingUri,
  generateSecretKey,
  getPublicKey,
  parsePairingUri,
  signBindingAsApprover,
  signBindingAsIdentity,
  signEvent,
  verifyPairedState,
  verifyTransition,
  KINDS,
  TRANSITION_TTL,
  PROTO_TAG,
} from '../src/index.js';
import { RELAYS, T0, acc, expectCode, newActors, pair } from './helpers.js';

function offerFor(a = newActors(), now = T0) {
  return { a, ...createPairingOffer({ deviceSecretKey: a.device, identityPubkey: getPublicKey(a.identity), relays: RELAYS, now }) };
}

describe('pairing offer URI', () => {
  it('round-trips through the URI', () => {
    const { offer, uri } = offerFor();
    expect(uri.startsWith('nostr+companionpair:')).toBe(true);
    expect(parsePairingUri(uri, T0)).toEqual(offer);
  });

  it('rejects an expired offer', () => {
    const { uri } = offerFor();
    expectCode(() => parsePairingUri(uri, T0 + 301), 'EXPIRED');
  });

  it('rejects malformed URIs', () => {
    const { offer, uri } = offerFor();
    expectCode(() => parsePairingUri('https://evil.example', T0), 'MALFORMED');
    expectCode(() => parsePairingUri(uri.replace('?', ''), T0), 'MALFORMED');
    expectCode(() => parsePairingUri(uri + '&extra=1', T0), 'MALFORMED');
    expectCode(() => parsePairingUri(uri + '&secret=' + offer.secret, T0), 'MALFORMED');
    expectCode(() => parsePairingUri(uri.replace('v=3', 'v=2'), T0), 'WRONG_PROTOCOL');
    expectCode(() => parsePairingUri(uri.replace(offer.secret, offer.secret.slice(2)), T0), 'MALFORMED');
    expectCode(() => parsePairingUri(uri.replace(offer.secret, offer.secret.toUpperCase()), T0), 'MALFORMED');
    expectCode(() => parsePairingUri(encodePairingUri({ ...offer, relays: ['http://x'] }), T0), 'MALFORMED');
    expectCode(() => parsePairingUri(encodePairingUri({ ...offer, expiresAt: T0 + 100000 }), T0), 'MALFORMED');
    expectCode(() => parsePairingUri(encodePairingUri({ ...offer, identityPubkey: offer.devicePubkey }), T0), 'MALFORMED');
  });

  it('rejects an out-of-range TTL', () => {
    const a = newActors();
    expectCode(
      () => createPairingOffer({ deviceSecretKey: a.device, identityPubkey: getPublicKey(a.identity), relays: RELAYS, ttlSeconds: 5 }),
      'MALFORMED',
    );
  });
});

describe('pair response and SAS', () => {
  it('both sides derive the same SAS and pairing id', () => {
    const { a, offer } = offerFor();
    const phone = createPairResponse({ offer, approverSecretKey: a.approver, label: 'Phone', now: T0 + 5 });
    const browser = acc({ offer, deviceSecretKey: a.device, event: phone.event, now: T0 + 6 });
    expect(browser.sas).toMatch(/^[0-9]{6}$/);
    expect(browser.sas).toBe(phone.pending.sas);
    expect(browser.transcriptHash).toBe(phone.pending.transcriptHash);
    expect(browser.approverPubkey).toBe(getPublicKey(a.approver));
  });

  it('MITM who scanned the QR substitutes its own key: SAS differs', () => {
    const { a, offer } = offerFor();
    const real = createPairResponse({ offer, approverSecretKey: a.approver, label: 'Phone', now: T0 + 5 });
    const attacker = createPairResponse({ offer, approverSecretKey: generateSecretKey(), label: 'Phone', now: T0 + 5 });
    const browserSees = acc({ offer, deviceSecretKey: a.device, event: attacker.event, now: T0 + 6 });
    expect(browserSees.sas).not.toBe(real.pending.sas);
    expect(browserSees.approverPubkey).not.toBe(real.pending.approverPubkey);
  });

  it('responder without the one-time secret is rejected', () => {
    const { a, offer } = offerFor();
    const guessed = { ...offer, secret: 'ab'.repeat(32) };
    const r = createPairResponse({ offer: guessed, approverSecretKey: a.approver, label: 'Phone', now: T0 + 5 });
    expectCode(() => acc({ offer, deviceSecretKey: a.device, event: r.event, now: T0 + 6 }), 'SECRET_MISMATCH');
  });

  it('rejects a response for another device', () => {
    const { a, offer } = offerFor();
    const other = offerFor();
    const r = createPairResponse({ offer: other.offer, approverSecretKey: a.approver, label: 'Phone', now: T0 + 5 });
    expectCode(() => acc({ offer, deviceSecretKey: a.device, event: r.event, now: T0 + 6 }), 'WRONG_RECIPIENT');
    expectCode(() => acc({ offer, deviceSecretKey: other.a.device, event: r.event, now: T0 + 6 }), 'WRONG_RECIPIENT');
  });

  it('rejects tampered, wrong-kind and expired responses', () => {
    const { a, offer } = offerFor();
    const r = createPairResponse({ offer, approverSecretKey: a.approver, label: 'Phone', now: T0 + 5 });
    expectCode(() => acc({ offer, deviceSecretKey: a.device, event: { ...r.event, content: r.event.content.slice(0, -4) + 'AAAA' }, now: T0 + 6 }), 'BAD_SIGNATURE');
    const resigned = signEvent({ kind: KINDS.PAIR_RESPONSE, created_at: T0, tags: [[...PROTO_TAG], ['p', offer.devicePubkey]], content: 'AAAA' }, a.approver);
    expectCode(() => acc({ offer, deviceSecretKey: a.device, event: resigned, now: T0 + 6 }), 'DECRYPT_FAILED');
    const wrongKind = signEvent({ ...r.event, kind: 1 }, a.approver);
    expectCode(() => acc({ offer, deviceSecretKey: a.device, event: wrongKind, now: T0 + 6 }), 'WRONG_KIND');
    expectCode(() => acc({ offer, deviceSecretKey: a.device, event: r.event, now: T0 + 1000 }), 'EXPIRED');
    expectCode(() => createPairResponse({ offer, approverSecretKey: a.approver, label: 'Phone', now: T0 + 1000 }), 'EXPIRED');
  });

  it('rejects bad labels and reused keys', () => {
    const { a, offer } = offerFor();
    expectCode(() => createPairResponse({ offer, approverSecretKey: a.approver, label: 'bad‮label' }), 'MALFORMED');
    expectCode(() => createPairResponse({ offer, approverSecretKey: a.approver, label: '' }), 'MALFORMED');
    expectCode(() => createPairResponse({ offer, approverSecretKey: a.identity, label: 'x', now: T0 }), 'MALFORMED');
  });

  it('SAS is stable for a given transcript', () => {
    expect(computeSas('00'.repeat(32))).toBe(computeSas('00'.repeat(32)));
    expect(computeSas('00'.repeat(32))).not.toBe(computeSas('01'.repeat(32)));
  });
});

describe('pairing record and bindings', () => {
  it('requires explicit SAS confirmation', () => {
    const { a, offer } = offerFor();
    const r = createPairResponse({ offer, approverSecretKey: a.approver, label: 'Phone', now: T0 + 5 });
    expectCode(() => createPairingRecord({ pending: r.pending, sasConfirmed: false }), 'SAS_NOT_CONFIRMED');
    expectCode(() => createPairingRecord({ pending: r.pending, sasConfirmed: 'yes' as unknown as boolean }), 'SAS_NOT_CONFIRMED');
  });

  it('a complete pairing verifies', () => {
    const s = pair(newActors());
    expect(verifyPairedState(s)).toBe(s);
    expect(s.record.epoch).toBe(0);
    expect(s.record.prevPairingId).toBeNull();
  });

  it('rejects bindings by the wrong key, for a tampered record, or missing', () => {
    const a = newActors();
    const s = pair(a);
    expectCode(() => signBindingAsIdentity(s.record, a.device), 'WRONG_SENDER');
    expectCode(() => signBindingAsApprover(s.record, a.identity), 'WRONG_SENDER');
    expectCode(() => verifyPairedState({ ...s, identityBinding: s.approverBinding }), 'WRONG_SENDER');
    const tampered = { ...s.record, approverPubkey: getPublicKey(generateSecretKey()) };
    expectCode(() => verifyPairedState({ ...s, record: tampered }), 'PAIRING_MISMATCH');
    const forged = signEvent({ kind: KINDS.PAIR_BINDING, created_at: T0, tags: [[...PROTO_TAG], ['pairing', s.record.pairingId]], content: canonicalJson(s.record) }, generateSecretKey());
    expectCode(() => verifyPairedState({ ...s, identityBinding: forged }), 'WRONG_SENDER');
    expectCode(() => verifyPairedState({ ...s, record: { ...s.record, extra: 1 } as never }), 'MALFORMED');
    expectCode(() => verifyPairedState({ ...s, record: { ...s.record, epoch: 1 } }), 'MALFORMED');
  });
});

describe('unpair and re-pair authorisation', () => {
  it('re-pair with a new phone needs the current approver', () => {
    const a = newActors();
    const current = pair(a);
    const b = { ...a, approver: generateSecretKey() };
    const next = pair(b, current.record);
    expect(next.record.epoch).toBe(1);
    const auth = authoriseTransition({ current, approverSecretKey: a.approver, action: 'replace', nextPairingId: next.record.pairingId, now: T0 + 20 });
    expect(acceptNewPairing(current, next, auth, T0 + 30)).toBe(next);
  });

  it('silent re-pair without authorisation is refused', () => {
    const a = newActors();
    const current = pair(a);
    const fresh = pair({ ...a, approver: generateSecretKey() });
    expectCode(() => acceptNewPairing(current, fresh, undefined, T0 + 30), 'UNAUTHORISED_TRANSITION');
    const chained = pair({ ...a, approver: generateSecretKey() }, current.record);
    expectCode(() => acceptNewPairing(current, chained, undefined, T0 + 30), 'UNAUTHORISED_TRANSITION');
  });

  it('extension cannot self-authorise with device or identity key', () => {
    const a = newActors();
    const current = pair(a);
    const next = pair({ ...a, approver: generateSecretKey() }, current.record);
    expectCode(() => authoriseTransition({ current, approverSecretKey: a.device, action: 'replace', nextPairingId: next.record.pairingId }), 'WRONG_SENDER');
    const content = canonicalJson({ v: 3, type: 'pairing-transition', action: 'replace', pairingId: current.record.pairingId, nextPairingId: next.record.pairingId, createdAt: T0 + 20, notBefore: null, recoveryId: null, mode: null, recoveryProof: null, cancellations: null });
    const fake = signEvent({ kind: KINDS.PAIR_TRANSITION, created_at: T0 + 20, tags: [[...PROTO_TAG], ['pairing', current.record.pairingId]], content }, a.identity);
    expectCode(() => acceptNewPairing(current, next, fake, T0 + 30), 'UNAUTHORISED_TRANSITION');
  });

  it('authorisation for one replacement cannot install another', () => {
    const a = newActors();
    const current = pair(a);
    const intended = pair({ ...a, approver: generateSecretKey() }, current.record);
    const other = pair({ ...a, approver: generateSecretKey() }, current.record);
    const auth = authoriseTransition({ current, approverSecretKey: a.approver, action: 'replace', nextPairingId: intended.record.pairingId, now: T0 + 20 });
    expectCode(() => acceptNewPairing(current, other, auth, T0 + 30), 'UNAUTHORISED_TRANSITION');
  });

  it('a revoke cannot be used as a replace, and vice versa', () => {
    const a = newActors();
    const current = pair(a);
    const next = pair({ ...a, approver: generateSecretKey() }, current.record);
    const revoke = authoriseTransition({ current, approverSecretKey: a.approver, action: 'revoke', now: T0 + 20 });
    expectCode(() => acceptNewPairing(current, next, revoke, T0 + 30), 'UNAUTHORISED_TRANSITION');
    const replace = authoriseTransition({ current, approverSecretKey: a.approver, action: 'replace', nextPairingId: next.record.pairingId, now: T0 + 20 });
    expectCode(() => applyRevocation(current, replace, T0 + 30), 'UNAUTHORISED_TRANSITION');
    expect(applyRevocation(current, revoke, T0 + 30)).toBeNull();
  });

  it('authorisation for another pairing is refused', () => {
    const a = newActors();
    const current = pair(a);
    const unrelated = pair(a);
    const revoke = authoriseTransition({ current: unrelated, approverSecretKey: a.approver, action: 'revoke', now: T0 + 20 });
    expectCode(() => applyRevocation(current, revoke, T0 + 30), 'UNAUTHORISED_TRANSITION');
  });

  it('replacement must chain from the current pairing and keep the identity', () => {
    const a = newActors();
    const current = pair(a);
    const notChained = pair({ ...a, approver: generateSecretKey() });
    const auth = authoriseTransition({ current, approverSecretKey: a.approver, action: 'replace', nextPairingId: notChained.record.pairingId, now: T0 + 20 });
    expectCode(() => acceptNewPairing(current, notChained, auth, T0 + 30), 'UNAUTHORISED_TRANSITION');
    const otherId = pair({ ...newActors() });
    const auth2 = authoriseTransition({ current, approverSecretKey: a.approver, action: 'replace', nextPairingId: otherId.record.pairingId, now: T0 + 20 });
    expectCode(() => acceptNewPairing(current, otherId, auth2, T0 + 30), 'UNAUTHORISED_TRANSITION');
  });

  it('expired or future-dated authorisations are refused', () => {
    const a = newActors();
    const current = pair(a);
    const revoke = authoriseTransition({ current, approverSecretKey: a.approver, action: 'revoke', now: T0 + 20 });
    expectCode(() => verifyTransition(current, revoke, T0 + 21 + TRANSITION_TTL), 'EXPIRED');
    expectCode(() => verifyTransition(current, revoke, T0 - 1000), 'NOT_YET_VALID');
  });

  it('first pairing must be epoch 0', () => {
    const a = newActors();
    const base = pair(a);
    const chained = pair(a, base.record);
    expectCode(() => acceptNewPairing(null, chained), 'UNAUTHORISED_TRANSITION');
    expect(acceptNewPairing(null, base)).toBe(base);
  });

  it('rejects malformed transition arguments', () => {
    const a = newActors();
    const current = pair(a);
    expectCode(() => authoriseTransition({ current, approverSecretKey: a.approver, action: 'replace' }), 'MALFORMED');
    expectCode(() => authoriseTransition({ current, approverSecretKey: a.approver, action: 'revoke', nextPairingId: 'aa'.repeat(32) }), 'MALFORMED');
    expectCode(() => authoriseTransition({ current, approverSecretKey: a.approver, action: 'nuke' as never }), 'MALFORMED');
  });
});
