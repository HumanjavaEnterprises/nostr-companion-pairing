import { describe, expect, it } from 'vitest';
import {
  KINDS,
  PROTO_TAG,
  MAX_APPROVERS,
  RECOVERY_DELAY,
  MIN_RECOVERY_DELAY,
  WAKE_PAYLOAD_BYTES,
  acceptNewPairing,
  acceptPairResponse,
  applyRevocation,
  authoriseRecovery,
  authoriseTransition,
  canonicalJson,
  computeParamsHash,
  computeSas,
  createApprovalRequest,
  createApprovalResponse,
  createEpochAnchor,
  createPairResponse,
  createPairingOffer,
  createPairingRecord,
  createRecordWithoutApprover,
  createReplayState,
  createWakePayload,
  generateSecretKey,
  getConversationKey,
  getPublicKey,
  latestEpochAnchor,
  nip44Decrypt,
  nip44Encrypt,
  openApprovalRequest,
  openEpochAnchor,
  openPairingSeal,
  sealPairingEvent,
  signBindingAsApprover,
  signBindingAsIdentity,
  signEvent,
  toResult,
  tryAcceptNewPairing,
  tryOpenApprovalRequest,
  tryVerifyPairedState,
  verifyApprovalResponse,
  verifyPairedState,
  verifyRequestParams,
  verifyTransition,
  PairingError,
  type PairedState,
  type PairingRecord,
} from '../src/index.js';
import { RELAYS, T0, acc, expectCode, newActors, pair, type Actors } from './helpers.js';

// ------------------------------------------------------------------ helpers

/** SAS-pair a new phone onto an existing record in the given mode, signed by all approvers. */
function enrol(a: Actors, prev: PairingRecord, newApprover: Uint8Array, mode: 'replace' | 'add_approver', signers: Uint8Array[], now = T0 + 50): PairedState {
  const { offer } = createPairingOffer({ deviceSecretKey: a.device, identityPubkey: getPublicKey(a.identity), relays: RELAYS, now });
  const phone = createPairResponse({ offer, approverSecretKey: newApprover, label: 'Phone 2', now: now + 1 });
  const pending = acc({ offer, deviceSecretKey: a.device, event: phone.event, now: now + 2 });
  const record = createPairingRecord({ pending, sasConfirmed: true, previous: prev, mode, now: now + 3 });
  return sign(a, record, signers, now + 3);
}

function sign(a: Actors, record: PairingRecord, signers: Uint8Array[], now: number): PairedState {
  const byKey = new Map(signers.map((k) => [getPublicKey(k), k]));
  return {
    record,
    identityBinding: signBindingAsIdentity(record, a.identity, now),
    approverBindings: record.approverPubkeys.map((pk) => signBindingAsApprover(record, byKey.get(pk) as Uint8Array, now)),
  };
}

// ------------------------------------------------------------------ P0-1 kinds and proto tag

describe('kinds and protocol tag', () => {
  it('kinds are unique, contiguous where ephemeral, and in range', () => {
    const vals = Object.values(KINDS);
    expect(new Set(vals).size).toBe(vals.length);
    const eph = vals.filter((k) => k < 30000).sort((x, y) => x - y);
    expect(eph.length).toBe(7);
    eph.forEach((k, i) => expect(k).toBe(eph[0] + i));
    for (const k of eph) expect(k >= 20000 && k <= 29999).toBe(true);
    expect(KINDS.EPOCH_ANCHOR >= 30000 && KINDS.EPOCH_ANCHOR <= 39999).toBe(true);
    expect(vals).not.toContain(24250);
  });

  it('a keep-shaped 24250 event is rejected before parsing', () => {
    const a = newActors();
    const { offer } = createPairingOffer({ deviceSecretKey: a.device, identityPubkey: getPublicKey(a.identity), relays: RELAYS, now: T0 });
    const foreign = signEvent({ kind: 24250, created_at: T0, tags: [['p', offer.devicePubkey]], content: 'not ours' }, a.approver);
    expectCode(() => acc({ offer, deviceSecretKey: a.device, event: foreign, now: T0 + 1 }), 'WRONG_KIND');
  });

  it('every verifier rejects a missing or wrong proto tag', () => {
    const a = newActors();
    const paired = pair(a);
    const { offer } = createPairingOffer({ deviceSecretKey: a.device, identityPubkey: getPublicKey(a.identity), relays: RELAYS, now: T0 });
    const r = createPairResponse({ offer, approverSecretKey: a.approver, label: 'P', now: T0 + 1 });
    const strip = (tags: string[][], alt?: string[]) => [...tags.filter((t) => t[0] !== 'proto'), ...(alt ? [alt] : [])];
    for (const alt of [undefined, ['proto', 'nostr-companion-pairing', '1'], ['proto', 'other']]) {
      const ev = signEvent({ ...r.event, tags: strip(r.event.tags, alt) }, a.approver);
      expectCode(() => acc({ offer, deviceSecretKey: a.device, event: ev, now: T0 + 2 }), 'WRONG_PROTOCOL');

      const req = createApprovalRequest({ paired, deviceSecretKey: a.device, method: 'm', origin: 'https://x.example', summary: 's', now: T0 + 100 });
      const badReq = signEvent({ ...req.event, tags: strip(req.event.tags, alt) }, a.device);
      expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.approver, event: badReq, replay: createReplayState(), now: T0 + 100 }), 'WRONG_PROTOCOL');

      const resp = createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'deny', now: T0 + 101 });
      const badResp = signEvent({ ...resp.event, tags: strip(resp.event.tags, alt) }, a.approver);
      expectCode(() => verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: badResp, replay: createReplayState(), now: T0 + 102 }), 'WRONG_PROTOCOL');

      const badBinding = signEvent({ ...paired.identityBinding, tags: strip(paired.identityBinding.tags, alt) }, a.identity);
      expectCode(() => verifyPairedState({ ...paired, identityBinding: badBinding }), 'WRONG_PROTOCOL');

      const revoke = authoriseTransition({ current: paired, approverSecretKey: a.approver, action: 'revoke', now: T0 + 20 });
      const badT = signEvent({ ...revoke, tags: strip(revoke.tags, alt) }, a.approver);
      expectCode(() => verifyTransition(paired, badT, T0 + 21), 'WRONG_PROTOCOL');

      const sealed = sealPairingEvent({ inner: revoke, senderSecretKey: a.approver, recipientPubkey: getPublicKey(a.device), now: T0 + 20 });
      const badSeal = signEvent({ ...sealed, tags: strip(sealed.tags, alt) }, a.approver);
      expectCode(() => openPairingSeal({ event: badSeal, recipientSecretKey: a.device, expectedSenders: paired.record.approverPubkeys }), 'WRONG_PROTOCOL');

      const anchor = createEpochAnchor({ paired, status: 'active', identitySecretKey: a.identity, now: T0 + 30 });
      const badAnchor = signEvent({ ...anchor, tags: strip(anchor.tags, alt) }, a.identity);
      expectCode(() => openEpochAnchor(badAnchor, a.identity), 'WRONG_PROTOCOL');
    }
  });

  it('every emitted event carries the proto tag', () => {
    const a = newActors();
    const paired = pair(a);
    expect(paired.identityBinding.tags).toContainEqual([...PROTO_TAG]);
    expect(paired.approverBindings[0].tags).toContainEqual([...PROTO_TAG]);
  });
});

// ------------------------------------------------------------------ P0-2 one response per offer

describe('one pair response per offer', () => {
  function setup() {
    const a = newActors();
    const { offer } = createPairingOffer({ deviceSecretKey: a.device, identityPubkey: getPublicKey(a.identity), relays: RELAYS, now: T0 });
    return { a, offer };
  }

  it('a second valid response to the same offer is REPLAY', () => {
    const { a, offer } = setup();
    const r = createPairResponse({ offer, approverSecretKey: a.approver, label: 'P', now: T0 + 1 });
    const first = acceptPairResponse({ offer, deviceSecretKey: a.device, event: r.event, replay: createReplayState(), now: T0 + 2 });
    expectCode(() => acceptPairResponse({ offer, deviceSecretKey: a.device, event: r.event, replay: first.replay, now: T0 + 3 }), 'REPLAY');
    const again = createPairResponse({ offer, approverSecretKey: a.approver, label: 'P', now: T0 + 4 });
    expectCode(() => acceptPairResponse({ offer, deviceSecretKey: a.device, event: again.event, replay: first.replay, now: T0 + 5 }), 'REPLAY');
  });

  it('a response from a different approver key after the first is rejected', () => {
    const { a, offer } = setup();
    const r = createPairResponse({ offer, approverSecretKey: a.approver, label: 'P', now: T0 + 1 });
    const first = acceptPairResponse({ offer, deviceSecretKey: a.device, event: r.event, replay: createReplayState(), now: T0 + 2 });
    const other = createPairResponse({ offer, approverSecretKey: generateSecretKey(), label: 'P', now: T0 + 1 });
    expectCode(() => acceptPairResponse({ offer, deviceSecretKey: a.device, event: other.event, replay: first.replay, now: T0 + 3 }), 'REPLAY');
  });

  it('invalid responses do not consume the offer', () => {
    const { a, offer } = setup();
    const bad = createPairResponse({ offer: { ...offer, secret: 'ab'.repeat(32) }, approverSecretKey: generateSecretKey(), label: 'P', now: T0 + 1 });
    const ledger = createReplayState();
    expectCode(() => acceptPairResponse({ offer, deviceSecretKey: a.device, event: bad.event, replay: ledger, now: T0 + 2 }), 'SECRET_MISMATCH');
    const good = createPairResponse({ offer, approverSecretKey: a.approver, label: 'P', now: T0 + 3 });
    expect(acceptPairResponse({ offer, deviceSecretKey: a.device, event: good.event, replay: ledger, now: T0 + 4 }).pending.sas).toBe(good.pending.sas);
  });

  it('an attacker who knows the QR secret gets one guess and cannot read the honest nonce', () => {
    const { a, offer } = setup();
    const honest = createPairResponse({ offer, approverSecretKey: a.approver, label: 'P', now: T0 + 1 });
    const attackerKey = generateSecretKey();
    // The honest nonce is encrypted to the device: the attacker's conversation key cannot open it.
    expect(() => nip44Decrypt(honest.event.content, getConversationKey(attackerKey, offer.devicePubkey))).toThrow();
    expect(honest.event.content).not.toContain(honest.pending.approverNonce);
    // The attacker races and wins the first slot: every later attempt, its own or the honest one, is REPLAY.
    const first = createPairResponse({ offer, approverSecretKey: attackerKey, label: 'P', now: T0 + 1 });
    const { replay, pending } = acceptPairResponse({ offer, deviceSecretKey: a.device, event: first.event, replay: createReplayState(), now: T0 + 2 });
    expect(pending.sas === honest.pending.sas).toBe(computeSas(pending.transcriptHash) === honest.pending.sas);
    for (let i = 0; i < 20; i++) {
      const g = createPairResponse({ offer, approverSecretKey: attackerKey, label: 'P', now: T0 + 3 });
      expectCode(() => acceptPairResponse({ offer, deviceSecretKey: a.device, event: g.event, replay, now: T0 + 4 }), 'REPLAY');
    }
    expectCode(() => acceptPairResponse({ offer, deviceSecretKey: a.device, event: honest.event, replay, now: T0 + 4 }), 'REPLAY');
  });

  it('computeSas known-answer vectors (regression vectors generated by this implementation)', () => {
    expect(computeSas('00'.repeat(32))).toBe('930123');
    expect(computeSas('01'.repeat(32))).toBe('069155');
    expect(computeSas('ff'.repeat(32))).toBe('760609');
  });
});

// ------------------------------------------------------------------ P0-3 sealed wrapper

describe('sealed binding and transition events', () => {
  it('round-trips a binding and a transition', () => {
    const a = newActors();
    const paired = pair(a);
    const sealedB = sealPairingEvent({ inner: paired.identityBinding, senderSecretKey: a.device, recipientPubkey: getPublicKey(a.approver), now: T0 + 11 });
    expect(sealedB.kind).toBe(KINDS.PAIR_SEALED);
    expect(openPairingSeal({ event: sealedB, recipientSecretKey: a.approver, expectedSenders: [paired.record.devicePubkey] })).toEqual(paired.identityBinding);
    const t = authoriseTransition({ current: paired, approverSecretKey: a.approver, action: 'revoke', now: T0 + 20 });
    const sealedT = sealPairingEvent({ inner: t, senderSecretKey: a.approver, recipientPubkey: getPublicKey(a.device), now: T0 + 20 });
    const inner = openPairingSeal({ event: sealedT, recipientSecretKey: a.device, expectedSenders: paired.record.approverPubkeys, expectedInnerSigners: paired.record.approverPubkeys });
    expect(applyRevocation(paired, inner, T0 + 21)).toBeNull();
  });

  it('outer event leaks no identity, label, relays, epoch or pairing id', () => {
    const a = newActors();
    const paired = pair(a);
    const sealed = sealPairingEvent({ inner: paired.identityBinding, senderSecretKey: a.device, recipientPubkey: getPublicKey(a.approver), now: T0 + 11 });
    const outer = JSON.stringify(sealed);
    for (const s of [paired.record.identityPubkey, 'Test phone', 'relay.example.com', paired.record.pairingId, '"epoch"']) expect(outer).not.toContain(s);
    expect(sealed.tags).toEqual([[...PROTO_TAG], ['p', getPublicKey(a.approver)]]);
  });

  it('rejects tampered outer, wrong recipient and unexpected signers', () => {
    const a = newActors();
    const paired = pair(a);
    const sealed = sealPairingEvent({ inner: paired.identityBinding, senderSecretKey: a.device, recipientPubkey: getPublicKey(a.approver), now: T0 + 11 });
    expectCode(() => openPairingSeal({ event: { ...sealed, content: sealed.content.slice(0, -4) + 'AAAA' }, recipientSecretKey: a.approver, expectedSenders: [paired.record.devicePubkey] }), 'BAD_SIGNATURE');
    expectCode(() => openPairingSeal({ event: sealed, recipientSecretKey: generateSecretKey(), expectedSenders: [paired.record.devicePubkey] }), 'WRONG_RECIPIENT');
    expectCode(() => openPairingSeal({ event: sealed, recipientSecretKey: a.approver, expectedSenders: [getPublicKey(generateSecretKey())] }), 'WRONG_SENDER');
    expectCode(() => openPairingSeal({ event: sealed, recipientSecretKey: a.approver, expectedSenders: [paired.record.devicePubkey], expectedInnerSigners: paired.record.approverPubkeys }), 'WRONG_SENDER');
    const notInner = signEvent({ kind: 1, created_at: T0, tags: [], content: '' }, a.device);
    expectCode(() => sealPairingEvent({ inner: notInner, senderSecretKey: a.device, recipientPubkey: getPublicKey(a.approver) }), 'WRONG_KIND');
    // Outer content swapped for something that is not a signed inner event.
    const ck = getConversationKey(a.device, getPublicKey(a.approver));
    const junk = signEvent({ kind: KINDS.PAIR_SEALED, created_at: T0, tags: [[...PROTO_TAG], ['p', getPublicKey(a.approver)]], content: nip44Encrypt(canonicalJson({ hello: 1 }), ck) }, a.device);
    expectCode(() => openPairingSeal({ event: junk, recipientSecretKey: a.approver, expectedSenders: [paired.record.devicePubkey] }), 'MALFORMED');
  });
});

// ------------------------------------------------------------------ P0-4 paramsHash

describe('paramsHash rules', () => {
  const peer = 'ab'.repeat(32);
  const ev = { pubkey: peer, created_at: 1_800_000_000, kind: 1, tags: [['t', 'x']], content: 'hi' };
  const pay = { amountMsat: 21000, payeeNodeId: '02' + 'cd'.repeat(32), descriptionHash: 'ef'.repeat(32), paymentHash: '12'.repeat(32) };

  it('vectors per method (regression vectors generated by this implementation)', () => {
    expect(computeParamsHash('get_public_key', {})).toBe('973705a54ee9a7e715c6d336329edf6fd5bfc03c576b8d029553864721805b8d');
    expect(computeParamsHash('nip44_decrypt', { peerPubkey: peer, ciphertext: 'AgAB' })).toBe('37ff4af3226e7b3d5d1303ef58a282e0bfbeeb09fe8bb724ae92e9f9a2a73671');
    expect(computeParamsHash('nip04_encrypt', { peerPubkey: peer, plaintext: 'hello' })).toBe('03a3ffe03f8088af4a5addc4e9e98ed0aa532640702e2ced571da003326e3384');
    expect(computeParamsHash('sign_event', { event: ev })).toBe('843b94c0875e55b0a250853ce944af99d786505ce854152ce041ab1174a6f735');
    expect(computeParamsHash('pay_invoice', pay)).toBe('bde788a63182df3b26fc00d8491434690b0c94d70f964a35ab1b675e8993f9ff');
  });

  it('changes when a peer, amount or event tag changes; methods are domain separated', () => {
    expect(computeParamsHash('nip44_decrypt', { peerPubkey: 'ac'.repeat(32), ciphertext: 'AgAB' })).not.toBe(computeParamsHash('nip44_decrypt', { peerPubkey: peer, ciphertext: 'AgAB' }));
    expect(computeParamsHash('nip04_decrypt', { peerPubkey: peer, ciphertext: 'AgAB' })).not.toBe(computeParamsHash('nip44_decrypt', { peerPubkey: peer, ciphertext: 'AgAB' }));
    expect(computeParamsHash('pay_invoice', { ...pay, amountMsat: 21001 })).not.toBe(computeParamsHash('pay_invoice', pay));
    expect(computeParamsHash('sign_event', { event: { ...ev, tags: [['t', 'y']] } })).not.toBe(computeParamsHash('sign_event', { event: ev }));
  });

  it('decrypt hash input never contains the plaintext; unknown methods need an explicit hash', () => {
    // The decrypt rule takes no plaintext field at all.
    expectCode(() => computeParamsHash('nip44_decrypt', { peerPubkey: peer } as never), 'MALFORMED');
    expectCode(() => computeParamsHash('custom_method', {}), 'MALFORMED');
    expectCode(() => computeParamsHash('pay_invoice', { ...pay, payeeNodeId: 'zz' }), 'MALFORMED');
  });

  it('listed methods require paramsHash; approver recomputes and rejects a mismatch', () => {
    const a = newActors();
    const paired = pair(a);
    expectCode(() => createApprovalRequest({ paired, deviceSecretKey: a.device, method: 'sign_event', origin: 'https://x.example', summary: 's', now: T0 + 100 }), 'MALFORMED');
    const req = createApprovalRequest({ paired, deviceSecretKey: a.device, method: 'sign_event', origin: 'https://x.example', summary: 'Post a note', params: { event: ev }, now: T0 + 100 });
    expect(req.request.paramsHash).toBe(computeParamsHash('sign_event', { event: ev }));
    const opened = openApprovalRequest({ paired, approverSecretKey: a.approver, event: req.event, replay: createReplayState(), now: T0 + 101 });
    expect(() => verifyRequestParams(opened.request, { event: ev })).not.toThrow();
    expectCode(() => verifyRequestParams(opened.request, { event: { ...ev, content: 'other' } }), 'REQUEST_MISMATCH');
    expectCode(
      () => createApprovalRequest({ paired, deviceSecretKey: a.device, method: 'sign_event', origin: 'https://x.example', summary: 's', params: { event: ev }, paramsHash: '00'.repeat(32), now: T0 + 100 }),
      'REQUEST_MISMATCH',
    );
  });
});

// ------------------------------------------------------------------ P1-5 epoch anchor

describe('epoch anchor', () => {
  it('after a wipe, epoch 0 is rejected while the anchor exists; restore is allowed', () => {
    const a = newActors();
    const p0 = pair(a);
    const anchorEv = createEpochAnchor({ paired: p0, status: 'active', identitySecretKey: a.identity, now: T0 + 40 });
    const anchor = openEpochAnchor(anchorEv, a.identity);
    const fresh = pair(a);
    expectCode(() => acceptNewPairing(null, fresh, undefined, T0 + 60, { anchor }), 'UNAUTHORISED_TRANSITION');
    expect(acceptNewPairing(null, p0, undefined, T0 + 60, { anchor })).toBe(p0);
  });

  it('a revoked anchor forces the next pairing to chain', () => {
    const a = newActors();
    const p0 = pair(a);
    const anchor = openEpochAnchor(createEpochAnchor({ paired: p0, status: 'revoked', identitySecretKey: a.identity, now: T0 + 40 }), a.identity);
    expectCode(() => acceptNewPairing(null, pair(a), undefined, T0 + 60, { anchor }), 'UNAUTHORISED_TRANSITION');
    const chained = pair({ ...a, approver: generateSecretKey() }, p0.record);
    expect(acceptNewPairing(null, chained, undefined, T0 + 60, { anchor })).toBe(chained);
  });

  it('checks signature, owner and readability', () => {
    const a = newActors();
    const p0 = pair(a);
    const ev = createEpochAnchor({ paired: p0, status: 'active', identitySecretKey: a.identity, now: T0 + 40 });
    expect(ev.content).not.toContain(p0.record.pairingId);
    expectCode(() => openEpochAnchor({ ...ev, created_at: ev.created_at + 1 }, a.identity), 'BAD_SIGNATURE');
    expectCode(() => openEpochAnchor(ev, generateSecretKey()), 'WRONG_SENDER');
    expectCode(() => createEpochAnchor({ paired: p0, status: 'active', identitySecretKey: a.device }), 'WRONG_SENDER');
  });

  it('a newer anchor wins over a stale one', () => {
    const a = newActors();
    const p0 = pair(a);
    const older = createEpochAnchor({ paired: p0, status: 'active', identitySecretKey: a.identity, now: T0 + 40 });
    const newer = createEpochAnchor({ paired: p0, status: 'revoked', identitySecretKey: a.identity, now: T0 + 41 });
    const best = latestEpochAnchor([newer, older, { junk: true }], a.identity);
    expect(best?.status).toBe('revoked');
    expect(latestEpochAnchor([], a.identity)).toBeNull();
  });
});

// ------------------------------------------------------------------ P1-6 approvers and recovery

describe('multiple approvers and recovery', () => {
  function twoApprovers() {
    const a = newActors();
    const p0 = pair(a);
    const second = generateSecretKey();
    const p1 = enrol(a, p0.record, second, 'add_approver', [a.approver, second]);
    const auth = authoriseTransition({ current: p0, approverSecretKey: a.approver, action: 'add_approver', nextPairingId: p1.record.pairingId, now: T0 + 60 });
    expect(acceptNewPairing(p0, p1, auth, T0 + 61)).toBe(p1);
    return { a, p0, p1, second };
  }

  it('adds an approver; epoch increments; either approver can answer requests', () => {
    const { a, p1, second } = twoApprovers();
    expect(p1.record.epoch).toBe(1);
    expect(p1.record.approverPubkeys).toEqual([getPublicKey(a.approver), getPublicKey(second)]);
    const req = createApprovalRequest({ paired: p1, deviceSecretKey: a.device, method: 'm', origin: 'https://x.example', summary: 's', now: T0 + 100 });
    expect(req.events.length).toBe(2);
    const opened = openApprovalRequest({ paired: p1, approverSecretKey: second, event: req.events[1], replay: createReplayState(), now: T0 + 101 });
    const resp = createApprovalResponse({ paired: p1, approverSecretKey: second, request: opened.request, decision: 'approve', now: T0 + 102 });
    expect(verifyApprovalResponse({ paired: p1, deviceSecretKey: a.device, request: req.request, event: resp.event, replay: createReplayState(), now: T0 + 103 }).decision).toBe('approve');
    expectCode(() => openApprovalRequest({ paired: p1, approverSecretKey: second, event: req.events[0], replay: createReplayState(), now: T0 + 101 }), 'WRONG_RECIPIENT');
  });

  it('a revoke by a second approver applies immediately', () => {
    const { a, p1, second } = twoApprovers();
    const p2Rec = createRecordWithoutApprover({ previous: p1.record, approverPubkey: getPublicKey(a.approver), now: T0 + 200 });
    const p2 = sign(a, p2Rec, [second], T0 + 200);
    const auth = authoriseTransition({ current: p1, approverSecretKey: second, action: 'revoke_approver', nextPairingId: p2Rec.pairingId, now: T0 + 201 });
    expect(acceptNewPairing(p1, p2, auth, T0 + 202)).toBe(p2);
    expect(p2.record.epoch).toBe(2);
    expect(p2.record.approverPubkeys).toEqual([getPublicKey(second)]);
    // A revoked approver can no longer authorise.
    const r = authoriseTransition({ current: p1, approverSecretKey: a.approver, action: 'revoke', now: T0 + 203 });
    expectCode(() => applyRevocation(p2, r, T0 + 204), 'UNAUTHORISED_TRANSITION');
  });

  it('add/revoke_approver authorisations must match the membership change', () => {
    const { a, p1, second } = twoApprovers();
    const p2Rec = createRecordWithoutApprover({ previous: p1.record, approverPubkey: getPublicKey(a.approver), now: T0 + 200 });
    const p2 = sign(a, p2Rec, [second], T0 + 200);
    const wrong = authoriseTransition({ current: p1, approverSecretKey: second, action: 'add_approver', nextPairingId: p2Rec.pairingId, now: T0 + 201 });
    expectCode(() => acceptNewPairing(p1, p2, wrong, T0 + 202), 'UNAUTHORISED_TRANSITION');
    expectCode(() => createRecordWithoutApprover({ previous: p2Rec, approverPubkey: getPublicKey(second) }), 'MALFORMED');
  });

  it('caps the number of approvers', () => {
    const a = newActors();
    let cur = pair(a);
    const keys = [a.approver];
    for (let i = 1; i < MAX_APPROVERS; i++) {
      const k = generateSecretKey();
      keys.push(k);
      cur = enrol(a, cur.record, k, 'add_approver', keys);
    }
    expect(cur.record.approverPubkeys.length).toBe(MAX_APPROVERS);
    expectCode(() => enrol(a, cur.record, generateSecretKey(), 'add_approver', keys), 'MALFORMED');
  });

  function recoverySetup() {
    const a = newActors();
    const p0 = pair(a);
    const newPhone = generateSecretKey();
    const next = enrol({ ...a, approver: newPhone }, p0.record, newPhone, 'replace', [newPhone]);
    const rec = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, now: T0 + 100 });
    return { a, p0, next, rec, nb: T0 + 100 + RECOVERY_DELAY };
  }

  it('identity-only recovery is rejected before notBefore and accepted after', () => {
    const { p0, next, rec, nb } = recoverySetup();
    expectCode(() => acceptNewPairing(p0, next, rec, nb - 1), 'NOT_YET_VALID');
    expect(acceptNewPairing(p0, next, rec, nb, { recoverySeenAt: T0 + 100 })).toBe(next);
    expect(next.record.epoch).toBe(1);
  });

  it('a cancel before notBefore voids the recovery', () => {
    const { a, p0, next, rec, nb } = recoverySetup();
    const cancel = authoriseTransition({ current: p0, approverSecretKey: a.approver, action: 'cancel_recovery', recoveryId: rec.id, now: T0 + 200 });
    expectCode(() => acceptNewPairing(p0, next, rec, nb + 10, { cancellations: [cancel], recoverySeenAt: T0 + 100 }), 'UNAUTHORISED_TRANSITION');
  });

  it('a cancel from a revoked approver is rejected and ignored', () => {
    const { a, p1, second } = twoApprovers();
    // Remove the original approver, then the identity starts recovery from the new state.
    const p2Rec = createRecordWithoutApprover({ previous: p1.record, approverPubkey: getPublicKey(a.approver), now: T0 + 200 });
    const p2 = sign(a, p2Rec, [second], T0 + 200);
    const newPhone = generateSecretKey();
    const next = enrol({ ...a, approver: newPhone }, p2Rec, newPhone, 'replace', [newPhone], T0 + 300);
    const rec = authoriseRecovery({ current: p2, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, now: T0 + 400 });
    const body = { v: 2, type: 'pairing-transition', action: 'cancel_recovery', pairingId: p2Rec.pairingId, nextPairingId: null, createdAt: T0 + 500, notBefore: null, recoveryId: rec.id };
    const cancel = signEvent({ kind: KINDS.PAIR_TRANSITION, created_at: T0 + 500, tags: [[...PROTO_TAG], ['pairing', p2Rec.pairingId]], content: canonicalJson(body) }, a.approver);
    expectCode(() => verifyTransition(p2, cancel, T0 + 501), 'UNAUTHORISED_TRANSITION');
    expect(acceptNewPairing(p2, next, rec, T0 + 400 + RECOVERY_DELAY, { cancellations: [cancel], recoverySeenAt: T0 + 400 })).toBe(next);
  });

  it('recovery delay below the minimum is refused; approvers cannot sign recover; identity cannot sign others', () => {
    const { a, p0, next } = recoverySetup();
    expectCode(() => authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, delaySeconds: MIN_RECOVERY_DELAY - 1 }), 'MALFORMED');
    expectCode(() => authoriseRecovery({ current: p0, identitySecretKey: a.approver, nextPairingId: next.record.pairingId }), 'WRONG_SENDER');
    expectCode(() => authoriseTransition({ current: p0, approverSecretKey: a.approver, action: 'recover' as never, nextPairingId: next.record.pairingId }), 'MALFORMED');
  });
});

// ------------------------------------------------------------------ P1-7 wake payload

describe('wake payload padding', () => {
  it('is constant length and identical across calls', () => {
    const w = createWakePayload();
    expect(new TextEncoder().encode(w).length).toBe(WAKE_PAYLOAD_BYTES);
    expect(createWakePayload()).toBe(w);
    const o = JSON.parse(w);
    expect(Object.keys(o).sort()).toEqual(['p', 'type', 'v']);
    expect(o.type).toBe('wake');
    expect(/^0+$/.test(o.p)).toBe(true);
  });
});

// ------------------------------------------------------------------ P2-9 result wrappers

describe('non-throwing wrappers', () => {
  it('map success and typed failures, never throw', () => {
    const a = newActors();
    const paired = pair(a);
    expect(tryVerifyPairedState(paired)).toEqual({ ok: true, value: paired });
    const bad = tryVerifyPairedState({ ...paired, identityBinding: paired.approverBindings[0] });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.code).toBe('WRONG_SENDER');
    const r = tryAcceptNewPairing(null, pair(a, paired.record));
    expect(r.ok === false && r.code === 'UNAUTHORISED_TRANSITION').toBe(true);
    const o = tryOpenApprovalRequest({ paired, approverSecretKey: a.approver, event: 'nope', replay: createReplayState(), now: T0 });
    expect(o.ok === false && o.code === 'MALFORMED').toBe(true);
    const other = toResult(() => {
      throw new TypeError('boom');
    });
    expect(other).toEqual({ ok: false, code: 'MALFORMED', reason: 'boom' });
    const typed = toResult(() => {
      throw new PairingError('REPLAY', 'x');
    });
    expect(typed.ok === false && typed.code === 'REPLAY').toBe(true);
  });
});
