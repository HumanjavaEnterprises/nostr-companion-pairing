import { describe, expect, it } from 'vitest';
import {
  DEFAULT_RECOVERY_DELAYS,
  KINDS,
  MAX_CANCELS_PER_EPOCH,
  PROTO_TAG,
  RECOVERY_CODE_BITS,
  RECOVERY_WINDOW,
  acceptNewPairing,
  applyRevocation,
  authoriseRecovery,
  authoriseTransition,
  canonicalJson,
  createPairingOffer,
  createPairResponse,
  createPairingRecordWithRecoveryCode,
  createRecoveryCommitment,
  formatRecoveryCode,
  generateRecoveryCode,
  generateSecretKey,
  getPublicKey,
  parseRecoveryCode,
  sealPairingEvent,
  signBindingAsApprover,
  signBindingAsIdentity,
  signEvent,
  tryAuthoriseRecovery,
  tryParseRecoveryCode,
  validatePairingRecord,
  verifyTransition,
  type NostrEvent,
  type PairedState,
} from '../src/index.js';
import { RELAYS, T0, acc, expectCode, newActors, pair, type Actors } from './helpers.js';

const H = 3600;
const D = DEFAULT_RECOVERY_DELAYS;
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

function setup(opts: { withCode?: boolean; delays?: Partial<typeof D> } = {}) {
  const a = newActors();
  const code = generateRecoveryCode();
  const p0 = pair(a, undefined, T0, { recoveryCode: opts.withCode === false ? null : code.bytes, recoveryDelays: opts.delays });
  const newPhone = generateSecretKey();
  const next = pair({ ...a, approver: newPhone }, p0.record, T0 + 50, { recoveryCode: generateRecoveryCode().bytes });
  return { a, p0, next, code: code.code, newPhone };
}

function cancel(a: Actors, p: PairedState, recoveryId: string, now: number): NostrEvent {
  return authoriseTransition({ current: p, approverSecretKey: a.approver, action: 'cancel_recovery', recoveryId, now });
}

/** Two identity recovers, each cancelled by the approver. */
function twoCancels(a: Actors, p0: PairedState, nextId: string, start = T0 + 100) {
  const r1 = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: nextId, mode: 'identity', now: start });
  const c1 = cancel(a, p0, r1.id, start + 10);
  const r2 = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: nextId, mode: 'identity', now: start + 20 });
  const c2 = cancel(a, p0, r2.id, start + 30);
  return { r1, c1, r2, c2 };
}

describe('recovery code format', () => {
  it('is 30 characters in six groups of five and holds at least 128 bits', () => {
    const { code, bytes } = generateRecoveryCode();
    expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){5}$/);
    expect(code.replace(/-/g, '').length).toBe(30);
    expect(bytes.length).toBe(17);
    expect(RECOVERY_CODE_BITS).toBeGreaterThanOrEqual(128);
    expect(parseRecoveryCode(code)).toEqual(bytes);
  });

  it('round-trips through format and parse', () => {
    for (let i = 0; i < 20; i++) {
      const { code, bytes } = generateRecoveryCode();
      expect(formatRecoveryCode(parseRecoveryCode(code))).toBe(code);
      expect(formatRecoveryCode(bytes)).toBe(code);
    }
  });

  it('accepts lowercase, spaces, missing hyphens and I/L/O look-alikes', () => {
    const bytes = new Uint8Array(17);
    bytes[16] = 1; // body ends with "...01"
    const code = formatRecoveryCode(bytes);
    expect(code.startsWith('00000')).toBe(true);
    const typed = code.toLowerCase().replace(/-/g, ' ').replace(/^0/, 'o').replace(/1/, 'l');
    expect(parseRecoveryCode(typed)).toEqual(bytes);
    expect(parseRecoveryCode(code.replace(/-/g, ''))).toEqual(bytes);
    expect(parseRecoveryCode(code.replace(/1/, 'I'))).toEqual(bytes);
  });

  it('a single changed character is a checksum error', () => {
    const { code } = generateRecoveryCode();
    for (const pos of [0, 7, 20, 29, 34]) {
      const ch = code[pos];
      if (ch === '-') continue;
      const swapped = ALPHABET[(ALPHABET.indexOf(ch) + 1) % 32];
      expectCode(() => parseRecoveryCode(code.slice(0, pos) + swapped + code.slice(pos + 1)), 'RECOVERY_CODE_CHECKSUM');
    }
  });

  it('a U, a wrong length or a symbol is MALFORMED', () => {
    const { code } = generateRecoveryCode();
    expectCode(() => parseRecoveryCode('U' + code.slice(1)), 'MALFORMED');
    expectCode(() => parseRecoveryCode(code.slice(0, -1)), 'MALFORMED');
    expectCode(() => parseRecoveryCode(code + 'A'), 'MALFORMED');
    expectCode(() => parseRecoveryCode('*' + code.slice(1)), 'MALFORMED');
    expectCode(() => parseRecoveryCode(42 as never), 'MALFORMED');
    expectCode(() => formatRecoveryCode(new Uint8Array(16)), 'MALFORMED');
  });

  it('two generated codes differ', () => {
    expect(generateRecoveryCode().code).not.toBe(generateRecoveryCode().code);
  });
});

describe('recovery commitment and record', () => {
  it('the commitment does not contain the code; a new salt gives a new commitment', () => {
    const { code, bytes } = generateRecoveryCode();
    const c1 = createRecoveryCommitment(bytes);
    const c2 = createRecoveryCommitment(bytes);
    expect(c1.commitment).not.toBe(c2.commitment);
    expect(createRecoveryCommitment(bytes, c1.salt)).toEqual(c1);
    const hexOfCode = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    expect(JSON.stringify(c1)).not.toContain(hexOfCode);
    expect(JSON.stringify(c1)).not.toContain(code.replace(/-/g, ''));
  });

  it('a record validates with recoveryCode null and carries default delays', () => {
    const { p0 } = setup({ withCode: false });
    expect(p0.record.recoveryCode).toBeNull();
    expect(p0.record.recoveryDelays).toEqual(D);
    expect(validatePairingRecord(p0.record)).toBe(p0.record);
  });

  it('refuses bad delays and unknown keys', () => {
    const { p0 } = setup();
    const r = p0.record;
    expectCode(() => validatePairingRecord({ ...r, recoveryDelays: { ...r.recoveryDelays, withCode: 3599 } }), 'MALFORMED');
    expectCode(() => validatePairingRecord({ ...r, recoveryDelays: { ...r.recoveryDelays, identityOnly: 24 * H - 1 } }), 'MALFORMED');
    expectCode(() => validatePairingRecord({ ...r, recoveryDelays: { ...r.recoveryDelays, escalated: r.recoveryDelays.identityOnly - 1 } }), 'MALFORMED');
    expectCode(() => validatePairingRecord({ ...r, recoveryDelays: { ...r.recoveryDelays, extra: 1 } }), 'MALFORMED');
    expectCode(() => validatePairingRecord({ ...r, recoveryCode: { ...(r.recoveryCode as object), extra: 1 } }), 'MALFORMED');
    expectCode(() => validatePairingRecord({ ...r, recoveryCode: { commitment: 'zz', salt: r.recoveryCode?.salt } }), 'MALFORMED');
    expectCode(() => setup({ delays: { withCode: 60 } }), 'MALFORMED');
  });

  it('createPairingRecordWithRecoveryCode returns a code that opens the commitment', () => {
    const a = newActors();
    const { offer } = createPairingOffer({ deviceSecretKey: a.device, identityPubkey: getPublicKey(a.identity), relays: RELAYS, now: T0 });
    const phone = createPairResponse({ offer, approverSecretKey: a.approver, label: 'P', now: T0 + 1 });
    const pending = acc({ offer, deviceSecretKey: a.device, event: phone.event, now: T0 + 2 });
    const { record, recoveryCode } = createPairingRecordWithRecoveryCode({ pending, sasConfirmed: true, now: T0 + 3 });
    const commit = record.recoveryCode as { commitment: string; salt: string };
    expect(createRecoveryCommitment(parseRecoveryCode(recoveryCode), commit.salt).commitment).toBe(commit.commitment);
  });
});

describe('path 1: identity key plus recovery code', () => {
  it('applies 24h after first seen and cannot be cancelled', () => {
    const { a, p0, next, code } = setup();
    const rec = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'code', recoveryCode: code, now: T0 + 100 });
    expect(rec.content).not.toContain(code);
    const seen = T0 + 100;
    expectCode(() => acceptNewPairing(p0, next, rec, seen + D.withCode - 1, { recoverySeenAt: seen }), 'NOT_YET_VALID');
    const c = cancel(a, p0, rec.id, T0 + 200);
    expect(acceptNewPairing(p0, next, rec, seen + D.withCode, { recoverySeenAt: seen, cancellations: [c] })).toBe(next);
  });

  it('a wrong code is RECOVERY_CODE_MISMATCH; no code is RECOVERY_UNAVAILABLE', () => {
    const { a, p0, next } = setup();
    expectCode(() => authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'code', recoveryCode: generateRecoveryCode().code }), 'RECOVERY_CODE_MISMATCH');
    const s = setup({ withCode: false });
    expectCode(() => authoriseRecovery({ current: s.p0, identitySecretKey: s.a.identity, nextPairingId: s.next.record.pairingId, mode: 'code', recoveryCode: s.code }), 'RECOVERY_UNAVAILABLE');
  });

  it('a proof copied to another nextPairingId or another pairing is refused', () => {
    const { a, p0, next, code } = setup();
    const rec = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'code', recoveryCode: code, now: T0 + 100 });
    const t = JSON.parse(rec.content);
    const other = pair({ ...a, approver: generateSecretKey() }, p0.record, T0 + 60);
    const moved = signEvent({ ...rec, content: canonicalJson({ ...t, nextPairingId: other.record.pairingId }) }, a.identity);
    expectCode(() => verifyTransition(p0, moved, T0 + 101), 'UNAUTHORISED_TRANSITION');
    // Same identity, same code bytes, but a different pairing (different salt).
    const code2 = parseRecoveryCode(code);
    const q0 = pair(a, undefined, T0, { recoveryCode: code2 });
    const qn = pair({ ...a, approver: generateSecretKey() }, q0.record, T0 + 50);
    const qRec = authoriseRecovery({ current: q0, identitySecretKey: a.identity, nextPairingId: qn.record.pairingId, mode: 'code', recoveryCode: code, now: T0 + 100 });
    const qt = JSON.parse(qRec.content);
    const transplanted = signEvent(
      { ...rec, content: canonicalJson({ ...t, recoveryProof: qt.recoveryProof }) },
      a.identity,
    );
    expectCode(() => verifyTransition(p0, transplanted, T0 + 101), 'UNAUTHORISED_TRANSITION');
  });

  it('a notBefore shorter than the record allows is refused', () => {
    const { a, p0, next, code } = setup();
    const rec = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'code', recoveryCode: code, now: T0 + 100 });
    const t = JSON.parse(rec.content);
    const short = signEvent({ ...rec, content: canonicalJson({ ...t, notBefore: t.notBefore - 1 }) }, a.identity);
    expectCode(() => verifyTransition(p0, short, T0 + 101), 'UNAUTHORISED_TRANSITION');
  });

  it('a configured 1h delay works', () => {
    const { a, p0, next, code } = setup({ delays: { withCode: H } });
    const rec = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'code', recoveryCode: parseRecoveryCode(code), now: T0 + 100 });
    expectCode(() => acceptNewPairing(p0, next, rec, T0 + 100 + H - 1, { recoverySeenAt: T0 + 100 }), 'NOT_YET_VALID');
    expect(acceptNewPairing(p0, next, rec, T0 + 100 + H, { recoverySeenAt: T0 + 100 })).toBe(next);
  });
});

describe('path 2: identity key only', () => {
  it('applies after the 72h default', () => {
    const { a, p0, next } = setup();
    const rec = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'identity', now: T0 + 100 });
    expectCode(() => acceptNewPairing(p0, next, rec, T0 + 100 + 72 * H - 1, { recoverySeenAt: T0 + 100 }), 'NOT_YET_VALID');
    expect(acceptNewPairing(p0, next, rec, T0 + 100 + 72 * H, { recoverySeenAt: T0 + 100 })).toBe(next);
  });

  it('each approver cancel voids its recovery', () => {
    const { a, p0, next } = setup();
    const { r1, c1, r2, c2 } = twoCancels(a, p0, next.record.pairingId);
    expectCode(() => acceptNewPairing(p0, next, r1, T0 + 100 + 72 * H, { recoverySeenAt: T0 + 100, cancellations: [c1] }), 'UNAUTHORISED_TRANSITION');
    expectCode(() => acceptNewPairing(p0, next, r2, T0 + 120 + 72 * H, { recoverySeenAt: T0 + 120, cancellations: [c1, c2] }), 'UNAUTHORISED_TRANSITION');
    // A cancel for another recovery does not void this one.
    expect(acceptNewPairing(p0, next, r2, T0 + 120 + 72 * H, { recoverySeenAt: T0 + 120, cancellations: [c1] })).toBe(next);
  });

  it('after two cancels an escalated recovery applies at 30 days and cannot be cancelled', () => {
    const { a, p0, next } = setup();
    const { c1, c2 } = twoCancels(a, p0, next.record.pairingId);
    const esc = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'escalated', cancellations: [c1, c2], now: T0 + 200 });
    expect(MAX_CANCELS_PER_EPOCH).toBe(2);
    expectCode(() => acceptNewPairing(p0, next, esc, T0 + 200 + D.escalated - 1, { recoverySeenAt: T0 + 200 }), 'NOT_YET_VALID');
    const c3 = cancel(a, p0, esc.id, T0 + 300);
    expect(acceptNewPairing(p0, next, esc, T0 + 200 + D.escalated, { recoverySeenAt: T0 + 200, cancellations: [c3] })).toBe(next);
  });
});

describe('escalation forgeries', () => {
  function escBody(p0: PairedState, nextId: string, cancels: unknown[], now: number) {
    return {
      v: 3, type: 'pairing-transition', action: 'recover', pairingId: p0.record.pairingId, nextPairingId: nextId,
      createdAt: now, notBefore: now + D.escalated, recoveryId: null, mode: 'escalated', recoveryProof: null, cancellations: cancels,
    };
  }
  function forge(a: Actors, p0: PairedState, nextId: string, cancels: unknown[], now = T0 + 200): NostrEvent {
    return signEvent({ kind: KINDS.PAIR_TRANSITION, created_at: now, tags: [[...PROTO_TAG], ['pairing', p0.record.pairingId]], content: canonicalJson(escBody(p0, nextId, cancels, now)) }, a.identity);
  }
  function rawCancel(signer: Uint8Array, p: PairedState, recoveryId: string, now: number): NostrEvent {
    const body = { v: 3, type: 'pairing-transition', action: 'cancel_recovery', pairingId: p.record.pairingId, nextPairingId: null, createdAt: now, notBefore: null, recoveryId, mode: null, recoveryProof: null, cancellations: null };
    return signEvent({ kind: KINDS.PAIR_TRANSITION, created_at: now, tags: [[...PROTO_TAG], ['pairing', p.record.pairingId]], content: canonicalJson(body) }, signer);
  }

  it('refuses one cancel, duplicate targets, wrong signers, late or tampered cancels', () => {
    const { a, p0, next } = setup();
    const nid = next.record.pairingId;
    const { r1, c1, c2 } = twoCancels(a, p0, nid);
    const at = T0 + 200 + D.escalated;
    const opts = { recoverySeenAt: T0 + 200 };
    expectCode(() => acceptNewPairing(p0, next, forge(a, p0, nid, [c1]), at, opts), 'UNAUTHORISED_TRANSITION');
    expectCode(() => authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: nid, mode: 'escalated', cancellations: [c1] }), 'UNAUTHORISED_TRANSITION');
    const dup = cancel(a, p0, r1.id, T0 + 40);
    expectCode(() => acceptNewPairing(p0, next, forge(a, p0, nid, [c1, dup]), at, opts), 'UNAUTHORISED_TRANSITION');
    for (const k of [a.device, a.identity]) {
      const bad = rawCancel(k, p0, 'ab'.repeat(32), T0 + 50);
      expectCode(() => acceptNewPairing(p0, next, forge(a, p0, nid, [c1, bad]), at, opts), 'UNAUTHORISED_TRANSITION');
    }
    const late = cancel(a, p0, 'cd'.repeat(32), T0 + 200);
    expectCode(() => acceptNewPairing(p0, next, forge(a, p0, nid, [c1, late]), at, opts), 'UNAUTHORISED_TRANSITION');
    const tampered = { ...c2, content: c2.content.replace('cancel_recovery', 'cancel_recoverY') };
    expectCode(() => acceptNewPairing(p0, next, forge(a, p0, nid, [c1, tampered]), at, opts), 'BAD_SIGNATURE');
    expect(acceptNewPairing(p0, next, forge(a, p0, nid, [c1, c2]), at, opts)).toBe(next);
  });

  it('cancels from the previous pairing do not count after the epoch moves', () => {
    const { a, p0, next, newPhone } = setup();
    const { c1, c2 } = twoCancels(a, p0, next.record.pairingId);
    // The approver replaces the phone: next becomes current.
    const rep = authoriseTransition({ current: p0, approverSecretKey: a.approver, action: 'replace', nextPairingId: next.record.pairingId, now: T0 + 60 });
    expect(acceptNewPairing(p0, next, rep, T0 + 61)).toBe(next);
    const b = { ...a, approver: newPhone };
    const after = pair({ ...a, approver: generateSecretKey() }, next.record, T0 + 70);
    expectCode(() => authoriseRecovery({ current: next, identitySecretKey: a.identity, nextPairingId: after.record.pairingId, mode: 'escalated', cancellations: [c1, c2] }), 'UNAUTHORISED_TRANSITION');
    // Even with the new approver signing old-pairing cancels, they name the old pairing id.
    const old1 = rawCancel(b.approver, p0, 'ab'.repeat(32), T0 + 80);
    const old2 = rawCancel(b.approver, p0, 'cd'.repeat(32), T0 + 81);
    expectCode(() => acceptNewPairing(next, after, forge(a, next, after.record.pairingId, [old1, old2]), T0 + 200 + D.escalated, { recoverySeenAt: T0 + 200 }), 'UNAUTHORISED_TRANSITION');
  });
});

describe('epoch: replace and revoke void pending recoveries', () => {
  it('after replace, pending identity, code and escalated recovers are refused', () => {
    const { a, p0, next, code } = setup();
    const after = pair({ ...a, approver: generateSecretKey() }, p0.record, T0 + 55);
    const { c1, c2 } = twoCancels(a, p0, after.record.pairingId);
    const pending = [
      authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: after.record.pairingId, mode: 'identity', now: T0 + 300 }),
      authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: after.record.pairingId, mode: 'code', recoveryCode: code, now: T0 + 300 }),
      authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: after.record.pairingId, mode: 'escalated', cancellations: [c1, c2], now: T0 + 300 }),
    ];
    const rep = authoriseTransition({ current: p0, approverSecretKey: a.approver, action: 'replace', nextPairingId: next.record.pairingId, now: T0 + 60 });
    const active = acceptNewPairing(p0, next, rep, T0 + 61);
    for (const r of pending) {
      expectCode(() => acceptNewPairing(active, after, r, T0 + 300 + D.escalated, { recoverySeenAt: T0 + 300 }), 'UNAUTHORISED_TRANSITION');
    }
  });

  it('after revoke, a pending recover cannot be verified against the revoked pairing', () => {
    const { a, p0, next, code } = setup();
    const rec = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'code', recoveryCode: code, now: T0 + 100 });
    const revoke = authoriseTransition({ current: p0, approverSecretKey: a.approver, action: 'revoke', now: T0 + 110 });
    expect(applyRevocation(p0, revoke, T0 + 111)).toBeNull();
    // With nothing active, a non-epoch-0 candidate cannot be adopted with the old recover.
    expectCode(() => acceptNewPairing(null, next, rec, T0 + 100 + D.withCode, { recoverySeenAt: T0 + 100 }), 'UNAUTHORISED_TRANSITION');
  });
});

describe('path 3: replace with the old phone present', () => {
  it('applies immediately with SAS and a new code', () => {
    const { a, p0, next } = setup();
    expect(next.record.recoveryCode).not.toBeNull();
    expect(next.record.recoveryCode?.commitment).not.toBe(p0.record.recoveryCode?.commitment);
    const rep = authoriseTransition({ current: p0, approverSecretKey: a.approver, action: 'replace', nextPairingId: next.record.pairingId, now: T0 + 60 });
    expect(acceptNewPairing(p0, next, rep, T0 + 61)).toBe(next);
  });
});

describe('recovery timing', () => {
  it('rejects a clock earlier than first sight and a recovery past its window', () => {
    const { a, p0, next } = setup();
    const rec = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'identity', now: T0 + 100 });
    const nb = T0 + 100 + D.identityOnly;
    expectCode(() => acceptNewPairing(p0, next, rec, nb + 10, { recoverySeenAt: nb + 20 }), 'NOT_YET_VALID');
    expectCode(() => acceptNewPairing(p0, next, rec, nb + RECOVERY_WINDOW + 1, { recoverySeenAt: T0 + 100 }), 'EXPIRED');
  });
});

describe('recovery wrappers and size', () => {
  it('tryParseRecoveryCode and tryAuthoriseRecovery never throw', () => {
    const { a, p0, next } = setup();
    expect(tryParseRecoveryCode('nope').ok).toBe(false);
    const r = tryAuthoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'code', recoveryCode: generateRecoveryCode().code });
    expect(r.ok === false && r.code === 'RECOVERY_CODE_MISMATCH').toBe(true);
    expect(tryAuthoriseRecovery(null as never).ok).toBe(false);
  });

  it('a sealed escalated recover fits the inner size cap', () => {
    const { a, p0, next } = setup();
    const { c1, c2 } = twoCancels(a, p0, next.record.pairingId);
    const esc = authoriseRecovery({ current: p0, identitySecretKey: a.identity, nextPairingId: next.record.pairingId, mode: 'escalated', cancellations: [c1, c2], now: T0 + 200 });
    expect(JSON.stringify(esc).length).toBeLessThan(64 * 1024);
    expect(() => sealPairingEvent({ inner: esc, senderSecretKey: a.device, recipientPubkey: getPublicKey(a.approver), now: T0 + 201 })).not.toThrow();
  });

  it('bindings cover the recovery fields', () => {
    const { a, p0 } = setup();
    const changed = { ...p0.record, recoveryCode: null };
    expectCode(() => signBindingAsApprover(changed, a.identity), 'WRONG_SENDER');
    const s = { record: changed, identityBinding: p0.identityBinding, approverBinding: p0.approverBinding };
    expect(() => acceptNewPairing(null, s)).toThrow();
    expect(signBindingAsIdentity(changed, a.identity).content).toContain('"recoveryCode":null');
  });
});
