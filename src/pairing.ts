/**
 * Pairing: offer URI, approver response, short authentication string (SAS),
 * identity-bound pairing record with one approver, and authorised
 * re-pair / unpair / recovery (with an optional recovery code).
 */
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import {
  getConversationKey,
  getPublicKey,
  hmacSha256,
  nip44Decrypt,
  nip44Encrypt,
  randomBytes,
  sha256,
  sha256Hex,
  signEvent,
  verifyEvent,
  equalBytes,
} from './crypto.js';
import {
  assertExactKeys,
  assertHex64,
  assertInt,
  assertRelays,
  assertString,
  canonicalJson,
  hexToBytes,
  isHex64,
  parseJsonObject,
} from './encoding.js';
import { fail } from './errors.js';
import { recordOnce } from './replay.js';
import {
  createRecoveryCommitment,
  generateRecoveryCode,
  parseRecoveryCode,
  signRecoveryProof,
  verifyRecoveryProof,
} from './recovery.js';
import { checkKindAndProto, protoTag, singleTag } from './tags.js';
import {
  KINDS,
  PROTOCOL_ID,
  PROTOCOL_VERSION,
  URI_SCHEME,
  type EpochAnchor,
  type NostrEvent,
  type PairedState,
  type PairingOffer,
  type PairingRecord,
  type PairingTransition,
  type PendingPairing,
  type RecoveryCode,
  type RecoveryDelays,
  type RecoveryMode,
  type ReplayState,
  type TransitionAction,
} from './types.js';

/** Tolerated clock difference between the two devices, seconds. */
export const MAX_CLOCK_SKEW = 120;
export const DEFAULT_OFFER_TTL = 300;
export const MAX_OFFER_TTL = 900;
/** How long an approver-signed transition authorisation stays usable, seconds. */
export const TRANSITION_TTL = 600;
/**
 * Default recovery delays, seconds: identity key plus code 24h, identity key
 * only 72h, escalated identity-only recovery 30 days.
 */
export const DEFAULT_RECOVERY_DELAYS: Readonly<RecoveryDelays> = Object.freeze({
  withCode: 24 * 3600,
  identityOnly: 72 * 3600,
  escalated: 30 * 24 * 3600,
});
/** Minimum configurable delay for the code path (1 hour). */
export const MIN_CODE_DELAY = 3600;
/** Minimum configurable delay for the identity-only path (24 hours). */
export const MIN_IDENTITY_DELAY = 24 * 3600;
/** Maximum for any recovery delay (90 days). */
export const MAX_RECOVERY_DELAY = 90 * 24 * 3600;
/** Approver cancels per pairing after which an identity-only recovery escalates. */
export const MAX_CANCELS_PER_EPOCH = 2;
/** A recovery must be applied within this window after notBefore (7 days). */
export const RECOVERY_WINDOW = 7 * 24 * 3600;

const LABEL_MAX = 64;
const DOMAIN = `${PROTOCOL_ID}/v${PROTOCOL_VERSION}`;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

// ---------------------------------------------------------------- offer

export interface CreateOfferOptions {
  deviceSecretKey: Uint8Array;
  identityPubkey: string;
  relays: string[];
  ttlSeconds?: number;
  now?: number;
}

/** Browser side: create the offer and the URI to render as a QR code. */
export function createPairingOffer(opts: CreateOfferOptions): { offer: PairingOffer; uri: string } {
  const now = opts.now ?? nowSec();
  const ttl = opts.ttlSeconds ?? DEFAULT_OFFER_TTL;
  assertInt(ttl, 'ttlSeconds', 30, MAX_OFFER_TTL);
  const offer: PairingOffer = {
    v: PROTOCOL_VERSION,
    devicePubkey: getPublicKey(opts.deviceSecretKey),
    identityPubkey: assertHex64(opts.identityPubkey, 'identityPubkey'),
    relays: assertRelays(opts.relays),
    secret: bytesToHex(randomBytes(32)),
    expiresAt: now + ttl,
  };
  return { offer, uri: encodePairingUri(offer) };
}

export function encodePairingUri(offer: PairingOffer): string {
  const q = new URLSearchParams();
  q.set('v', String(offer.v));
  q.set('id', offer.identityPubkey);
  for (const r of offer.relays) q.append('relay', r);
  q.set('secret', offer.secret);
  q.set('exp', String(offer.expiresAt));
  return `${URI_SCHEME}${offer.devicePubkey}?${q.toString()}`;
}

/** Phone side: parse and validate a scanned URI. Rejects expired offers. */
export function parsePairingUri(uri: string, now: number = nowSec()): PairingOffer {
  if (typeof uri !== 'string' || uri.length > 2048 || !uri.startsWith(URI_SCHEME)) {
    fail('MALFORMED', 'not a companion pairing URI');
  }
  const rest = uri.slice(URI_SCHEME.length);
  const qi = rest.indexOf('?');
  if (qi < 0) fail('MALFORMED', 'missing query');
  const devicePubkey = rest.slice(0, qi);
  const q = new URLSearchParams(rest.slice(qi + 1));
  const allowed = new Set(['v', 'id', 'relay', 'secret', 'exp']);
  for (const k of q.keys()) if (!allowed.has(k)) fail('MALFORMED', `unexpected parameter "${k}"`);
  for (const k of ['v', 'id', 'secret', 'exp']) {
    if (q.getAll(k).length !== 1) fail('MALFORMED', `parameter "${k}" must appear exactly once`);
  }
  if (q.get('v') !== String(PROTOCOL_VERSION)) fail('WRONG_PROTOCOL', 'unsupported version');
  const exp = q.get('exp') as string;
  if (!/^[0-9]{1,12}$/.test(exp)) fail('MALFORMED', 'bad exp');
  const offer: PairingOffer = {
    v: PROTOCOL_VERSION,
    devicePubkey: assertHex64(devicePubkey, 'devicePubkey'),
    identityPubkey: assertHex64(q.get('id'), 'identityPubkey'),
    relays: assertRelays(q.getAll('relay')),
    secret: assertHex64(q.get('secret'), 'secret'),
    expiresAt: Number(exp),
  };
  if (offer.devicePubkey === offer.identityPubkey) fail('MALFORMED', 'device key must differ from identity key');
  if (now > offer.expiresAt) fail('EXPIRED', 'pairing offer expired');
  if (offer.expiresAt - now > MAX_OFFER_TTL + MAX_CLOCK_SKEW) fail('MALFORMED', 'offer expiry too far in the future');
  return offer;
}

// ---------------------------------------------------------------- transcript, SAS

function transcriptHash(offer: PairingOffer, approverPubkey: string, approverNonce: string, label: string): string {
  return sha256Hex(
    canonicalJson({
      domain: `${DOMAIN}/transcript`,
      identityPubkey: offer.identityPubkey,
      devicePubkey: offer.devicePubkey,
      approverPubkey,
      relays: offer.relays,
      secret: offer.secret,
      expiresAt: offer.expiresAt,
      approverNonce,
      label,
    }),
  );
}

/** Six decimal digits derived from the transcript hash. */
export function computeSas(transcriptHashHex: string): string {
  const h = sha256(utf8ToBytes(`${DOMAIN}/sas:${transcriptHashHex}`));
  const n = ((h[0] << 24) >>> 0) + (h[1] << 16) + (h[2] << 8) + h[3];
  return String(n % 1_000_000).padStart(6, '0');
}

function secretProof(offer: PairingOffer, approverPubkey: string, approverNonce: string): string {
  const msg = utf8ToBytes(
    `${DOMAIN}/pair-response|${offer.identityPubkey}|${offer.devicePubkey}|${approverPubkey}|${approverNonce}`,
  );
  return bytesToHex(hmacSha256(hexToBytes(offer.secret), msg));
}

/** Replay-ledger key that marks an offer as consumed. Derived from the secret, never the secret itself. */
export function offerLedgerKey(offer: PairingOffer): string {
  return `offer:${sha256Hex(`${DOMAIN}/offer-ledger:${offer.secret}`)}`;
}

// ---------------------------------------------------------------- pair response

export interface CreatePairResponseOptions {
  offer: PairingOffer;
  approverSecretKey: Uint8Array;
  /** Short device name shown in the extension, e.g. "Pixel 9". */
  label: string;
  now?: number;
}

/** Phone side: answer the offer. Returns the event to send and the pending state (with SAS to display). */
export function createPairResponse(opts: CreatePairResponseOptions): { event: NostrEvent; pending: PendingPairing } {
  const now = opts.now ?? nowSec();
  const { offer } = opts;
  if (now > offer.expiresAt) fail('EXPIRED', 'pairing offer expired');
  const label = assertString(opts.label, 'label', LABEL_MAX);
  const approverPubkey = getPublicKey(opts.approverSecretKey);
  if (approverPubkey === offer.devicePubkey || approverPubkey === offer.identityPubkey) {
    fail('MALFORMED', 'approver key must be distinct from device and identity keys');
  }
  const approverNonce = bytesToHex(randomBytes(32));
  const content = {
    v: PROTOCOL_VERSION,
    type: 'pair-response',
    identityPubkey: offer.identityPubkey,
    devicePubkey: offer.devicePubkey,
    approverNonce,
    label,
    proof: secretProof(offer, approverPubkey, approverNonce),
    respondedAt: now,
  };
  const ck = getConversationKey(opts.approverSecretKey, offer.devicePubkey);
  const event = signEvent(
    {
      kind: KINDS.PAIR_RESPONSE,
      created_at: now,
      tags: [protoTag(), ['p', offer.devicePubkey]],
      content: nip44Encrypt(canonicalJson(content), ck),
    },
    opts.approverSecretKey,
  );
  const th = transcriptHash(offer, approverPubkey, approverNonce, label);
  return {
    event,
    pending: { offer, approverPubkey, approverNonce, label, respondedAt: now, sas: computeSas(th), transcriptHash: th },
  };
}

export interface AcceptPairResponseOptions {
  offer: PairingOffer;
  deviceSecretKey: Uint8Array;
  event: unknown;
  /** Ledger that records the offer as consumed. Persist the returned one. */
  replay: ReplayState;
  now?: number;
}

/**
 * Browser side: verify the phone's response. Returns pending state with the SAS
 * to display. Each offer accepts exactly one valid response; any later response
 * fails with REPLAY. After a SAS mismatch or cancel, discard the pending state
 * and the offer and start a new offer.
 */
export function acceptPairResponse(opts: AcceptPairResponseOptions): { pending: PendingPairing; replay: ReplayState } {
  const now = opts.now ?? nowSec();
  const { offer } = opts;
  if (getPublicKey(opts.deviceSecretKey) !== offer.devicePubkey) fail('WRONG_RECIPIENT', 'device key does not match offer');
  if (now > offer.expiresAt + MAX_CLOCK_SKEW) fail('EXPIRED', 'pairing offer expired');
  const event = verifyEvent(opts.event);
  checkKindAndProto(event, KINDS.PAIR_RESPONSE, 'pair response');
  if (singleTag(event, 'p') !== offer.devicePubkey) fail('WRONG_RECIPIENT', 'response is addressed to another device');
  const approverPubkey = event.pubkey;
  if (approverPubkey === offer.devicePubkey || approverPubkey === offer.identityPubkey) {
    fail('MALFORMED', 'approver key must be distinct from device and identity keys');
  }
  const ledgerKey = offerLedgerKey(offer);
  if (Object.prototype.hasOwnProperty.call(opts.replay.seen, ledgerKey)) fail('REPLAY', 'offer already answered');
  const c = parseJsonObject(nip44Decrypt(event.content, getConversationKey(opts.deviceSecretKey, approverPubkey)));
  assertExactKeys(c, ['v', 'type', 'identityPubkey', 'devicePubkey', 'approverNonce', 'label', 'proof', 'respondedAt']);
  if (c.v !== PROTOCOL_VERSION || c.type !== 'pair-response') fail('MALFORMED', 'unexpected content type');
  if (c.identityPubkey !== offer.identityPubkey || c.devicePubkey !== offer.devicePubkey) {
    fail('PAIRING_MISMATCH', 'response is for a different offer');
  }
  const approverNonce = assertHex64(c.approverNonce, 'approverNonce');
  const label = assertString(c.label, 'label', LABEL_MAX);
  const respondedAt = assertInt(c.respondedAt, 'respondedAt');
  if (respondedAt > offer.expiresAt) fail('EXPIRED', 'response created after offer expiry');
  const proof = assertHex64(c.proof, 'proof');
  if (!equalBytes(hexToBytes(proof), hexToBytes(secretProof(offer, approverPubkey, approverNonce)))) {
    fail('SECRET_MISMATCH', 'responder does not know the one-time secret');
  }
  const replay = recordOnce(opts.replay, ledgerKey, offer.expiresAt + MAX_CLOCK_SKEW, now);
  const th = transcriptHash(offer, approverPubkey, approverNonce, label);
  return { pending: { offer, approverPubkey, approverNonce, label, respondedAt, sas: computeSas(th), transcriptHash: th }, replay };
}

// ---------------------------------------------------------------- record + bindings

export interface CreateRecordOptions {
  pending: PendingPairing;
  /** Must be literally `true`: the user confirmed the SAS matches on both screens. */
  sasConfirmed: boolean;
  /** For an authorised change: the pairing being replaced. */
  previous?: PairingRecord;
  /**
   * Bytes of a recovery code from generateRecoveryCode(). The record stores only
   * a salted commitment. Null or omitted: no code, and the code recovery path is
   * unavailable for this pairing.
   */
  recoveryCode?: Uint8Array | null;
  /** Override some delays. Unset ones come from `previous`, else DEFAULT_RECOVERY_DELAYS. */
  recoveryDelays?: Partial<RecoveryDelays>;
  now?: number;
}

export function createPairingRecord(opts: CreateRecordOptions): PairingRecord {
  if (opts.sasConfirmed !== true) fail('SAS_NOT_CONFIRMED', 'the short authentication string was not confirmed');
  const p = opts.pending;
  const prev = opts.previous;
  if (prev && prev.identityPubkey !== p.offer.identityPubkey) fail('PAIRING_MISMATCH', 'previous pairing is for another identity');
  const recoveryDelays: RecoveryDelays = { ...(prev ? prev.recoveryDelays : DEFAULT_RECOVERY_DELAYS), ...(opts.recoveryDelays ?? {}) };
  return validatePairingRecord({
    v: PROTOCOL_VERSION,
    pairingId: p.transcriptHash,
    identityPubkey: p.offer.identityPubkey,
    devicePubkey: p.offer.devicePubkey,
    approverPubkey: p.approverPubkey,
    relays: [...p.offer.relays],
    label: p.label,
    createdAt: opts.now ?? nowSec(),
    epoch: prev ? prev.epoch + 1 : 0,
    prevPairingId: prev ? prev.pairingId : null,
    recoveryDelays,
    recoveryCode: opts.recoveryCode == null ? null : createRecoveryCommitment(opts.recoveryCode),
  });
}

/**
 * Convenience: generate a recovery code and create the record in one call.
 * Show `recoveryCode` to the user once; never store or send it.
 */
export function createPairingRecordWithRecoveryCode(opts: Omit<CreateRecordOptions, 'recoveryCode'>): {
  record: PairingRecord;
  recoveryCode: RecoveryCode;
} {
  const { code, bytes } = generateRecoveryCode();
  try {
    return { record: createPairingRecord({ ...opts, recoveryCode: bytes }), recoveryCode: code };
  } finally {
    bytes.fill(0);
  }
}

function validateDelays(v: unknown): RecoveryDelays {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) fail('MALFORMED', 'recoveryDelays must be an object');
  const d = v as Record<string, unknown>;
  assertExactKeys(d, ['withCode', 'identityOnly', 'escalated']);
  assertInt(d.withCode, 'recoveryDelays.withCode', MIN_CODE_DELAY, MAX_RECOVERY_DELAY);
  const io = assertInt(d.identityOnly, 'recoveryDelays.identityOnly', MIN_IDENTITY_DELAY, MAX_RECOVERY_DELAY);
  assertInt(d.escalated, 'recoveryDelays.escalated', io, MAX_RECOVERY_DELAY);
  return d as unknown as RecoveryDelays;
}

export function validatePairingRecord(r: unknown): PairingRecord {
  if (r === null || typeof r !== 'object' || Array.isArray(r)) fail('MALFORMED', 'record must be an object');
  const o = r as Record<string, unknown>;
  assertExactKeys(o, [
    'v', 'pairingId', 'identityPubkey', 'devicePubkey', 'approverPubkey', 'relays', 'label',
    'createdAt', 'epoch', 'prevPairingId', 'recoveryDelays', 'recoveryCode',
  ]);
  if (o.v !== PROTOCOL_VERSION) fail('MALFORMED', 'unsupported record version');
  assertHex64(o.pairingId, 'pairingId');
  assertHex64(o.identityPubkey, 'identityPubkey');
  assertHex64(o.devicePubkey, 'devicePubkey');
  assertHex64(o.approverPubkey, 'approverPubkey');
  if (new Set([o.identityPubkey, o.devicePubkey, o.approverPubkey]).size !== 3) fail('MALFORMED', 'keys must be distinct');
  assertRelays(o.relays);
  assertString(o.label, 'label', LABEL_MAX);
  assertInt(o.createdAt, 'createdAt');
  const epoch = assertInt(o.epoch, 'epoch', 0, 1_000_000);
  if (epoch === 0 ? o.prevPairingId !== null : !isHex64(o.prevPairingId)) {
    fail('MALFORMED', 'prevPairingId must be null at epoch 0 and a pairing id otherwise');
  }
  validateDelays(o.recoveryDelays);
  if (o.recoveryCode !== null) {
    const c = o.recoveryCode;
    if (c === null || typeof c !== 'object' || Array.isArray(c)) fail('MALFORMED', 'recoveryCode must be an object or null');
    assertExactKeys(c as Record<string, unknown>, ['commitment', 'salt']);
    assertHex64((c as Record<string, unknown>).commitment, 'recoveryCode.commitment');
    assertHex64((c as Record<string, unknown>).salt, 'recoveryCode.salt');
  }
  return o as unknown as PairingRecord;
}

function bindingEvent(record: PairingRecord, secretKey: Uint8Array, now: number): NostrEvent {
  return signEvent(
    { kind: KINDS.PAIR_BINDING, created_at: now, tags: [protoTag(), ['pairing', record.pairingId]], content: canonicalJson(record) },
    secretKey,
  );
}

/**
 * Extension side: the user's identity key signs the record. This is what makes
 * the approver mandatory. The result is an inner event: send it only inside
 * sealPairingEvent.
 */
export function signBindingAsIdentity(record: PairingRecord, identitySecretKey: Uint8Array, now: number = nowSec()): NostrEvent {
  validatePairingRecord(record);
  if (getPublicKey(identitySecretKey) !== record.identityPubkey) fail('WRONG_SENDER', 'not the identity key of this record');
  return bindingEvent(record, identitySecretKey, now);
}

/** Phone side: the approver key countersigns the record. Inner event: send it sealed. */
export function signBindingAsApprover(record: PairingRecord, approverSecretKey: Uint8Array, now: number = nowSec()): NostrEvent {
  validatePairingRecord(record);
  if (getPublicKey(approverSecretKey) !== record.approverPubkey) fail('WRONG_SENDER', 'not the approver key of this record');
  return bindingEvent(record, approverSecretKey, now);
}

function checkBinding(ev: unknown, record: PairingRecord, signer: string): void {
  const e = verifyEvent(ev);
  checkKindAndProto(e, KINDS.PAIR_BINDING, 'pairing binding');
  if (e.pubkey !== signer) fail('WRONG_SENDER', 'binding signed by an unexpected key');
  if (e.content !== canonicalJson(record)) fail('PAIRING_MISMATCH', 'binding does not cover this record');
  if (singleTag(e, 'pairing') !== record.pairingId) fail('PAIRING_MISMATCH', 'binding tag mismatch');
}

/** Verify a full paired state: record shape, the identity signature and the approver signature. */
export function verifyPairedState(state: PairedState): PairedState {
  if (state === null || typeof state !== 'object') fail('MALFORMED', 'paired state must be an object');
  const record = validatePairingRecord(state.record);
  checkBinding(state.identityBinding, record, record.identityPubkey);
  checkBinding(state.approverBinding, record, record.approverPubkey);
  return state;
}

// ---------------------------------------------------------------- transitions

const NEEDS_NEXT: ReadonlySet<TransitionAction> = new Set(['replace', 'recover']);
const ACTIONS: ReadonlySet<string> = new Set(['revoke', 'replace', 'recover', 'cancel_recovery']);
const MODES: ReadonlySet<string> = new Set(['code', 'identity', 'escalated']);
const TRANSITION_KEYS = ['v', 'type', 'action', 'pairingId', 'nextPairingId', 'createdAt', 'notBefore', 'recoveryId', 'mode', 'recoveryProof', 'cancellations'];

function delayFor(rec: PairingRecord, mode: RecoveryMode): number {
  if (mode === 'code') return rec.recoveryDelays.withCode;
  if (mode === 'identity') return rec.recoveryDelays.identityOnly;
  return rec.recoveryDelays.escalated;
}

function transitionEvent(rec: PairingRecord, t: PairingTransition, sk: Uint8Array): NostrEvent {
  return signEvent(
    { kind: KINDS.PAIR_TRANSITION, created_at: t.createdAt, tags: [protoTag(), ['pairing', rec.pairingId]], content: canonicalJson(t) },
    sk,
  );
}

export interface AuthoriseTransitionOptions {
  current: PairedState;
  approverSecretKey: Uint8Array;
  /** revoke, replace or cancel_recovery. "recover" is signed by the identity key, see authoriseRecovery. */
  action: Exclude<TransitionAction, 'recover'>;
  /** Required for replace: the pairing id of the next record. */
  nextPairingId?: string;
  /** Required for cancel_recovery: the event id of an identity-mode recover transition. */
  recoveryId?: string;
  now?: number;
}

/** Phone side: the approver authorises a change. Inner event: send it sealed. */
export function authoriseTransition(opts: AuthoriseTransitionOptions): NostrEvent {
  const now = opts.now ?? nowSec();
  const rec = verifyPairedState(opts.current).record;
  if (getPublicKey(opts.approverSecretKey) !== rec.approverPubkey) fail('WRONG_SENDER', 'only the approver can authorise');
  const action = opts.action;
  if (!ACTIONS.has(action) || (action as string) === 'recover') fail('MALFORMED', 'unknown action');
  const next = NEEDS_NEXT.has(action) ? assertHex64(opts.nextPairingId, 'nextPairingId') : null;
  if (!NEEDS_NEXT.has(action) && opts.nextPairingId !== undefined) fail('MALFORMED', `${action} takes no nextPairingId`);
  const recoveryId = action === 'cancel_recovery' ? assertHex64(opts.recoveryId, 'recoveryId') : null;
  if (action !== 'cancel_recovery' && opts.recoveryId !== undefined) fail('MALFORMED', `${action} takes no recoveryId`);
  const t: PairingTransition = {
    v: PROTOCOL_VERSION,
    type: 'pairing-transition',
    action,
    pairingId: rec.pairingId,
    nextPairingId: next,
    createdAt: now,
    notBefore: null,
    recoveryId,
    mode: null,
    recoveryProof: null,
    cancellations: null,
  };
  return transitionEvent(rec, t, opts.approverSecretKey);
}

export interface AuthoriseRecoveryOptions {
  current: PairedState;
  identitySecretKey: Uint8Array;
  /** Pairing id of the replacement (typically a new phone paired with SAS). */
  nextPairingId: string;
  /**
   * "code": identity key plus recovery code; cannot be cancelled.
   * "identity": identity key only; the approver may cancel.
   * "escalated": identity key only, carrying MAX_CANCELS_PER_EPOCH approver cancels; cannot be cancelled.
   */
  mode: RecoveryMode;
  /** mode "code": the code as typed by the user, or its bytes. Never sent: only a proof is. */
  recoveryCode?: string | Uint8Array;
  /** mode "escalated": the approver-signed cancel_recovery events for this pairing. */
  cancellations?: unknown[];
  now?: number;
}

/**
 * Lost-phone path: the identity key schedules a replacement that takes effect
 * after the delay the record fixes for `mode`. Only an identity-mode recovery
 * can be cancelled by the approver.
 */
export function authoriseRecovery(opts: AuthoriseRecoveryOptions): NostrEvent {
  const now = opts.now ?? nowSec();
  const rec = verifyPairedState(opts.current).record;
  if (getPublicKey(opts.identitySecretKey) !== rec.identityPubkey) fail('WRONG_SENDER', 'only the identity key can start recovery');
  const mode = opts.mode;
  if (typeof mode !== 'string' || !MODES.has(mode)) fail('MALFORMED', 'mode must be code, identity or escalated');
  const nextPairingId = assertHex64(opts.nextPairingId, 'nextPairingId');
  const notBefore = now + delayFor(rec, mode);
  let recoveryProof: string | null = null;
  let cancellations: NostrEvent[] | null = null;
  if (mode === 'code') {
    if (rec.recoveryCode === null) fail('RECOVERY_UNAVAILABLE', 'this pairing has no recovery code');
    const input = opts.recoveryCode;
    if (input === undefined) fail('MALFORMED', 'mode "code" needs recoveryCode');
    const bytes = typeof input === 'string' ? parseRecoveryCode(input) : input;
    try {
      recoveryProof = signRecoveryProof(bytes, rec.recoveryCode, {
        pairingId: rec.pairingId,
        nextPairingId,
        createdAt: now,
        notBefore,
        identityPubkey: rec.identityPubkey,
      });
    } finally {
      // Wipe the parsed copy even when the code does not match.
      if (typeof input === 'string') bytes.fill(0);
    }
  } else if (opts.recoveryCode !== undefined) {
    fail('MALFORMED', `mode "${mode}" takes no recoveryCode`);
  }
  if (mode === 'escalated') {
    cancellations = checkEscalation(rec, opts.cancellations, now);
  } else if (opts.cancellations !== undefined) {
    fail('MALFORMED', `mode "${mode}" takes no cancellations`);
  }
  const t: PairingTransition = {
    v: PROTOCOL_VERSION,
    type: 'pairing-transition',
    action: 'recover',
    pairingId: rec.pairingId,
    nextPairingId,
    createdAt: now,
    notBefore,
    recoveryId: null,
    mode,
    recoveryProof,
    cancellations,
  };
  return transitionEvent(rec, t, opts.identitySecretKey);
}

/** Parse transition content and check fields common to every action. Does not check the signer. */
function parseTransition(rec: PairingRecord, e: NostrEvent): PairingTransition {
  checkKindAndProto(e, KINDS.PAIR_TRANSITION, 'pairing transition');
  const c = parseJsonObject(e.content);
  assertExactKeys(c, TRANSITION_KEYS);
  if (c.v !== PROTOCOL_VERSION || c.type !== 'pairing-transition') fail('MALFORMED', 'unexpected content type');
  if (typeof c.action !== 'string' || !ACTIONS.has(c.action)) fail('MALFORMED', 'unknown action');
  const action = c.action as TransitionAction;
  if (c.pairingId !== rec.pairingId || singleTag(e, 'pairing') !== rec.pairingId) {
    fail('UNAUTHORISED_TRANSITION', 'transition is for a different pairing');
  }
  if (NEEDS_NEXT.has(action)) assertHex64(c.nextPairingId, 'nextPairingId');
  else if (c.nextPairingId !== null) fail('MALFORMED', `${action} must have null nextPairingId`);
  if (action === 'cancel_recovery') assertHex64(c.recoveryId, 'recoveryId');
  else if (c.recoveryId !== null) fail('MALFORMED', `${action} must have null recoveryId`);
  const createdAt = assertInt(c.createdAt, 'createdAt');
  if (createdAt !== e.created_at) fail('MALFORMED', 'created_at mismatch');
  if (action === 'recover') {
    if (typeof c.mode !== 'string' || !MODES.has(c.mode)) fail('MALFORMED', 'recover needs a mode');
    assertInt(c.notBefore, 'notBefore');
    if (c.mode !== 'code' && c.recoveryProof !== null) fail('MALFORMED', 'only mode "code" carries a recoveryProof');
    if (c.mode !== 'escalated' && c.cancellations !== null) fail('MALFORMED', 'only mode "escalated" carries cancellations');
  } else if (c.notBefore !== null || c.mode !== null || c.recoveryProof !== null || c.cancellations !== null) {
    fail('MALFORMED', `${action} must have null notBefore, mode, recoveryProof and cancellations`);
  }
  return c as unknown as PairingTransition;
}

/** A cancel_recovery signed by this record's approver, for this pairing. */
function verifyCancelEvent(rec: PairingRecord, ev: unknown): { t: PairingTransition; event: NostrEvent } {
  const e = verifyEvent(ev);
  const t = parseTransition(rec, e);
  if (t.action !== 'cancel_recovery') fail('UNAUTHORISED_TRANSITION', 'not a cancel_recovery');
  if (e.pubkey !== rec.approverPubkey) fail('UNAUTHORISED_TRANSITION', 'cancel not signed by the approver');
  return { t, event: e };
}

/**
 * The escalation proof: exactly MAX_CANCELS_PER_EPOCH approver-signed cancels
 * for this pairing, naming distinct recoveries, all created before `before`.
 * Only the approver can sign a cancel, so a cancel is taken at face value.
 */
function checkEscalation(rec: PairingRecord, cancels: unknown, before: number): NostrEvent[] {
  if (!Array.isArray(cancels) || cancels.length !== MAX_CANCELS_PER_EPOCH) {
    fail('UNAUTHORISED_TRANSITION', `an escalated recovery needs exactly ${MAX_CANCELS_PER_EPOCH} approver cancels`);
  }
  const ids = new Set<string>();
  const out: NostrEvent[] = [];
  for (const c of cancels) {
    const { t, event } = verifyCancelEvent(rec, c);
    if (t.createdAt >= before) fail('UNAUTHORISED_TRANSITION', 'cancel created after the escalated recovery');
    ids.add(t.recoveryId as string);
    out.push(event);
  }
  if (ids.size !== out.length) fail('UNAUTHORISED_TRANSITION', 'cancels must name distinct recoveries');
  return out;
}

function verifyTransitionEvent(current: PairedState, authorisation: unknown, now: number): { t: PairingTransition; event: NostrEvent } {
  const rec = verifyPairedState(current).record;
  const e = verifyEvent(authorisation);
  const t = parseTransition(rec, e);
  if (t.action === 'recover') {
    if (e.pubkey !== rec.identityPubkey) fail('UNAUTHORISED_TRANSITION', 'recovery not signed by the identity key');
  } else if (e.pubkey !== rec.approverPubkey) {
    fail('UNAUTHORISED_TRANSITION', 'transition not signed by the approver');
  }
  if (t.createdAt > now + MAX_CLOCK_SKEW) fail('NOT_YET_VALID', 'transition from the future');
  if (t.action === 'recover') {
    const mode = t.mode as RecoveryMode;
    const nb = t.notBefore as number;
    const delay = nb - t.createdAt;
    if (delay < delayFor(rec, mode)) fail('UNAUTHORISED_TRANSITION', 'recovery delay shorter than the record allows');
    if (delay > MAX_RECOVERY_DELAY) fail('MALFORMED', 'recovery delay too long');
    if (mode === 'code') {
      if (rec.recoveryCode === null) fail('RECOVERY_UNAVAILABLE', 'this pairing has no recovery code');
      const ok = verifyRecoveryProof(t.recoveryProof, rec.recoveryCode, {
        pairingId: rec.pairingId,
        nextPairingId: t.nextPairingId as string,
        createdAt: t.createdAt,
        notBefore: nb,
        identityPubkey: rec.identityPubkey,
      });
      if (!ok) fail('UNAUTHORISED_TRANSITION', 'recovery proof does not open the recovery code commitment');
    } else if (mode === 'escalated') {
      checkEscalation(rec, t.cancellations, t.createdAt);
    }
    if (now > nb + RECOVERY_WINDOW) fail('EXPIRED', 'recovery window passed');
  } else if (t.action !== 'cancel_recovery' && now > t.createdAt + TRANSITION_TTL) {
    // A cancellation stays valid for as long as the recovery it cancels.
    fail('EXPIRED', 'transition authorisation expired');
  }
  return { t, event: e };
}

/** Verify a transition authorisation (inner event) against the current pairing. */
export function verifyTransition(current: PairedState, authorisation: unknown, now: number = nowSec()): PairingTransition {
  return verifyTransitionEvent(current, authorisation, now).t;
}

export interface AcceptNewPairingOptions {
  /** Latest epoch anchor (see openEpochAnchor). Authoritative only when `current` is null or names the same pairing. */
  anchor?: EpochAnchor | null;
  /**
   * cancel_recovery transitions seen so far. Invalid ones are ignored. Only an
   * identity-mode recover can be cancelled: for "code" and "escalated" these
   * are ignored.
   */
  cancellations?: unknown[];
  /**
   * Required to apply a `recover`: the local time this device first saw and
   * verified the recover event. Persist it before acting. The delay is counted
   * from here, because the identity key chooses `createdAt` and could backdate it.
   */
  recoverySeenAt?: number;
}

/**
 * Decide whether `candidate` may become the active pairing.
 * - With no local state, the anchor is authoritative. With local state, an anchor
 *   is used only if it names the same pairing (e.g. to report it revoked);
 *   any other anchor is ignored, since the identity key alone can mint one.
 * - Restoring the exact active pairing is always allowed.
 * - Nothing active: epoch 0, or (after an anchored revoke) a chain from the revoked pairing.
 * - Otherwise a `replace` from the approver, or a matured `recover` from the
 *   identity key, naming the candidate is required, and the candidate must chain.
 */
export function acceptNewPairing(
  current: PairedState | null,
  candidate: PairedState,
  authorisation?: unknown,
  now: number = nowSec(),
  options: AcceptNewPairingOptions = {},
): PairedState {
  const next = verifyPairedState(candidate).record;
  let effective = current === null ? null : verifyPairedState(current);
  let revoked: PairingRecord | null = null;
  const anchor = options.anchor ?? null;
  if (anchor) {
    const anchored = verifyPairedState(anchor.paired).record;
    if (anchored.identityPubkey !== next.identityPubkey) fail('UNAUTHORISED_TRANSITION', 'anchor is for another identity');
    // The anchor is identity-signed only, so it can never outrank a verified
    // local pairing: anyone holding the identity key could mint one. With local
    // state it may only report the status of that same pairing.
    if (effective === null || anchored.pairingId === effective.record.pairingId) {
      if (anchor.status === 'active') effective = anchor.paired;
      else if (anchor.status === 'revoked') {
        effective = null;
        revoked = anchored;
      } else fail('MALFORMED', 'bad anchor status');
    }
  }
  if (effective === null) {
    if (revoked) {
      if (next.identityPubkey !== revoked.identityPubkey || next.prevPairingId !== revoked.pairingId || next.epoch !== revoked.epoch + 1) {
        fail('UNAUTHORISED_TRANSITION', 'after a revoke the next pairing must chain from the revoked one');
      }
      return candidate;
    }
    if (next.epoch !== 0 || next.prevPairingId !== null) fail('UNAUTHORISED_TRANSITION', 'no current pairing to chain from');
    return candidate;
  }
  const cur = effective.record;
  if (next.pairingId === cur.pairingId && canonicalJson(next) === canonicalJson(cur)) return candidate;
  if (next.epoch <= cur.epoch) fail('UNAUTHORISED_TRANSITION', 'candidate epoch is not newer than the current pairing');
  if (authorisation === undefined) fail('UNAUTHORISED_TRANSITION', 'a change requires an authorisation');
  const { t, event } = verifyTransitionEvent(effective, authorisation, now);
  if (!NEEDS_NEXT.has(t.action) || t.nextPairingId !== next.pairingId) {
    fail('UNAUTHORISED_TRANSITION', 'authorisation does not name this replacement');
  }
  if (next.identityPubkey !== cur.identityPubkey) fail('UNAUTHORISED_TRANSITION', 'identity changed');
  if (next.prevPairingId !== cur.pairingId || next.epoch !== cur.epoch + 1) {
    fail('UNAUTHORISED_TRANSITION', 'replacement does not chain from the current pairing');
  }
  if (t.action === 'recover') {
    const nb = t.notBefore as number;
    if (now < nb) fail('NOT_YET_VALID', 'recovery delay has not passed');
    const seenAt = options.recoverySeenAt;
    if (seenAt === undefined) fail('MALFORMED', 'recover needs recoverySeenAt');
    assertInt(seenAt, 'recoverySeenAt');
    if (seenAt < t.createdAt - MAX_CLOCK_SKEW) fail('MALFORMED', 'recoverySeenAt before the recovery was created');
    if (now < seenAt) fail('NOT_YET_VALID', 'clock is earlier than when the recovery was first seen');
    if (now < seenAt + (nb - t.createdAt)) fail('NOT_YET_VALID', 'recovery delay has not passed since it was first seen');
    if (t.mode === 'identity') {
      for (const c of options.cancellations ?? []) {
        let ct: PairingTransition;
        try {
          ct = verifyCancelEvent(cur, c).t;
        } catch {
          continue;
        }
        if (ct.recoveryId === event.id && ct.createdAt < nb) {
          fail('UNAUTHORISED_TRANSITION', 'recovery was cancelled by the approver');
        }
      }
    }
  }
  return candidate;
}

/** Unpair. Returns null (no active pairing) only with a valid "revoke" from the approver. */
export function applyRevocation(current: PairedState, authorisation: unknown, now: number = nowSec()): null {
  const t = verifyTransition(current, authorisation, now);
  if (t.action !== 'revoke') fail('UNAUTHORISED_TRANSITION', 'authorisation is not a revoke');
  return null;
}

// ---------------------------------------------------------------- epoch anchor

export interface CreateEpochAnchorOptions {
  paired: PairedState;
  status: 'active' | 'revoked';
  identitySecretKey: Uint8Array;
  now?: number;
}

/**
 * Identity-signed addressable record of the latest pairing, NIP-44 encrypted to
 * the identity's own key. Publish it to the user's relays after every change so
 * a wiped extension cannot silently restart at epoch 0. The library does no I/O.
 */
export function createEpochAnchor(opts: CreateEpochAnchorOptions): NostrEvent {
  const rec = verifyPairedState(opts.paired).record;
  const me = getPublicKey(opts.identitySecretKey);
  if (me !== rec.identityPubkey) fail('WRONG_SENDER', 'not the identity key of this pairing');
  if (opts.status !== 'active' && opts.status !== 'revoked') fail('MALFORMED', 'bad anchor status');
  const ck = getConversationKey(opts.identitySecretKey, me);
  return signEvent(
    {
      kind: KINDS.EPOCH_ANCHOR,
      created_at: opts.now ?? nowSec(),
      tags: [protoTag(), ['d', PROTOCOL_ID]],
      content: nip44Encrypt(canonicalJson({ v: PROTOCOL_VERSION, status: opts.status, paired: opts.paired }), ck),
    },
    opts.identitySecretKey,
  );
}

/** Verify and decrypt an epoch anchor. Only the identity owner can read it. */
export function openEpochAnchor(event: unknown, identitySecretKey: Uint8Array): EpochAnchor {
  const e = verifyEvent(event);
  checkKindAndProto(e, KINDS.EPOCH_ANCHOR, 'epoch anchor');
  const me = getPublicKey(identitySecretKey);
  if (e.pubkey !== me) fail('WRONG_SENDER', 'anchor not signed by this identity');
  if (singleTag(e, 'd') !== PROTOCOL_ID) fail('MALFORMED', 'bad anchor d tag');
  const c = parseJsonObject(nip44Decrypt(e.content, getConversationKey(identitySecretKey, me)));
  assertExactKeys(c, ['v', 'status', 'paired']);
  if (c.v !== PROTOCOL_VERSION) fail('MALFORMED', 'unsupported anchor version');
  if (c.status !== 'active' && c.status !== 'revoked') fail('MALFORMED', 'bad anchor status');
  const paired = verifyPairedState(c.paired as PairedState);
  if (paired.record.identityPubkey !== me) fail('PAIRING_MISMATCH', 'anchor holds another identity');
  return { status: c.status, paired, createdAt: e.created_at };
}

/** Pick the newest valid anchor (created_at, then epoch). Invalid events are skipped. */
export function latestEpochAnchor(events: unknown[], identitySecretKey: Uint8Array): EpochAnchor | null {
  let best: EpochAnchor | null = null;
  for (const ev of events) {
    let a: EpochAnchor;
    try {
      a = openEpochAnchor(ev, identitySecretKey);
    } catch {
      continue;
    }
    if (
      best === null ||
      a.createdAt > best.createdAt ||
      (a.createdAt === best.createdAt && a.paired.record.epoch > best.paired.record.epoch)
    ) {
      best = a;
    }
  }
  return best;
}
