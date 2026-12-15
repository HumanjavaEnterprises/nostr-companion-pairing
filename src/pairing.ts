/**
 * Pairing: offer URI, approver response, short authentication string (SAS),
 * identity-bound pairing record, approver membership, and authorised
 * re-pair / unpair / recovery.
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
import { checkKindAndProto, protoTag, singleTag } from './tags.js';
import {
  KINDS,
  MAX_APPROVERS,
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
  type ReplayState,
  type TransitionAction,
} from './types.js';

/** Tolerated clock difference between the two devices, seconds. */
export const MAX_CLOCK_SKEW = 120;
export const DEFAULT_OFFER_TTL = 300;
export const MAX_OFFER_TTL = 900;
/** How long an approver-signed transition authorisation stays usable, seconds. */
export const TRANSITION_TTL = 600;
/** Default delay before an identity-only recovery may be applied (72 hours). */
export const RECOVERY_DELAY = 72 * 3600;
/** Minimum delay for an identity-only recovery (24 hours). */
export const MIN_RECOVERY_DELAY = 24 * 3600;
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
   * "replace" (default): the new approver becomes the only approver.
   * "add_approver": the new approver is appended to `previous.approverPubkeys`; the device must not change.
   */
  mode?: 'replace' | 'add_approver';
  now?: number;
}

export function createPairingRecord(opts: CreateRecordOptions): PairingRecord {
  if (opts.sasConfirmed !== true) fail('SAS_NOT_CONFIRMED', 'the short authentication string was not confirmed');
  const p = opts.pending;
  const prev = opts.previous;
  const mode = opts.mode ?? 'replace';
  if (mode !== 'replace' && mode !== 'add_approver') fail('MALFORMED', 'unknown mode');
  if (prev && prev.identityPubkey !== p.offer.identityPubkey) fail('PAIRING_MISMATCH', 'previous pairing is for another identity');
  let approverPubkeys = [p.approverPubkey];
  if (mode === 'add_approver') {
    if (!prev) fail('MALFORMED', 'add_approver needs the previous record');
    if (prev.devicePubkey !== p.offer.devicePubkey) fail('PAIRING_MISMATCH', 'add_approver must keep the device key');
    if (prev.approverPubkeys.includes(p.approverPubkey)) fail('MALFORMED', 'approver already enrolled');
    if (prev.approverPubkeys.length >= MAX_APPROVERS) fail('MALFORMED', `at most ${MAX_APPROVERS} approvers`);
    approverPubkeys = [...prev.approverPubkeys, p.approverPubkey];
  }
  return validatePairingRecord({
    v: PROTOCOL_VERSION,
    pairingId: p.transcriptHash,
    identityPubkey: p.offer.identityPubkey,
    devicePubkey: p.offer.devicePubkey,
    approverPubkeys,
    relays: [...p.offer.relays],
    label: p.label,
    createdAt: opts.now ?? nowSec(),
    epoch: prev ? prev.epoch + 1 : 0,
    prevPairingId: prev ? prev.pairingId : null,
  });
}

export interface RemoveApproverOptions {
  previous: PairingRecord;
  approverPubkey: string;
  now?: number;
}

/** Next record with one approver removed (no SAS needed: no new key enters). */
export function createRecordWithoutApprover(opts: RemoveApproverOptions): PairingRecord {
  const prev = validatePairingRecord(opts.previous);
  if (!prev.approverPubkeys.includes(opts.approverPubkey)) fail('MALFORMED', 'approver is not enrolled');
  const approverPubkeys = prev.approverPubkeys.filter((k) => k !== opts.approverPubkey);
  if (approverPubkeys.length === 0) fail('MALFORMED', 'cannot remove the last approver; use revoke');
  const createdAt = opts.now ?? nowSec();
  const pairingId = sha256Hex(
    canonicalJson({ domain: `${DOMAIN}/membership`, prevPairingId: prev.pairingId, approverPubkeys, createdAt }),
  );
  return validatePairingRecord({
    ...prev,
    approverPubkeys,
    pairingId,
    createdAt,
    epoch: prev.epoch + 1,
    prevPairingId: prev.pairingId,
  });
}

export function validatePairingRecord(r: unknown): PairingRecord {
  if (r === null || typeof r !== 'object' || Array.isArray(r)) fail('MALFORMED', 'record must be an object');
  const o = r as Record<string, unknown>;
  assertExactKeys(o, ['v', 'pairingId', 'identityPubkey', 'devicePubkey', 'approverPubkeys', 'relays', 'label', 'createdAt', 'epoch', 'prevPairingId']);
  if (o.v !== PROTOCOL_VERSION) fail('MALFORMED', 'unsupported record version');
  assertHex64(o.pairingId, 'pairingId');
  assertHex64(o.identityPubkey, 'identityPubkey');
  assertHex64(o.devicePubkey, 'devicePubkey');
  const ap = o.approverPubkeys;
  if (!Array.isArray(ap) || ap.length < 1 || ap.length > MAX_APPROVERS) fail('MALFORMED', `approverPubkeys must hold 1..${MAX_APPROVERS} keys`);
  for (const k of ap) assertHex64(k, 'approverPubkey');
  if (new Set([o.identityPubkey, o.devicePubkey, ...ap]).size !== ap.length + 2) fail('MALFORMED', 'keys must be distinct');
  assertRelays(o.relays);
  assertString(o.label, 'label', LABEL_MAX);
  assertInt(o.createdAt, 'createdAt');
  const epoch = assertInt(o.epoch, 'epoch', 0, 1_000_000);
  if (epoch === 0 ? o.prevPairingId !== null : !isHex64(o.prevPairingId)) {
    fail('MALFORMED', 'prevPairingId must be null at epoch 0 and a pairing id otherwise');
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

/** Phone side: an enrolled approver key countersigns the record. Inner event: send it sealed. */
export function signBindingAsApprover(record: PairingRecord, approverSecretKey: Uint8Array, now: number = nowSec()): NostrEvent {
  validatePairingRecord(record);
  if (!record.approverPubkeys.includes(getPublicKey(approverSecretKey))) fail('WRONG_SENDER', 'not an approver key of this record');
  return bindingEvent(record, approverSecretKey, now);
}

function checkBinding(ev: unknown, record: PairingRecord, signer: string): void {
  const e = verifyEvent(ev);
  checkKindAndProto(e, KINDS.PAIR_BINDING, 'pairing binding');
  if (e.pubkey !== signer) fail('WRONG_SENDER', 'binding signed by an unexpected key');
  if (e.content !== canonicalJson(record)) fail('PAIRING_MISMATCH', 'binding does not cover this record');
  if (singleTag(e, 'pairing') !== record.pairingId) fail('PAIRING_MISMATCH', 'binding tag mismatch');
}

/** Verify a full paired state: record shape, the identity signature and one signature per approver. */
export function verifyPairedState(state: PairedState): PairedState {
  if (state === null || typeof state !== 'object') fail('MALFORMED', 'paired state must be an object');
  const record = validatePairingRecord(state.record);
  checkBinding(state.identityBinding, record, record.identityPubkey);
  if (!Array.isArray(state.approverBindings) || state.approverBindings.length !== record.approverPubkeys.length) {
    fail('MALFORMED', 'need exactly one approver binding per approver');
  }
  record.approverPubkeys.forEach((k, i) => checkBinding(state.approverBindings[i], record, k));
  return state;
}

// ---------------------------------------------------------------- transitions

const NEEDS_NEXT: ReadonlySet<TransitionAction> = new Set(['replace', 'add_approver', 'revoke_approver', 'recover']);
const ACTIONS: ReadonlySet<string> = new Set(['revoke', 'replace', 'add_approver', 'revoke_approver', 'recover', 'cancel_recovery']);

function transitionEvent(rec: PairingRecord, t: PairingTransition, sk: Uint8Array): NostrEvent {
  return signEvent(
    { kind: KINDS.PAIR_TRANSITION, created_at: t.createdAt, tags: [protoTag(), ['pairing', rec.pairingId]], content: canonicalJson(t) },
    sk,
  );
}

export interface AuthoriseTransitionOptions {
  current: PairedState;
  approverSecretKey: Uint8Array;
  /** Any action except "recover" (which is signed by the identity key, see authoriseRecovery). */
  action: Exclude<TransitionAction, 'recover'>;
  /** Required for replace, add_approver and revoke_approver: the pairing id of the next record. */
  nextPairingId?: string;
  /** Required for cancel_recovery: the event id of the recover transition. */
  recoveryId?: string;
  now?: number;
}

/** Phone side: an ENROLLED approver authorises a change. Inner event: send it sealed. */
export function authoriseTransition(opts: AuthoriseTransitionOptions): NostrEvent {
  const now = opts.now ?? nowSec();
  const rec = verifyPairedState(opts.current).record;
  if (!rec.approverPubkeys.includes(getPublicKey(opts.approverSecretKey))) fail('WRONG_SENDER', 'only an enrolled approver can authorise');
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
  };
  return transitionEvent(rec, t, opts.approverSecretKey);
}

export interface AuthoriseRecoveryOptions {
  current: PairedState;
  identitySecretKey: Uint8Array;
  /** Pairing id of the replacement (typically a new phone paired with SAS). */
  nextPairingId: string;
  /** Seconds until the recovery may be applied. Default RECOVERY_DELAY, minimum MIN_RECOVERY_DELAY. */
  delaySeconds?: number;
  now?: number;
}

/**
 * Lost-phone path: the identity key alone schedules a replacement that takes
 * effect only after a delay. Any enrolled approver can cancel it before then.
 */
export function authoriseRecovery(opts: AuthoriseRecoveryOptions): NostrEvent {
  const now = opts.now ?? nowSec();
  const rec = verifyPairedState(opts.current).record;
  if (getPublicKey(opts.identitySecretKey) !== rec.identityPubkey) fail('WRONG_SENDER', 'only the identity key can start recovery');
  const delay = assertInt(opts.delaySeconds ?? RECOVERY_DELAY, 'delaySeconds', MIN_RECOVERY_DELAY, 30 * 24 * 3600);
  const t: PairingTransition = {
    v: PROTOCOL_VERSION,
    type: 'pairing-transition',
    action: 'recover',
    pairingId: rec.pairingId,
    nextPairingId: assertHex64(opts.nextPairingId, 'nextPairingId'),
    createdAt: now,
    notBefore: now + delay,
    recoveryId: null,
  };
  return transitionEvent(rec, t, opts.identitySecretKey);
}

function verifyTransitionEvent(current: PairedState, authorisation: unknown, now: number): { t: PairingTransition; event: NostrEvent } {
  const rec = verifyPairedState(current).record;
  const e = verifyEvent(authorisation);
  checkKindAndProto(e, KINDS.PAIR_TRANSITION, 'pairing transition');
  const c = parseJsonObject(e.content);
  assertExactKeys(c, ['v', 'type', 'action', 'pairingId', 'nextPairingId', 'createdAt', 'notBefore', 'recoveryId']);
  if (c.v !== PROTOCOL_VERSION || c.type !== 'pairing-transition') fail('MALFORMED', 'unexpected content type');
  if (typeof c.action !== 'string' || !ACTIONS.has(c.action)) fail('MALFORMED', 'unknown action');
  const action = c.action as TransitionAction;
  if (action === 'recover') {
    if (e.pubkey !== rec.identityPubkey) fail('UNAUTHORISED_TRANSITION', 'recovery not signed by the identity key');
  } else if (!rec.approverPubkeys.includes(e.pubkey)) {
    fail('UNAUTHORISED_TRANSITION', 'transition not signed by an enrolled approver');
  }
  if (c.pairingId !== rec.pairingId || singleTag(e, 'pairing') !== rec.pairingId) {
    fail('UNAUTHORISED_TRANSITION', 'transition is for a different pairing');
  }
  if (NEEDS_NEXT.has(action)) assertHex64(c.nextPairingId, 'nextPairingId');
  else if (c.nextPairingId !== null) fail('MALFORMED', `${action} must have null nextPairingId`);
  if (action === 'cancel_recovery') assertHex64(c.recoveryId, 'recoveryId');
  else if (c.recoveryId !== null) fail('MALFORMED', `${action} must have null recoveryId`);
  const createdAt = assertInt(c.createdAt, 'createdAt');
  if (createdAt !== e.created_at) fail('MALFORMED', 'created_at mismatch');
  if (createdAt > now + MAX_CLOCK_SKEW) fail('NOT_YET_VALID', 'transition from the future');
  if (action === 'recover') {
    const nb = assertInt(c.notBefore, 'notBefore');
    if (nb - createdAt < MIN_RECOVERY_DELAY) fail('MALFORMED', 'recovery delay too short');
    if (now > nb + RECOVERY_WINDOW) fail('EXPIRED', 'recovery window passed');
  } else {
    if (c.notBefore !== null) fail('MALFORMED', `${action} must have null notBefore`);
    // A cancellation stays valid for as long as the recovery it cancels.
    if (action !== 'cancel_recovery' && now > createdAt + TRANSITION_TTL) fail('EXPIRED', 'transition authorisation expired');
  }
  return { t: c as unknown as PairingTransition, event: e };
}

/** Verify a transition authorisation (inner event) against the current pairing. */
export function verifyTransition(current: PairedState, authorisation: unknown, now: number = nowSec()): PairingTransition {
  return verifyTransitionEvent(current, authorisation, now).t;
}

export interface AcceptNewPairingOptions {
  /** Latest epoch anchor (see openEpochAnchor). Authoritative only when `current` is null or names the same pairing. */
  anchor?: EpochAnchor | null;
  /** cancel_recovery transitions seen so far. Invalid ones are ignored. */
  cancellations?: unknown[];
  /**
   * Required to apply a `recover`: the local time this device first saw and
   * verified the recover event. The delay is counted from here, because the
   * identity key chooses `createdAt` and could backdate it.
   */
  recoverySeenAt?: number;
}

function sameSet(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((x) => b.includes(x));
}

/**
 * Decide whether `candidate` may become the active pairing.
 * - With no local state, the anchor is authoritative. With local state, an anchor
 *   is used only if it names the same pairing (e.g. to report it revoked);
 *   any other anchor is ignored, since the identity key alone can mint one.
 * - Restoring the exact active pairing is always allowed.
 * - Nothing active: epoch 0, or (after an anchored revoke) a chain from the revoked pairing.
 * - Otherwise a transition from an enrolled approver (or a matured identity
 *   recovery) naming the candidate is required, and the candidate must chain.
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
  if (t.action === 'add_approver') {
    const added = next.approverPubkeys.filter((k) => !cur.approverPubkeys.includes(k));
    if (next.devicePubkey !== cur.devicePubkey || added.length !== 1 || !sameSet(next.approverPubkeys.filter((k) => k !== added[0]), cur.approverPubkeys)) {
      fail('UNAUTHORISED_TRANSITION', 'add_approver must add exactly one approver and keep the rest');
    }
  } else if (t.action === 'revoke_approver') {
    const removed = cur.approverPubkeys.filter((k) => !next.approverPubkeys.includes(k));
    if (next.devicePubkey !== cur.devicePubkey || removed.length !== 1 || !sameSet(next.approverPubkeys, cur.approverPubkeys.filter((k) => k !== removed[0]))) {
      fail('UNAUTHORISED_TRANSITION', 'revoke_approver must remove exactly one approver and keep the rest');
    }
  } else if (t.action === 'recover') {
    if (now < (t.notBefore as number)) fail('NOT_YET_VALID', 'recovery delay has not passed');
    const seenAt = options.recoverySeenAt;
    if (seenAt === undefined) fail('MALFORMED', 'recover needs recoverySeenAt');
    assertInt(seenAt, 'recoverySeenAt');
    if (seenAt < t.createdAt - MAX_CLOCK_SKEW) fail('MALFORMED', 'recoverySeenAt before the recovery was created');
    if (now < seenAt + ((t.notBefore as number) - t.createdAt)) fail('NOT_YET_VALID', 'recovery delay has not passed since it was first seen');
    for (const c of options.cancellations ?? []) {
      let ct: PairingTransition;
      try {
        ct = verifyTransitionEvent(effective, c, now).t;
      } catch {
        continue;
      }
      if (ct.action === 'cancel_recovery' && ct.recoveryId === event.id && ct.createdAt < (t.notBefore as number)) {
        fail('UNAUTHORISED_TRANSITION', 'recovery was cancelled by an approver');
      }
    }
  }
  return candidate;
}

/** Unpair. Returns null (no active pairing) only with a valid "revoke" from an enrolled approver. */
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
