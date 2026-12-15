/**
 * Pairing: offer URI, approver response, short authentication string (SAS),
 * identity-bound pairing record, and authorised re-pair / unpair.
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
import {
  KINDS,
  PROTOCOL_VERSION,
  URI_SCHEME,
  type NostrEvent,
  type PairedState,
  type PairingOffer,
  type PairingRecord,
  type PairingTransition,
  type PendingPairing,
  type TransitionAction,
} from './types.js';

/** Tolerated clock difference between the two devices, seconds. */
export const MAX_CLOCK_SKEW = 120;
export const DEFAULT_OFFER_TTL = 300;
export const MAX_OFFER_TTL = 900;
/** How long a transition authorisation stays usable, seconds. */
export const TRANSITION_TTL = 600;

const LABEL_MAX = 64;
const DOMAIN = 'nostr-companion-pairing/v1';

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
  if (q.get('v') !== String(PROTOCOL_VERSION)) fail('MALFORMED', 'unsupported version');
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

function singleTag(event: NostrEvent, name: string): string {
  const tags = event.tags.filter((t) => t[0] === name);
  if (tags.length !== 1 || tags[0].length < 2) fail('MALFORMED', `expected exactly one "${name}" tag`);
  return tags[0][1];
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
    { kind: KINDS.PAIR_RESPONSE, created_at: now, tags: [['p', offer.devicePubkey]], content: nip44Encrypt(canonicalJson(content), ck) },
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
  now?: number;
}

/** Browser side: verify the phone's response. Returns pending state with the SAS to display. */
export function acceptPairResponse(opts: AcceptPairResponseOptions): PendingPairing {
  const now = opts.now ?? nowSec();
  const { offer } = opts;
  if (getPublicKey(opts.deviceSecretKey) !== offer.devicePubkey) fail('WRONG_RECIPIENT', 'device key does not match offer');
  if (now > offer.expiresAt + MAX_CLOCK_SKEW) fail('EXPIRED', 'pairing offer expired');
  const event = verifyEvent(opts.event);
  if (event.kind !== KINDS.PAIR_RESPONSE) fail('WRONG_KIND', 'not a pair response');
  if (singleTag(event, 'p') !== offer.devicePubkey) fail('WRONG_RECIPIENT', 'response is addressed to another device');
  const approverPubkey = event.pubkey;
  if (approverPubkey === offer.devicePubkey || approverPubkey === offer.identityPubkey) {
    fail('MALFORMED', 'approver key must be distinct from device and identity keys');
  }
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
  const th = transcriptHash(offer, approverPubkey, approverNonce, label);
  return { offer, approverPubkey, approverNonce, label, respondedAt, sas: computeSas(th), transcriptHash: th };
}

// ---------------------------------------------------------------- record + bindings

export interface CreateRecordOptions {
  pending: PendingPairing;
  /** Must be literally `true`: the user confirmed the SAS matches on both screens. */
  sasConfirmed: boolean;
  /** For an authorised re-pair: the pairing being replaced. */
  previous?: PairingRecord;
  now?: number;
}

export function createPairingRecord(opts: CreateRecordOptions): PairingRecord {
  if (opts.sasConfirmed !== true) fail('SAS_NOT_CONFIRMED', 'the short authentication string was not confirmed');
  const p = opts.pending;
  const prev = opts.previous;
  if (prev && prev.identityPubkey !== p.offer.identityPubkey) fail('PAIRING_MISMATCH', 'previous pairing is for another identity');
  return {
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
  };
}

export function validatePairingRecord(r: unknown): PairingRecord {
  if (r === null || typeof r !== 'object' || Array.isArray(r)) fail('MALFORMED', 'record must be an object');
  const o = r as Record<string, unknown>;
  assertExactKeys(o, ['v', 'pairingId', 'identityPubkey', 'devicePubkey', 'approverPubkey', 'relays', 'label', 'createdAt', 'epoch', 'prevPairingId']);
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
  return o as unknown as PairingRecord;
}

function bindingEvent(record: PairingRecord, secretKey: Uint8Array, counterparty: string, now: number): NostrEvent {
  return signEvent(
    { kind: KINDS.PAIR_BINDING, created_at: now, tags: [['p', counterparty], ['pairing', record.pairingId]], content: canonicalJson(record) },
    secretKey,
  );
}

/** Extension side: the user's identity key signs the record. This is what makes the approver mandatory. */
export function signBindingAsIdentity(record: PairingRecord, identitySecretKey: Uint8Array, now: number = nowSec()): NostrEvent {
  validatePairingRecord(record);
  if (getPublicKey(identitySecretKey) !== record.identityPubkey) fail('WRONG_SENDER', 'not the identity key of this record');
  return bindingEvent(record, identitySecretKey, record.approverPubkey, now);
}

/** Phone side: the approver key countersigns the record after its own SAS confirmation. */
export function signBindingAsApprover(record: PairingRecord, approverSecretKey: Uint8Array, now: number = nowSec()): NostrEvent {
  validatePairingRecord(record);
  if (getPublicKey(approverSecretKey) !== record.approverPubkey) fail('WRONG_SENDER', 'not the approver key of this record');
  return bindingEvent(record, approverSecretKey, record.devicePubkey, now);
}

function checkBinding(ev: unknown, record: PairingRecord, signer: string): void {
  const e = verifyEvent(ev);
  if (e.kind !== KINDS.PAIR_BINDING) fail('WRONG_KIND', 'not a pairing binding');
  if (e.pubkey !== signer) fail('WRONG_SENDER', 'binding signed by an unexpected key');
  if (e.content !== canonicalJson(record)) fail('PAIRING_MISMATCH', 'binding does not cover this record');
  if (singleTag(e, 'pairing') !== record.pairingId) fail('PAIRING_MISMATCH', 'binding tag mismatch');
}

/** Verify a full paired state: record shape plus identity and approver signatures over it. */
export function verifyPairedState(state: PairedState): PairedState {
  if (state === null || typeof state !== 'object') fail('MALFORMED', 'paired state must be an object');
  const record = validatePairingRecord(state.record);
  checkBinding(state.identityBinding, record, record.identityPubkey);
  checkBinding(state.approverBinding, record, record.approverPubkey);
  return state;
}

// ---------------------------------------------------------------- transitions

export interface AuthoriseTransitionOptions {
  current: PairedState;
  approverSecretKey: Uint8Array;
  action: TransitionAction;
  /** Required for "replace": the pairing id of the replacement. */
  nextPairingId?: string;
  now?: number;
}

/** Phone side: the CURRENT approver authorises unpairing or re-pairing. */
export function authoriseTransition(opts: AuthoriseTransitionOptions): NostrEvent {
  const now = opts.now ?? nowSec();
  const rec = verifyPairedState(opts.current).record;
  if (getPublicKey(opts.approverSecretKey) !== rec.approverPubkey) fail('WRONG_SENDER', 'only the current approver can authorise');
  if (opts.action !== 'revoke' && opts.action !== 'replace') fail('MALFORMED', 'unknown action');
  const next = opts.action === 'replace' ? assertHex64(opts.nextPairingId, 'nextPairingId') : null;
  if (opts.action === 'revoke' && opts.nextPairingId !== undefined) fail('MALFORMED', 'revoke takes no nextPairingId');
  const t: PairingTransition = { v: PROTOCOL_VERSION, type: 'pairing-transition', action: opts.action, pairingId: rec.pairingId, nextPairingId: next, createdAt: now };
  return signEvent(
    { kind: KINDS.PAIR_TRANSITION, created_at: now, tags: [['p', rec.devicePubkey], ['pairing', rec.pairingId]], content: canonicalJson(t) },
    opts.approverSecretKey,
  );
}

/** Verify a transition authorisation against the current pairing. */
export function verifyTransition(current: PairedState, authorisation: unknown, now: number = nowSec()): PairingTransition {
  const rec = verifyPairedState(current).record;
  const e = verifyEvent(authorisation);
  if (e.kind !== KINDS.PAIR_TRANSITION) fail('WRONG_KIND', 'not a pairing transition');
  if (e.pubkey !== rec.approverPubkey) fail('UNAUTHORISED_TRANSITION', 'transition not signed by the current approver');
  const c = parseJsonObject(e.content);
  assertExactKeys(c, ['v', 'type', 'action', 'pairingId', 'nextPairingId', 'createdAt']);
  if (c.v !== PROTOCOL_VERSION || c.type !== 'pairing-transition') fail('MALFORMED', 'unexpected content type');
  if (c.action !== 'revoke' && c.action !== 'replace') fail('MALFORMED', 'unknown action');
  if (c.pairingId !== rec.pairingId || singleTag(e, 'pairing') !== rec.pairingId) {
    fail('UNAUTHORISED_TRANSITION', 'transition is for a different pairing');
  }
  if (c.action === 'replace') assertHex64(c.nextPairingId, 'nextPairingId');
  else if (c.nextPairingId !== null) fail('MALFORMED', 'revoke must have null nextPairingId');
  const createdAt = assertInt(c.createdAt, 'createdAt');
  if (createdAt !== e.created_at) fail('MALFORMED', 'created_at mismatch');
  if (createdAt > now + MAX_CLOCK_SKEW) fail('NOT_YET_VALID', 'transition from the future');
  if (now > createdAt + TRANSITION_TTL) fail('EXPIRED', 'transition authorisation expired');
  return c as unknown as PairingTransition;
}

/**
 * Decide whether `candidate` may become the active pairing.
 * - No current pairing: candidate must be epoch 0.
 * - Current pairing exists: requires a "replace" authorisation from the current approver
 *   naming the candidate, and the candidate must chain from the current record.
 * Returns the candidate on success; throws otherwise.
 */
export function acceptNewPairing(
  current: PairedState | null,
  candidate: PairedState,
  authorisation?: unknown,
  now: number = nowSec(),
): PairedState {
  const next = verifyPairedState(candidate).record;
  if (current === null) {
    if (next.epoch !== 0 || next.prevPairingId !== null) fail('UNAUTHORISED_TRANSITION', 'no current pairing to chain from');
    return candidate;
  }
  const cur = verifyPairedState(current).record;
  if (authorisation === undefined) fail('UNAUTHORISED_TRANSITION', 're-pairing requires approver authorisation');
  const t = verifyTransition(current, authorisation, now);
  if (t.action !== 'replace' || t.nextPairingId !== next.pairingId) {
    fail('UNAUTHORISED_TRANSITION', 'authorisation does not name this replacement');
  }
  if (next.identityPubkey !== cur.identityPubkey) fail('UNAUTHORISED_TRANSITION', 'identity changed');
  if (next.prevPairingId !== cur.pairingId || next.epoch !== cur.epoch + 1) {
    fail('UNAUTHORISED_TRANSITION', 'replacement does not chain from the current pairing');
  }
  return candidate;
}

/** Unpair. Returns null (no active pairing) only with a valid "revoke" from the current approver. */
export function applyRevocation(current: PairedState, authorisation: unknown, now: number = nowSec()): null {
  const t = verifyTransition(current, authorisation, now);
  if (t.action !== 'revoke') fail('UNAUTHORISED_TRANSITION', 'authorisation is not a revoke');
  return null;
}
