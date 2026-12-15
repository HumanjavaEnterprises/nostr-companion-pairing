/**
 * Approval protocol: device asks, approver answers with a signed decision bound
 * to the exact request hash. Replay, expiry and wrong-device checks throughout.
 */
import { bytesToHex } from '@noble/hashes/utils.js';
import { getConversationKey, getPublicKey, nip44Decrypt, nip44Encrypt, randomBytes, sha256Hex, signEvent, verifyEvent } from './crypto.js';
import { assertExactKeys, assertHex64, assertInt, assertString, canonicalJson, parseJsonObject } from './encoding.js';
import { fail } from './errors.js';
import { MAX_CLOCK_SKEW, verifyPairedState } from './pairing.js';
import { computeParamsHash, isKnownMethod } from './params.js';
import { recordOnce } from './replay.js';
import { checkKindAndProto, protoTag, singleTag } from './tags.js';
import {
  KINDS,
  PROTOCOL_VERSION,
  type ApprovalDecision,
  type ApprovalRequest,
  type ApprovalResponse,
  type NostrEvent,
  type PairedState,
  type ReplayState,
} from './types.js';

export const DEFAULT_REQUEST_TTL = 120;
export const MAX_REQUEST_TTL = 600;

const METHOD = /^[a-z0-9_.:-]{1,64}$/;
const ORIGIN = /^[a-z][a-z0-9+.-]*:\/\/[^\s]{1,250}$/;
const HEX32 = /^[0-9a-f]{32}$/;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function pTag(e: NostrEvent): string {
  return singleTag(e, 'p');
}

/** sha256 over the canonical JSON of the request. The approver signs a decision over this. */
export function hashApprovalRequest(req: ApprovalRequest): string {
  return sha256Hex(canonicalJson(req));
}

export function validateApprovalRequest(r: unknown): ApprovalRequest {
  if (r === null || typeof r !== 'object' || Array.isArray(r)) fail('MALFORMED', 'request must be an object');
  const o = r as Record<string, unknown>;
  assertExactKeys(o, ['v', 'type', 'id', 'pairingId', 'method', 'origin', 'summary', 'createdAt', 'expiresAt', 'nonce'], ['paramsHash']);
  if (o.v !== PROTOCOL_VERSION || o.type !== 'approval-request') fail('MALFORMED', 'unexpected request type');
  assertString(o.id, 'id', 32, HEX32);
  assertHex64(o.pairingId, 'pairingId');
  assertString(o.method, 'method', 64, METHOD);
  assertString(o.origin, 'origin', 256, ORIGIN);
  assertString(o.summary, 'summary', 280);
  if (o.paramsHash !== undefined) assertHex64(o.paramsHash, 'paramsHash');
  else if (isKnownMethod(o.method as string)) fail('MALFORMED', `method "${String(o.method)}" requires paramsHash`);
  const createdAt = assertInt(o.createdAt, 'createdAt');
  const expiresAt = assertInt(o.expiresAt, 'expiresAt');
  if (expiresAt <= createdAt || expiresAt - createdAt > MAX_REQUEST_TTL) fail('MALFORMED', 'bad request lifetime');
  assertString(o.nonce, 'nonce', 32, HEX32);
  return o as unknown as ApprovalRequest;
}

export interface CreateApprovalRequestOptions {
  paired: PairedState;
  deviceSecretKey: Uint8Array;
  method: string;
  origin: string;
  summary: string;
  /** Explicit hash. Required for methods without a built-in rule. */
  paramsHash?: string;
  /** Parameters for a listed method; paramsHash is computed from them (and must match if both are given). */
  params?: unknown;
  ttlSeconds?: number;
  now?: number;
}

/**
 * Device side: build an approval request and one encrypted event per enrolled
 * approver (`events`, same order as approverPubkeys). `event` is the first.
 */
export function createApprovalRequest(opts: CreateApprovalRequestOptions): {
  request: ApprovalRequest;
  requestHash: string;
  event: NostrEvent;
  events: NostrEvent[];
} {
  const rec = verifyPairedState(opts.paired).record;
  if (getPublicKey(opts.deviceSecretKey) !== rec.devicePubkey) fail('WRONG_SENDER', 'not the paired device key');
  const now = opts.now ?? nowSec();
  const ttl = opts.ttlSeconds ?? DEFAULT_REQUEST_TTL;
  assertInt(ttl, 'ttlSeconds', 10, MAX_REQUEST_TTL);
  let paramsHash = opts.paramsHash;
  if (opts.params !== undefined) {
    const computed = computeParamsHash(opts.method, opts.params);
    if (paramsHash !== undefined && paramsHash !== computed) fail('REQUEST_MISMATCH', 'paramsHash does not match params');
    paramsHash = computed;
  }
  const request: ApprovalRequest = {
    v: PROTOCOL_VERSION,
    type: 'approval-request',
    id: bytesToHex(randomBytes(16)),
    pairingId: rec.pairingId,
    method: opts.method,
    origin: opts.origin,
    summary: opts.summary,
    ...(paramsHash !== undefined ? { paramsHash } : {}),
    createdAt: now,
    expiresAt: now + ttl,
    nonce: bytesToHex(randomBytes(16)),
  };
  validateApprovalRequest(request);
  const events = rec.approverPubkeys.map((ap) =>
    signEvent(
      {
        kind: KINDS.APPROVAL_REQUEST,
        created_at: now,
        tags: [protoTag(), ['p', ap]],
        content: nip44Encrypt(canonicalJson(request), getConversationKey(opts.deviceSecretKey, ap)),
      },
      opts.deviceSecretKey,
    ),
  );
  return { request, requestHash: hashApprovalRequest(request), event: events[0], events };
}

export interface OpenApprovalRequestOptions {
  paired: PairedState;
  approverSecretKey: Uint8Array;
  event: unknown;
  replay: ReplayState;
  now?: number;
}

/** Approver side: verify, decrypt and validate an incoming request. Records it in the replay ledger. */
export function openApprovalRequest(opts: OpenApprovalRequestOptions): {
  request: ApprovalRequest;
  requestHash: string;
  replay: ReplayState;
} {
  const now = opts.now ?? nowSec();
  const rec = verifyPairedState(opts.paired).record;
  const me = getPublicKey(opts.approverSecretKey);
  if (!rec.approverPubkeys.includes(me)) fail('WRONG_RECIPIENT', 'not an enrolled approver key');
  const e = verifyEvent(opts.event);
  checkKindAndProto(e, KINDS.APPROVAL_REQUEST, 'approval request');
  if (e.pubkey !== rec.devicePubkey) fail('WRONG_SENDER', 'request is not from the paired device');
  if (pTag(e) !== me) fail('WRONG_RECIPIENT', 'request addressed to another approver');
  const request = validateApprovalRequest(
    parseJsonObject(nip44Decrypt(e.content, getConversationKey(opts.approverSecretKey, rec.devicePubkey))),
  );
  if (request.pairingId !== rec.pairingId) fail('PAIRING_MISMATCH', 'request is for another pairing');
  if (request.createdAt > now + MAX_CLOCK_SKEW) fail('NOT_YET_VALID', 'request from the future');
  if (now > request.expiresAt) fail('EXPIRED', 'request expired');
  const replay = recordOnce(opts.replay, `req:${request.id}`, request.expiresAt + MAX_CLOCK_SKEW, now);
  return { request, requestHash: hashApprovalRequest(request), replay };
}

export interface CreateApprovalResponseOptions {
  paired: PairedState;
  approverSecretKey: Uint8Array;
  request: ApprovalRequest;
  decision: ApprovalDecision;
  now?: number;
}

/** Approver side: sign an approve/deny decision bound to the request hash. */
export function createApprovalResponse(opts: CreateApprovalResponseOptions): { response: ApprovalResponse; event: NostrEvent } {
  const now = opts.now ?? nowSec();
  const rec = verifyPairedState(opts.paired).record;
  if (!rec.approverPubkeys.includes(getPublicKey(opts.approverSecretKey))) fail('WRONG_SENDER', 'not an enrolled approver key');
  const request = validateApprovalRequest(opts.request);
  if (request.pairingId !== rec.pairingId) fail('PAIRING_MISMATCH', 'request is for another pairing');
  if (opts.decision !== 'approve' && opts.decision !== 'deny') fail('MALFORMED', 'decision must be approve or deny');
  if (opts.decision === 'approve' && now > request.expiresAt) fail('EXPIRED', 'cannot approve an expired request');
  const response: ApprovalResponse = {
    v: PROTOCOL_VERSION,
    type: 'approval-response',
    pairingId: rec.pairingId,
    requestId: request.id,
    requestHash: hashApprovalRequest(request),
    decision: opts.decision,
    respondedAt: now,
  };
  const ck = getConversationKey(opts.approverSecretKey, rec.devicePubkey);
  const event = signEvent(
    {
      kind: KINDS.APPROVAL_RESPONSE,
      created_at: now,
      tags: [protoTag(), ['p', rec.devicePubkey]],
      content: nip44Encrypt(canonicalJson(response), ck),
    },
    opts.approverSecretKey,
  );
  return { response, event };
}

export interface VerifyApprovalResponseOptions {
  paired: PairedState;
  deviceSecretKey: Uint8Array;
  /** The request this device sent and is waiting on. */
  request: ApprovalRequest;
  event: unknown;
  replay: ReplayState;
  now?: number;
}

/**
 * Device side: verify the approver's decision for a specific pending request.
 * An "approve" is accepted only before the request expires. Each request id is
 * answered at most once (replay ledger).
 */
export function verifyApprovalResponse(opts: VerifyApprovalResponseOptions): {
  decision: ApprovalDecision;
  response: ApprovalResponse;
  replay: ReplayState;
} {
  const now = opts.now ?? nowSec();
  const rec = verifyPairedState(opts.paired).record;
  if (getPublicKey(opts.deviceSecretKey) !== rec.devicePubkey) fail('WRONG_RECIPIENT', 'not the paired device key');
  const request = validateApprovalRequest(opts.request);
  const e = verifyEvent(opts.event);
  checkKindAndProto(e, KINDS.APPROVAL_RESPONSE, 'approval response');
  if (!rec.approverPubkeys.includes(e.pubkey)) fail('WRONG_SENDER', 'response is not from an enrolled approver');
  if (pTag(e) !== rec.devicePubkey) fail('WRONG_RECIPIENT', 'response addressed to another device');
  const c = parseJsonObject(nip44Decrypt(e.content, getConversationKey(opts.deviceSecretKey, e.pubkey)));
  assertExactKeys(c, ['v', 'type', 'pairingId', 'requestId', 'requestHash', 'decision', 'respondedAt']);
  if (c.v !== PROTOCOL_VERSION || c.type !== 'approval-response') fail('MALFORMED', 'unexpected response type');
  if (c.pairingId !== rec.pairingId) fail('PAIRING_MISMATCH', 'response is for another pairing');
  if (c.requestId !== request.id) fail('REQUEST_MISMATCH', 'response is for another request');
  if (assertHex64(c.requestHash, 'requestHash') !== hashApprovalRequest(request)) {
    fail('REQUEST_MISMATCH', 'response does not cover this exact request');
  }
  if (c.decision !== 'approve' && c.decision !== 'deny') fail('MALFORMED', 'bad decision');
  const respondedAt = assertInt(c.respondedAt, 'respondedAt');
  if (respondedAt < request.createdAt - MAX_CLOCK_SKEW) fail('MALFORMED', 'response predates request');
  if (c.decision === 'approve' && (now > request.expiresAt || respondedAt > request.expiresAt)) {
    fail('EXPIRED', 'approval arrived after the request expired');
  }
  const replay = recordOnce(opts.replay, `resp:${request.id}`, request.expiresAt + MAX_CLOCK_SKEW, now);
  return { decision: c.decision, response: c as unknown as ApprovalResponse, replay };
}

/**
 * Approver side: recompute paramsHash from the parameters being displayed and
 * check it against the request. Call this before showing approve.
 */
export function verifyRequestParams(request: ApprovalRequest, params: unknown): void {
  const req = validateApprovalRequest(request);
  if (req.paramsHash === undefined) fail('REQUEST_MISMATCH', 'request carries no paramsHash');
  if (computeParamsHash(req.method, params) !== req.paramsHash) fail('REQUEST_MISMATCH', 'displayed params do not match the request');
}

/** Size of every wake payload, bytes. */
export const WAKE_PAYLOAD_BYTES = 256;

/**
 * A content-free push payload of constant size: it only tells the approver app
 * to wake up and fetch from its relays. Carries no ids, kinds, methods, origins,
 * pairing ids or keys, and is the same 256 bytes every time.
 */
export function createWakePayload(): string {
  const head = '{"type":"wake","v":2,"p":"';
  const tail = '"}';
  return head + '0'.repeat(WAKE_PAYLOAD_BYTES - head.length - tail.length) + tail;
}
