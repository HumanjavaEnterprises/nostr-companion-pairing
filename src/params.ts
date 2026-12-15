/**
 * Per-method rules for `paramsHash`: what the approver is actually approving.
 * paramsHash = sha256(canonicalJson({ domain, method, ...fields })). Secrets and
 * plaintexts never enter the hash input directly; only their sha256 does.
 */
import { getEventHash, sha256Hex } from './crypto.js';
import { assertHex64, assertInt, canonicalJson } from './encoding.js';
import { fail } from './errors.js';
import type { UnsignedEvent } from './types.js';

export const PARAMS_DOMAIN = 'nostr-companion-pairing/params/v1';

export interface SignEventParams {
  event: UnsignedEvent;
}
export interface EncryptParams {
  peerPubkey: string;
  plaintext: string;
}
export interface DecryptParams {
  peerPubkey: string;
  ciphertext: string;
}
export interface PayInvoiceParams {
  amountMsat: number;
  /** 33-byte compressed node id, 66 hex chars. */
  payeeNodeId: string;
  /** Invoice `h` field, or sha256 of the `d` description. */
  descriptionHash: string;
  paymentHash: string;
}

export interface MethodParams {
  sign_event: SignEventParams;
  nip04_encrypt: EncryptParams;
  nip44_encrypt: EncryptParams;
  nip04_decrypt: DecryptParams;
  nip44_decrypt: DecryptParams;
  get_public_key: Record<string, never>;
  pay_invoice: PayInvoiceParams;
}

export type KnownMethod = keyof MethodParams;

/** Methods whose approval requests MUST carry a paramsHash computed by these rules. */
export const PARAMS_HASH_METHODS: readonly KnownMethod[] = [
  'sign_event',
  'nip04_encrypt',
  'nip44_encrypt',
  'nip04_decrypt',
  'nip44_decrypt',
  'get_public_key',
  'pay_invoice',
];

export function isKnownMethod(m: string): m is KnownMethod {
  return (PARAMS_HASH_METHODS as readonly string[]).includes(m);
}

const NODE_ID = /^(02|03)[0-9a-f]{64}$/;

function obj(v: unknown, name: string): Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) fail('MALFORMED', `${name} must be an object`);
  return v as Record<string, unknown>;
}

function str(v: unknown, name: string): string {
  if (typeof v !== 'string') fail('MALFORMED', `${name} must be a string`);
  return v;
}

function fieldsFor(method: KnownMethod, params: unknown): Record<string, unknown> {
  const p = obj(params, 'params');
  switch (method) {
    case 'sign_event': {
      const e = obj(p.event, 'event') as unknown as UnsignedEvent;
      assertHex64(e.pubkey, 'event.pubkey');
      assertInt(e.created_at, 'event.created_at');
      assertInt(e.kind, 'event.kind', 0, 65535);
      if (!Array.isArray(e.tags) || !e.tags.every((t) => Array.isArray(t) && t.every((x) => typeof x === 'string'))) {
        fail('MALFORMED', 'event.tags must be string arrays');
      }
      str(e.content, 'event.content');
      const preimage = JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content]);
      return { preimage, id: getEventHash(e) };
    }
    case 'nip04_encrypt':
    case 'nip44_encrypt':
      return { peerPubkey: assertHex64(p.peerPubkey, 'peerPubkey'), plaintextSha256: sha256Hex(str(p.plaintext, 'plaintext')) };
    case 'nip04_decrypt':
    case 'nip44_decrypt':
      return { peerPubkey: assertHex64(p.peerPubkey, 'peerPubkey'), ciphertextSha256: sha256Hex(str(p.ciphertext, 'ciphertext')) };
    case 'get_public_key':
      return {};
    case 'pay_invoice': {
      const node = str(p.payeeNodeId, 'payeeNodeId');
      if (!NODE_ID.test(node)) fail('MALFORMED', 'payeeNodeId must be a 33-byte compressed key in lowercase hex');
      return {
        amountMsat: assertInt(p.amountMsat, 'amountMsat', 1),
        payeeNodeId: node,
        descriptionHash: assertHex64(p.descriptionHash, 'descriptionHash'),
        paymentHash: assertHex64(p.paymentHash, 'paymentHash'),
      };
    }
  }
}

/** Compute the paramsHash for a listed method. Unknown methods throw MALFORMED: supply paramsHash yourself. */
export function computeParamsHash<M extends KnownMethod>(method: M, params: MethodParams[M]): string;
export function computeParamsHash(method: string, params: unknown): string;
export function computeParamsHash(method: string, params: unknown): string {
  if (!isKnownMethod(method)) fail('MALFORMED', `no paramsHash rule for method "${method}"`);
  return sha256Hex(canonicalJson({ domain: PARAMS_DOMAIN, method, ...fieldsFor(method, params) }));
}
