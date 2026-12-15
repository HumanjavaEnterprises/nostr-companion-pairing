/**
 * Crypto primitives: keys, NIP-01 events (BIP-340 Schnorr), NIP-44 v2.
 * Built directly on @noble/curves, @noble/hashes and @noble/ciphers.
 */
import { schnorr, secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { extract as hkdfExtract, expand as hkdfExpand } from '@noble/hashes/hkdf.js';
import { concatBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { chacha20 } from '@noble/ciphers/chacha.js';
import { equalBytes } from '@noble/ciphers/utils.js';
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes, isHex128, isHex64 } from './encoding.js';
import { fail } from './errors.js';
import type { NostrEvent, UnsignedEvent } from './types.js';

export { randomBytes, sha256, utf8ToBytes, equalBytes };

/** A fresh secp256k1 secret key (32 bytes). */
export function generateSecretKey(): Uint8Array {
  return secp256k1.utils.randomSecretKey();
}

/** x-only public key (hex) for a secret key. */
export function getPublicKey(secretKey: Uint8Array): string {
  return bytesToHex(schnorr.getPublicKey(secretKey));
}

export function sha256Hex(data: Uint8Array | string): string {
  return bytesToHex(sha256(typeof data === 'string' ? utf8ToBytes(data) : data));
}

export function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return hmac(sha256, key, data);
}

// ---------------------------------------------------------------- NIP-01 events

export function getEventHash(e: UnsignedEvent): string {
  return sha256Hex(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content]));
}

export function signEvent(e: Omit<UnsignedEvent, 'pubkey'>, secretKey: Uint8Array): NostrEvent {
  const unsigned: UnsignedEvent = { ...e, pubkey: getPublicKey(secretKey) };
  const id = getEventHash(unsigned);
  const sig = bytesToHex(schnorr.sign(hexToBytes(id), secretKey, randomBytes(32)));
  return { ...unsigned, id, sig };
}

/** Structural check plus id and signature verification. Throws on any problem. */
export function verifyEvent(e: unknown): NostrEvent {
  if (e === null || typeof e !== 'object') fail('MALFORMED', 'event must be an object');
  const ev = e as Record<string, unknown>;
  if (!isHex64(ev.id) || !isHex64(ev.pubkey) || !isHex128(ev.sig)) fail('MALFORMED', 'bad event id/pubkey/sig');
  if (typeof ev.kind !== 'number' || !Number.isSafeInteger(ev.kind)) fail('MALFORMED', 'bad kind');
  if (typeof ev.created_at !== 'number' || !Number.isSafeInteger(ev.created_at)) fail('MALFORMED', 'bad created_at');
  if (typeof ev.content !== 'string') fail('MALFORMED', 'bad content');
  if (!Array.isArray(ev.tags) || !ev.tags.every((t) => Array.isArray(t) && t.every((x) => typeof x === 'string'))) {
    fail('MALFORMED', 'bad tags');
  }
  const event = ev as unknown as NostrEvent;
  if (getEventHash(event) !== event.id) fail('BAD_SIGNATURE', 'event id does not match content');
  let ok: boolean;
  try {
    ok = schnorr.verify(hexToBytes(event.sig), hexToBytes(event.id), hexToBytes(event.pubkey));
  } catch {
    ok = false;
  }
  if (!ok) fail('BAD_SIGNATURE', 'invalid schnorr signature');
  return event;
}

// ---------------------------------------------------------------- NIP-44 v2

const NIP44_SALT = utf8ToBytes('nip44-v2');

export function getConversationKey(secretKey: Uint8Array, peerPubkeyHex: string): Uint8Array {
  let shared: Uint8Array;
  try {
    shared = secp256k1.getSharedSecret(secretKey, hexToBytes('02' + peerPubkeyHex));
  } catch {
    fail('MALFORMED', 'invalid peer public key');
  }
  return hkdfExtract(sha256, shared.subarray(1, 33), NIP44_SALT);
}

function calcPaddedLen(len: number): number {
  if (len <= 32) return 32;
  const nextPower = 1 << (Math.floor(Math.log2(len - 1)) + 1);
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((len - 1) / chunk) + 1);
}

function messageKeys(conversationKey: Uint8Array, nonce: Uint8Array) {
  const keys = hkdfExpand(sha256, conversationKey, nonce, 76);
  return { chachaKey: keys.subarray(0, 32), chachaNonce: keys.subarray(32, 44), hmacKey: keys.subarray(44, 76) };
}

export function nip44Encrypt(plaintext: string, conversationKey: Uint8Array, nonce: Uint8Array = randomBytes(32)): string {
  const pt = utf8ToBytes(plaintext);
  if (pt.length < 1 || pt.length > 65535) fail('MALFORMED', 'plaintext length out of range');
  const padded = new Uint8Array(2 + calcPaddedLen(pt.length));
  padded[0] = pt.length >> 8;
  padded[1] = pt.length & 0xff;
  padded.set(pt, 2);
  const { chachaKey, chachaNonce, hmacKey } = messageKeys(conversationKey, nonce);
  const ct = chacha20(chachaKey, chachaNonce, padded);
  const mac = hmacSha256(hmacKey, concatBytes(nonce, ct));
  return bytesToBase64(concatBytes(new Uint8Array([2]), nonce, ct, mac));
}

export function nip44Decrypt(payload: string, conversationKey: Uint8Array): string {
  if (typeof payload !== 'string' || payload.length < 132 || payload.length > 87472 || payload[0] === '#') {
    fail('DECRYPT_FAILED', 'invalid payload length or version');
  }
  let data: Uint8Array;
  try {
    data = base64ToBytes(payload);
  } catch {
    fail('DECRYPT_FAILED', 'invalid base64');
  }
  if (data.length < 99 || data.length > 65603 || data[0] !== 2) fail('DECRYPT_FAILED', 'unsupported version');
  const nonce = data.subarray(1, 33);
  const ct = data.subarray(33, data.length - 32);
  const mac = data.subarray(data.length - 32);
  const { chachaKey, chachaNonce, hmacKey } = messageKeys(conversationKey, nonce);
  if (!equalBytes(hmacSha256(hmacKey, concatBytes(nonce, ct)), mac)) fail('DECRYPT_FAILED', 'invalid MAC');
  const padded = chacha20(chachaKey, chachaNonce, ct);
  const len = (padded[0] << 8) | padded[1];
  if (len < 1 || padded.length !== 2 + calcPaddedLen(len)) fail('DECRYPT_FAILED', 'invalid padding');
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(padded.subarray(2, 2 + len));
  } catch {
    return fail('DECRYPT_FAILED', 'invalid utf-8');
  }
}
