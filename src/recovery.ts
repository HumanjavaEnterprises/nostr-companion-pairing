/**
 * Recovery code: a high-entropy, human-friendly secret shown once at pairing.
 * The pairing record stores only a salted commitment (the x-only public key of a
 * key derived from the code). The code itself never travels: a recovery proves
 * knowledge of it with a signature bound to one transition.
 *
 * Format: Crockford Base32, 26 body characters (130 random bits) plus a
 * 4-character checksum, shown as 6 groups of 5 joined by hyphens.
 */
import { schnorr, secp256k1 } from '@noble/curves/secp256k1.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { equalBytes, randomBytes, sha256 } from './crypto.js';
import { canonicalJson, hexToBytes, isHex128, isHex64 } from './encoding.js';
import { fail } from './errors.js';
import { PROTOCOL_ID, PROTOCOL_VERSION, type RecoveryCodeCommitment } from './types.js';

const DOMAIN = `${PROTOCOL_ID}/v${PROTOCOL_VERSION}`;
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const BODY_CHARS = 26;
const CHECK_CHARS = 4;
/** Length of the code body in bytes. The top 6 bits are always zero (130 bits of entropy). */
export const RECOVERY_CODE_BYTES = 17;
/** Entropy of a recovery code, bits. */
export const RECOVERY_CODE_BITS = 130;

const MASK = (1n << 130n) - 1n;

function bytesToBig(b: Uint8Array): bigint {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}

function bigToBytes(n: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function assertBody(bytes: unknown): Uint8Array {
  if (!(bytes instanceof Uint8Array) || bytes.length !== RECOVERY_CODE_BYTES || bytes[0] > 3) {
    fail('MALFORMED', `recovery code must be ${RECOVERY_CODE_BYTES} bytes holding ${RECOVERY_CODE_BITS} bits`);
  }
  return bytes;
}

function checksumChars(body: Uint8Array): string {
  const h = sha256(concatBytes(utf8ToBytes(`${DOMAIN}/recovery-code`), body));
  const n = (h[0] << 12) | (h[1] << 4) | (h[2] >> 4);
  let s = '';
  for (let i = CHECK_CHARS - 1; i >= 0; i--) s += ALPHABET[(n >> (i * 5)) & 31];
  return s;
}

/** Format 17 code bytes as six hyphen-joined groups of five characters. */
export function formatRecoveryCode(bytes: Uint8Array): string {
  const body = assertBody(bytes);
  let n = bytesToBig(body) & MASK;
  let s = '';
  for (let i = 0; i < BODY_CHARS; i++) {
    s = ALPHABET[Number(n & 31n)] + s;
    n >>= 5n;
  }
  s += checksumChars(body);
  return s.match(/.{5}/g)!.join('-');
}

/** A fresh recovery code. Show `code` to the user once; pass `bytes` to createPairingRecord. */
export function generateRecoveryCode(): { code: string; bytes: Uint8Array } {
  const bytes = randomBytes(RECOVERY_CODE_BYTES);
  bytes[0] &= 0x03;
  return { code: formatRecoveryCode(bytes), bytes };
}

/**
 * Parse a code typed by a person. Spaces and hyphens are ignored, case is
 * ignored, I and L read as 1, O reads as 0. Throws MALFORMED on a bad length or
 * character and RECOVERY_CODE_CHECKSUM on a typo, before any key derivation.
 */
export function parseRecoveryCode(input: string): Uint8Array {
  if (typeof input !== 'string' || input.length > 128) fail('MALFORMED', 'recovery code must be a string');
  const s = input.replace(/[\s-]/g, '').toUpperCase().replace(/[IL]/g, '1').replace(/O/g, '0');
  if (s.length !== BODY_CHARS + CHECK_CHARS) fail('MALFORMED', 'recovery code has the wrong length');
  let n = 0n;
  for (let i = 0; i < BODY_CHARS; i++) {
    const v = ALPHABET.indexOf(s[i]);
    if (v < 0) fail('MALFORMED', 'recovery code has an invalid character');
    n = (n << 5n) | BigInt(v);
  }
  for (let i = BODY_CHARS; i < s.length; i++) {
    if (ALPHABET.indexOf(s[i]) < 0) fail('MALFORMED', 'recovery code has an invalid character');
  }
  const body = bigToBytes(n, RECOVERY_CODE_BYTES);
  if (!equalBytes(utf8ToBytes(checksumChars(body)), utf8ToBytes(s.slice(BODY_CHARS)))) {
    fail('RECOVERY_CODE_CHECKSUM', 'recovery code checksum does not match (typo?)');
  }
  return body;
}

/** Internal: the secp256k1 key committed to by the record. Callers never need it. */
export function deriveRecoveryKey(codeBytes: Uint8Array, salt: Uint8Array): Uint8Array {
  const body = assertBody(codeBytes);
  for (let ctr = 0; ctr < 128; ctr++) {
    const info = utf8ToBytes(`${DOMAIN}/recovery-key` + (ctr === 0 ? '' : String.fromCharCode(ctr)));
    const k = hkdf(sha256, body, salt, info, 32);
    if (secp256k1.utils.isValidSecretKey(k)) return k;
  }
  return fail('MALFORMED', 'could not derive a recovery key');
}

/** Salted one-way commitment to a recovery code. A fresh 32-byte salt is drawn when none is given. */
export function createRecoveryCommitment(codeBytes: Uint8Array, salt?: string): RecoveryCodeCommitment {
  const s = salt ?? bytesToHex(randomBytes(32));
  if (!isHex64(s)) fail('MALFORMED', 'salt must be 64 lowercase hex chars');
  const key = deriveRecoveryKey(codeBytes, hexToBytes(s));
  const commitment = bytesToHex(schnorr.getPublicKey(key));
  key.fill(0);
  return { commitment, salt: s };
}

/** Fields of a recover transition that the recovery proof covers. */
export interface RecoveryProofFields {
  pairingId: string;
  nextPairingId: string;
  createdAt: number;
  notBefore: number;
  identityPubkey: string;
}

function proofMessage(f: RecoveryProofFields): Uint8Array {
  return sha256(
    utf8ToBytes(
      canonicalJson({
        domain: `${DOMAIN}/recovery-proof`,
        pairingId: f.pairingId,
        nextPairingId: f.nextPairingId,
        createdAt: f.createdAt,
        notBefore: f.notBefore,
        identityPubkey: f.identityPubkey,
      }),
    ),
  );
}

/**
 * Internal: open the commitment with the code and sign the proof. Throws
 * RECOVERY_CODE_MISMATCH when the code does not open the commitment.
 */
export function signRecoveryProof(codeBytes: Uint8Array, setup: RecoveryCodeCommitment, f: RecoveryProofFields): string {
  const key = deriveRecoveryKey(codeBytes, hexToBytes(setup.salt));
  try {
    if (!equalBytes(schnorr.getPublicKey(key), hexToBytes(setup.commitment))) {
      fail('RECOVERY_CODE_MISMATCH', 'recovery code does not match this pairing');
    }
    return bytesToHex(schnorr.sign(proofMessage(f), key, randomBytes(32)));
  } finally {
    key.fill(0);
  }
}

/** Internal: true when `proof` is a valid signature by the committed key over these fields. */
export function verifyRecoveryProof(proof: unknown, setup: RecoveryCodeCommitment, f: RecoveryProofFields): boolean {
  if (!isHex128(proof)) return false;
  try {
    return schnorr.verify(hexToBytes(proof), proofMessage(f), hexToBytes(setup.commitment));
  } catch {
    return false;
  }
}
