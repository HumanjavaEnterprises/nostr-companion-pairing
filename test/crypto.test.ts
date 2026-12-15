import { describe, expect, it } from 'vitest';
import { hexToBytes } from '@noble/hashes/utils.js';
import {
  canonicalJson,
  generateSecretKey,
  getConversationKey,
  getPublicKey,
  nip44Decrypt,
  nip44Encrypt,
  signEvent,
  verifyEvent,
} from '../src/index.js';
import { expectCode } from './helpers.js';

describe('NIP-44 v2', () => {
  it('matches the published spec vector', () => {
    const sec1 = hexToBytes('0000000000000000000000000000000000000000000000000000000000000001');
    const sec2 = hexToBytes('0000000000000000000000000000000000000000000000000000000000000002');
    const ck = getConversationKey(sec1, getPublicKey(sec2));
    expect(Buffer.from(ck).toString('hex')).toBe('c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d');
    const nonce = hexToBytes('0000000000000000000000000000000000000000000000000000000000000001');
    const payload = nip44Encrypt('a', ck, nonce);
    expect(payload).toBe(
      'AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb',
    );
    expect(nip44Decrypt(payload, ck)).toBe('a');
  });

  it('round-trips both directions and various lengths', () => {
    const a = generateSecretKey();
    const b = generateSecretKey();
    const ab = getConversationKey(a, getPublicKey(b));
    const ba = getConversationKey(b, getPublicKey(a));
    expect(ab).toEqual(ba);
    for (const s of ['x', 'hello', 'é'.repeat(100), 'z'.repeat(5000)]) expect(nip44Decrypt(nip44Encrypt(s, ab), ba)).toBe(s);
  });

  it('rejects a tampered MAC or ciphertext', () => {
    const ck = getConversationKey(generateSecretKey(), getPublicKey(generateSecretKey()));
    const p = nip44Encrypt('secret', ck);
    const bytes = Buffer.from(p, 'base64');
    bytes[40] ^= 1;
    expectCode(() => nip44Decrypt(bytes.toString('base64'), ck), 'DECRYPT_FAILED');
    expectCode(() => nip44Decrypt('#' + p.slice(1), ck), 'DECRYPT_FAILED');
    expectCode(() => nip44Decrypt('short', ck), 'DECRYPT_FAILED');
  });

  it('rejects decryption with the wrong key', () => {
    const ck = getConversationKey(generateSecretKey(), getPublicKey(generateSecretKey()));
    const other = getConversationKey(generateSecretKey(), getPublicKey(generateSecretKey()));
    expectCode(() => nip44Decrypt(nip44Encrypt('hi', ck), other), 'DECRYPT_FAILED');
  });
});

describe('events', () => {
  it('signs and verifies', () => {
    const sk = generateSecretKey();
    const e = signEvent({ kind: 1, created_at: 1, tags: [], content: 'hi' }, sk);
    expect(verifyEvent(e).pubkey).toBe(getPublicKey(sk));
  });

  it('rejects tampering and malformed events', () => {
    const e = signEvent({ kind: 1, created_at: 1, tags: [], content: 'hi' }, generateSecretKey());
    expectCode(() => verifyEvent({ ...e, content: 'bye' }), 'BAD_SIGNATURE');
    const forged = { ...e, content: 'bye' };
    expectCode(() => verifyEvent({ ...forged, sig: '0'.repeat(128) }), 'BAD_SIGNATURE');
    expectCode(() => verifyEvent(null), 'MALFORMED');
    expectCode(() => verifyEvent({ ...e, tags: [[1]] }), 'MALFORMED');
    expectCode(() => verifyEvent({ ...e, id: 'XYZ' }), 'MALFORMED');
  });
});

describe('canonicalJson', () => {
  it('sorts keys and drops undefined', () => {
    expect(canonicalJson({ b: 1, a: [true, null], c: undefined })).toBe('{"a":[true,null],"b":1}');
  });
  it('rejects non-finite numbers', () => {
    expectCode(() => canonicalJson({ a: Infinity }), 'MALFORMED');
  });
});
