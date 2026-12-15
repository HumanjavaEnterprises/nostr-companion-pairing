/**
 * Private wrapper for binding and transition events. The signed inner event is
 * NIP-44 encrypted between the device key and an approver key and carried in a
 * PAIR_SEALED outer event that shows only the recipient `p` tag and the protocol
 * tag. No gift-wrap random key: the kinds are ephemeral and the `p` tag reveals
 * the counterparty either way.
 */
import { getConversationKey, getPublicKey, nip44Decrypt, nip44Encrypt, signEvent, verifyEvent } from './crypto.js';
import { assertHex64, parseJsonObject } from './encoding.js';
import { fail } from './errors.js';
import { checkKindAndProto, protoTag, singleTag } from './tags.js';
import { KINDS, type NostrEvent } from './types.js';

const INNER_KINDS: ReadonlySet<number> = new Set([KINDS.PAIR_BINDING, KINDS.PAIR_TRANSITION]);
const MAX_INNER = 64 * 1024;

export interface SealOptions {
  /** A signed PAIR_BINDING or PAIR_TRANSITION event. */
  inner: NostrEvent;
  /** Device or approver secret key of the sender. */
  senderSecretKey: Uint8Array;
  /** The counterparty's pairing key (approver or device). */
  recipientPubkey: string;
  now?: number;
}

export function sealPairingEvent(opts: SealOptions): NostrEvent {
  const inner = verifyEvent(opts.inner);
  if (!INNER_KINDS.has(inner.kind)) fail('WRONG_KIND', 'only binding and transition events are sealed');
  const recipient = assertHex64(opts.recipientPubkey, 'recipientPubkey');
  if (recipient === getPublicKey(opts.senderSecretKey)) fail('MALFORMED', 'cannot seal to yourself');
  const json = JSON.stringify(inner);
  if (json.length > MAX_INNER) fail('MALFORMED', 'inner event too large');
  const ck = getConversationKey(opts.senderSecretKey, recipient);
  return signEvent(
    {
      kind: KINDS.PAIR_SEALED,
      created_at: opts.now ?? Math.floor(Date.now() / 1000),
      tags: [protoTag(), ['p', recipient]],
      content: nip44Encrypt(json, ck),
    },
    opts.senderSecretKey,
  );
}

export interface OpenSealOptions {
  event: unknown;
  recipientSecretKey: Uint8Array;
  /** Pairing keys allowed to have sealed this event (the outer signer). */
  expectedSenders: string[];
  /** Optional: keys allowed to have signed the inner event. */
  expectedInnerSigners?: string[];
}

/** Verify the outer event, decrypt, and return the verified inner event. */
export function openPairingSeal(opts: OpenSealOptions): NostrEvent {
  const e = verifyEvent(opts.event);
  checkKindAndProto(e, KINDS.PAIR_SEALED, 'sealed pairing event');
  const me = getPublicKey(opts.recipientSecretKey);
  if (singleTag(e, 'p') !== me) fail('WRONG_RECIPIENT', 'sealed event addressed to another key');
  if (!opts.expectedSenders.includes(e.pubkey)) fail('WRONG_SENDER', 'sealed by an unexpected key');
  const inner = verifyEvent(parseJsonObject(nip44Decrypt(e.content, getConversationKey(opts.recipientSecretKey, e.pubkey))));
  if (!INNER_KINDS.has(inner.kind)) fail('WRONG_KIND', 'sealed event holds an unexpected kind');
  checkKindAndProto(inner, inner.kind, 'pairing inner event');
  if (opts.expectedInnerSigners && !opts.expectedInnerSigners.includes(inner.pubkey)) {
    fail('WRONG_SENDER', 'inner event signed by an unexpected key');
  }
  return inner;
}
