/**
 * nostr-companion-pairing: pair a Nostr signer (browser extension) with a phone
 * approver over Nostr relays. Pure functions, no network I/O.
 *
 * @packageDocumentation
 */
export * from './types.js';
export { PairingError, type PairingErrorCode } from './errors.js';
export { canonicalJson } from './encoding.js';
export {
  generateSecretKey,
  getPublicKey,
  getEventHash,
  signEvent,
  verifyEvent,
  getConversationKey,
  nip44Encrypt,
  nip44Decrypt,
} from './crypto.js';
export * from './pairing.js';
export {
  generateRecoveryCode,
  parseRecoveryCode,
  formatRecoveryCode,
  createRecoveryCommitment,
  RECOVERY_CODE_BYTES,
  RECOVERY_CODE_BITS,
} from './recovery.js';
export * from './approval.js';
export * from './replay.js';
export * from './params.js';
export * from './wrap.js';
export * from './result.js';
