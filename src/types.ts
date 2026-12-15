/** Provisional event kinds (DRAFT, ephemeral range 20000-29999). See SPEC.md. */
export const KINDS = {
  /** Approver (phone) answers a pairing offer. Encrypted to the device key. */
  PAIR_RESPONSE: 24250,
  /** Pairing binding: the canonical pairing record, signed by the identity key and countersigned by the approver key. */
  PAIR_BINDING: 24251,
  /** Device asks the approver to approve something. Encrypted to the approver key. */
  APPROVAL_REQUEST: 24252,
  /** Approver answers an approval request. Encrypted to the device key. */
  APPROVAL_RESPONSE: 24253,
  /** Approver authorises an unpair (revoke) or re-pair (replace) of the current pairing. */
  PAIR_TRANSITION: 24254,
} as const;

export const PROTOCOL_VERSION = 1;
export const URI_SCHEME = 'nostr+companionpair:';

export interface UnsignedEvent {
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
}

export interface NostrEvent extends UnsignedEvent {
  id: string;
  sig: string;
}

/** What the browser shows as a QR code / URI. Contains a one-time secret: treat as sensitive. */
export interface PairingOffer {
  v: number;
  devicePubkey: string;
  identityPubkey: string;
  relays: string[];
  /** 32-byte one-time secret, hex. */
  secret: string;
  expiresAt: number;
}

/** State both sides hold between the pair response and SAS confirmation. */
export interface PendingPairing {
  offer: PairingOffer;
  approverPubkey: string;
  approverNonce: string;
  label: string;
  respondedAt: number;
  /** Six-digit short authentication string; must match on both screens. */
  sas: string;
  /** sha256 over the pairing transcript; becomes the pairing id. */
  transcriptHash: string;
}

export interface PairingRecord {
  v: number;
  pairingId: string;
  identityPubkey: string;
  devicePubkey: string;
  approverPubkey: string;
  relays: string[];
  label: string;
  createdAt: number;
  /** 0 for a first pairing; previous epoch + 1 for an authorised re-pair. */
  epoch: number;
  /** pairingId of the pairing this one replaces, or null for epoch 0. */
  prevPairingId: string | null;
}

/** A fully established pairing: the record plus both signatures over it. */
export interface PairedState {
  record: PairingRecord;
  identityBinding: NostrEvent;
  approverBinding: NostrEvent;
}

export type ApprovalDecision = 'approve' | 'deny';

export interface ApprovalRequest {
  v: number;
  type: 'approval-request';
  /** Opaque random id, 32 hex chars. */
  id: string;
  pairingId: string;
  /** e.g. "nip44_decrypt", "pay_invoice", "pairing.replace". */
  method: string;
  /** Origin that triggered the request, e.g. "https://example.com". */
  origin: string;
  /** Human-readable one-liner shown on the approver. */
  summary: string;
  /** Optional sha256 hex of the exact parameters the device will act on. */
  paramsHash?: string;
  createdAt: number;
  expiresAt: number;
  nonce: string;
}

export interface ApprovalResponse {
  v: number;
  type: 'approval-response';
  pairingId: string;
  requestId: string;
  requestHash: string;
  decision: ApprovalDecision;
  respondedAt: number;
}

export type TransitionAction = 'revoke' | 'replace';

export interface PairingTransition {
  v: number;
  type: 'pairing-transition';
  action: TransitionAction;
  pairingId: string;
  /** Required for "replace", must be null for "revoke". */
  nextPairingId: string | null;
  createdAt: number;
}

/** Seen-id ledger for replay protection. Plain data, safe to persist as JSON. */
export interface ReplayState {
  /** id -> unix time after which the entry may be forgotten. */
  seen: Record<string, number>;
}
