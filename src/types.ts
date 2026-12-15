/**
 * Provisional event kinds (DRAFT). One contiguous ephemeral block, 24260-24266,
 * plus one addressable kind for the epoch anchor. See SPEC.md.
 */
export const KINDS = {
  /** Approver (phone) answers a pairing offer. Encrypted to the device key. */
  PAIR_RESPONSE: 24260,
  /** Inner event: pairing binding, signed by the identity key and by the approver key. Sent only inside PAIR_SEALED. */
  PAIR_BINDING: 24261,
  /** Device asks an approver to approve something. Encrypted to that approver key. */
  APPROVAL_REQUEST: 24262,
  /** Approver answers an approval request. Encrypted to the device key. */
  APPROVAL_RESPONSE: 24263,
  /** Inner event: authorised pairing transition. Sent only inside PAIR_SEALED. */
  PAIR_TRANSITION: 24264,
  /** Outer event carrying a PAIR_BINDING or PAIR_TRANSITION, NIP-44 encrypted between device and approver keys. */
  PAIR_SEALED: 24265,
  /** Reserved for a future message type. Not emitted by this version. */
  RESERVED: 24266,
  /** Addressable, identity-signed, self-encrypted record of the latest pairing (survives an extension wipe). */
  EPOCH_ANCHOR: 34260,
} as const;

export const PROTOCOL_ID = 'nostr-companion-pairing';
export const PROTOCOL_VERSION = 3;
/** Every event in this protocol carries exactly this tag. */
export const PROTO_TAG: readonly string[] = ['proto', PROTOCOL_ID, String(PROTOCOL_VERSION)];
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
  /** The one approver key (the phone app) of this pairing. */
  approverPubkey: string;
  relays: string[];
  label: string;
  createdAt: number;
  /** 0 for a first pairing; previous epoch + 1 for every authorised change. */
  epoch: number;
  /** pairingId of the pairing this one replaces, or null for epoch 0. */
  prevPairingId: string | null;
  /** Recovery delays in seconds, fixed when the record is signed. Always present. */
  recoveryDelays: RecoveryDelays;
  /** Salted commitment to the recovery code, or null when no code was set up. */
  recoveryCode: RecoveryCodeCommitment | null;
}

/** Delays (seconds) before each kind of identity-signed recovery may apply. */
export interface RecoveryDelays {
  /** Identity key plus recovery code. Cannot be cancelled. Default 24h, minimum 1h. */
  withCode: number;
  /** Identity key only. The approver may cancel. Default 72h, minimum 24h. */
  identityOnly: number;
  /** Identity key only, after the approver cancelled the per-pairing maximum. Cannot be cancelled. Default 30 days. */
  escalated: number;
}

/** What the record stores about the recovery code: never the code itself. */
export interface RecoveryCodeCommitment {
  /** x-only public key of the key derived from the code and salt (64 hex). */
  commitment: string;
  /** Random per-pairing salt (64 hex). */
  salt: string;
}

/** A formatted recovery code, e.g. "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX". */
export type RecoveryCode = string;

/** How a `recover` transition is authorised. */
export type RecoveryMode = 'code' | 'identity' | 'escalated';

/** A fully established pairing: the record, the identity signature and the approver signature. */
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
  /** sha256 hex of the exact parameters (see computeParamsHash). Required for the methods listed in SPEC.md. */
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

export type TransitionAction = 'revoke' | 'replace' | 'recover' | 'cancel_recovery';

export interface PairingTransition {
  v: number;
  type: 'pairing-transition';
  action: TransitionAction;
  pairingId: string;
  /** Required for replace and recover; null otherwise. */
  nextPairingId: string | null;
  createdAt: number;
  /** recover only: earliest time the recovery may be applied; null otherwise. */
  notBefore: number | null;
  /** cancel_recovery only: event id of the recover transition being cancelled; null otherwise. */
  recoveryId: string | null;
  /** recover only: how the recovery is authorised; null otherwise. */
  mode: RecoveryMode | null;
  /** recover with mode "code" only: BIP-340 signature by the code-derived key (128 hex); null otherwise. */
  recoveryProof: string | null;
  /** recover with mode "escalated" only: the approver-signed cancel_recovery events; null otherwise. */
  cancellations: NostrEvent[] | null;
}

/** Decrypted content of an epoch anchor. */
export interface EpochAnchor {
  /** "active": `paired` is the current pairing. "revoked": `paired` was revoked and nothing is active. */
  status: 'active' | 'revoked';
  paired: PairedState;
  /** created_at of the anchor event; newer wins. */
  createdAt: number;
}

/** Seen-id ledger for replay protection. Plain data, safe to persist as JSON. */
export interface ReplayState {
  /** id -> unix time after which the entry may be forgotten. */
  seen: Record<string, number>;
}
