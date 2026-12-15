import {
  acceptPairResponse,
  createPairResponse,
  createPairingOffer,
  createPairingRecord,
  generateSecretKey,
  getPublicKey,
  signBindingAsApprover,
  signBindingAsIdentity,
  PairingError,
  createReplayState,
  type AcceptPairResponseOptions,
  type PendingPairing,
  type PairedState,
  type PairingErrorCode,
  type PairingRecord,
  type RecoveryDelays,
} from '../src/index.js';

export const T0 = 1_800_000_000;
export const RELAYS = ['wss://relay.example.com'];

export interface Actors {
  identity: Uint8Array;
  device: Uint8Array;
  approver: Uint8Array;
}

export function newActors(): Actors {
  return { identity: generateSecretKey(), device: generateSecretKey(), approver: generateSecretKey() };
}

export interface PairOptions {
  recoveryCode?: Uint8Array | null;
  recoveryDelays?: Partial<RecoveryDelays>;
}

export function pair(a: Actors, previous?: PairingRecord, now = T0, opts: PairOptions = {}): PairedState {
  const { offer } = createPairingOffer({ deviceSecretKey: a.device, identityPubkey: getPublicKey(a.identity), relays: RELAYS, now });
  const phone = createPairResponse({ offer, approverSecretKey: a.approver, label: 'Test phone', now: now + 5 });
  const browser = acc({ offer, deviceSecretKey: a.device, event: phone.event, now: now + 6 });
  const record = createPairingRecord({ pending: browser, sasConfirmed: true, previous, now: now + 10, ...opts });
  return {
    record,
    identityBinding: signBindingAsIdentity(record, a.identity, now + 10),
    approverBinding: signBindingAsApprover(record, a.approver, now + 10),
  };
}

/** acceptPairResponse with a fresh ledger, returning only the pending state. */
export function acc(o: Omit<AcceptPairResponseOptions, 'replay'>): PendingPairing {
  return acceptPairResponse({ replay: createReplayState(), ...o }).pending;
}

export function expectCode(fn: () => unknown, code: PairingErrorCode): void {
  try {
    fn();
  } catch (e) {
    if (!(e instanceof PairingError)) throw new Error(`expected PairingError ${code}, got ${String(e)}`);
    if (e.code !== code) throw new Error(`expected ${code}, got ${e.code}: ${e.message}`);
    return;
  }
  throw new Error(`expected ${code}, but no error was thrown`);
}
