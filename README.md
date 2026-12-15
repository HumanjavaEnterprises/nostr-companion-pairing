# nostr-companion-pairing

<div align="center">

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue.svg)](https://www.typescriptlang.org/)

</div>

**Approve sensitive Nostr actions on your phone, even when they start in your browser.**

A Nostr signer in a browser extension pairs with a phone approver app. When a site asks the extension for
something sensitive (a decrypt, a payment), the extension sends an encrypted approval request to the phone
over Nostr relays, and acts only on a signed approval bound to that exact request.

> Status: **DRAFT 0.2 (protocol version 2).** Read **[SPEC.md](SPEC.md)** for the protocol and **[SECURITY.md](SECURITY.md)**
> for the threat model. Event kinds are provisional.

## What it gives you

- **Pairing** by QR code or URI, with a one-time secret, expiry, and a six-digit short authentication
  string (SAS) shown on both screens to defeat a man in the middle.
- **Identity binding.** The pairing record is signed by the user's identity key and countersigned by the
  phone, so the approver belongs to that npub.
- **One guess per offer.** Each offer accepts a single pair response, so a QR-reading attacker gets one
  online SAS guess.
- **Private bindings.** Binding and transition events travel sealed between the device and approver keys.
- **No silent re-pairing.** Every change needs a signed authorisation from an enrolled approver. An
  identity-signed epoch anchor stops a wiped extension from restarting at epoch 0.
- **Up to three approvers and lost-phone recovery.** A second phone can revoke a lost one; with none left,
  the identity key can schedule a delayed recovery that any approver can cancel.
- **Approval protocol.** Encrypted request (id, method, origin, summary, params hash, expiry, nonce);
  signed approve or deny bound to the request hash; per-method `paramsHash` rules; replay, expiry and
  wrong-device checks.
- **Pure functions.** No network I/O, no timers, no storage. You move events over your relays and persist
  the small state objects yourself.
- Built on `@noble/curves`, `@noble/hashes` and `@noble/ciphers`. ESM, CommonJS and a browser bundle.
  Node 22.12 or newer.

## Install

```bash
npm install nostr-companion-pairing
```

## Pairing

```ts
import {
  generateSecretKey, getPublicKey, createPairingOffer, parsePairingUri, createPairResponse,
  acceptPairResponse, createPairingRecord, signBindingAsIdentity, signBindingAsApprover,
  sealPairingEvent, openPairingSeal, acceptNewPairing, createReplayState,
} from 'nostr-companion-pairing';

// Browser extension
const deviceKey = generateSecretKey();
const { offer, uri } = createPairingOffer({ deviceSecretKey: deviceKey, identityPubkey, relays: ['wss://relay.example.com'] });
// show `uri` as a QR code

// Phone
const scanned = parsePairingUri(uri);
const approverKey = generateSecretKey();
const { event, pending: phonePending } = createPairResponse({ offer: scanned, approverSecretKey: approverKey, label: 'My phone' });
// send `event` to the relay; show phonePending.sas

// Browser extension, on receiving the event. One response per offer: keep the ledger until expiry.
const { pending, replay } = acceptPairResponse({ offer, deviceSecretKey: deviceKey, event, replay: createReplayState() });
// show pending.sas; the user confirms both screens match (on a mismatch, discard and make a new offer)
const record = createPairingRecord({ pending, sasConfirmed: true });
const identityBinding = signBindingAsIdentity(record, identitySecretKey);
// send it to the phone sealed; the phone opens it, checks it and countersigns
const sealed = sealPairingEvent({ inner: identityBinding, senderSecretKey: deviceKey, recipientPubkey: pending.approverPubkey });
const inner = openPairingSeal({ event: sealed, recipientSecretKey: approverKey, expectedSenders: [record.devicePubkey] });
const approverBinding = signBindingAsApprover(record, approverKey);

const paired = acceptNewPairing(null, { record, identityBinding: inner, approverBindings: [approverBinding] });
```

## Approving a request

```ts
import { createApprovalRequest, openApprovalRequest, createApprovalResponse,
  verifyApprovalResponse, verifyRequestParams, createReplayState } from 'nostr-companion-pairing';

// Extension: `events` holds one event per enrolled approver; paramsHash is computed from params
const { request, events } = createApprovalRequest({
  paired, deviceSecretKey: deviceKey,
  method: 'nip44_decrypt', origin: 'https://app.example.com',
  summary: 'Decrypt a message from alice', params: { peerPubkey: alicePubkey, ciphertext },
});
const event = events[0];

// Phone
let phoneReplay = createReplayState();
const opened = openApprovalRequest({ paired, approverSecretKey: approverKey, event, replay: phoneReplay });
phoneReplay = opened.replay; // persist
verifyRequestParams(opened.request, { peerPubkey: alicePubkey, ciphertext }); // what the phone displays
const { event: reply } = createApprovalResponse({ paired, approverSecretKey: approverKey, request: opened.request, decision: 'approve' });

// Extension
let extReplay = createReplayState();
const result = verifyApprovalResponse({ paired, deviceSecretKey: deviceKey, request, event: reply, replay: extReplay });
extReplay = result.replay; // persist
if (result.decision === 'approve') { /* act */ }
```

## Re-pairing, approvers, recovery and unpairing

```ts
// Phone (an enrolled approver) authorises; send `auth` sealed
const auth = authoriseTransition({ current: paired, approverSecretKey: approverKey, action: 'replace', nextPairingId: next.record.pairingId });
const active = acceptNewPairing(paired, next, auth, undefined, { anchor });

// Second phone: SAS-pair it with mode 'add_approver', authorise with action 'add_approver'.
// Drop a lost phone: createRecordWithoutApprover + action 'revoke_approver'.

// No approver left: the identity key schedules a recovery (default 72 h delay)
const rec = authoriseRecovery({ current: paired, identitySecretKey, nextPairingId: next.record.pairingId });
// after the delay, unless an approver cancelled it
acceptNewPairing(paired, next, rec, undefined, { cancellations });

const revoke = authoriseTransition({ current: paired, approverSecretKey: approverKey, action: 'revoke' });
applyRevocation(paired, revoke); // returns null

// After every change, publish an anchor so a wiped extension cannot restart at epoch 0
const anchorEvent = createEpochAnchor({ paired: active, status: 'active', identitySecretKey });
const anchor = latestEpochAnchor(fetchedAnchorEvents, identitySecretKey);
```

## API

| Function | Side | Purpose |
| --- | --- | --- |
| `createPairingOffer`, `encodePairingUri` | Browser | Offer and QR URI |
| `parsePairingUri` | Phone | Strict URI parsing |
| `createPairResponse` | Phone | Kind 24260 response and SAS |
| `acceptPairResponse` | Browser | Verify response (one per offer), derive SAS |
| `computeSas` | Both | SAS from transcript hash |
| `createPairingRecord`, `createRecordWithoutApprover`, `validatePairingRecord` | Both | Records |
| `signBindingAsIdentity`, `signBindingAsApprover`, `verifyPairedState` | Both | Kind 24261 bindings |
| `sealPairingEvent`, `openPairingSeal` | Both | Kind 24265 private wrapper |
| `authoriseTransition`, `authoriseRecovery`, `verifyTransition`, `acceptNewPairing`, `applyRevocation` | Both | Kind 24264 transitions |
| `createEpochAnchor`, `openEpochAnchor`, `latestEpochAnchor` | Browser | Kind 34260 anchor |
| `createApprovalRequest`, `openApprovalRequest` | Browser, Phone | Kind 24262 |
| `createApprovalResponse`, `verifyApprovalResponse` | Phone, Browser | Kind 24263 |
| `computeParamsHash`, `verifyRequestParams` | Both | Per-method params hash |
| `hashApprovalRequest`, `validateApprovalRequest` | Both | Request hash and validation |
| `createReplayState`, `recordOnce`, `pruneReplayState` | Both | Pure replay ledger |
| `createWakePayload` | Either | Content-free push payload |
| `generateSecretKey`, `getPublicKey`, `signEvent`, `verifyEvent`, `nip44Encrypt`, `nip44Decrypt`, `getConversationKey` | Both | Primitives |

Every rejection throws `PairingError` with a stable `code` (`EXPIRED`, `REPLAY`, `WRONG_SENDER`,
`WRONG_PROTOCOL`, `REQUEST_MISMATCH`, `UNAUTHORISED_TRANSITION`, and so on). `toResult` and the `try*`
wrappers (`tryAcceptPairResponse`, `tryVerifyPairedState`, `tryAcceptNewPairing`, `tryOpenApprovalRequest`,
`tryVerifyApprovalResponse` and others) return `{ ok: true, value } | { ok: false, code, reason }` and never
throw.

### Differences from nostr-pq-shadow

The sibling `nostr-pq-shadow` verifiers return `{ ok: false, reason }` and never throw. This library
throws by default because pairing callers branch on many failure classes (`REPLAY`, `EXPIRED`,
`UNAUTHORISED_TRANSITION`, ...), which a bare reason string cannot carry without string matching. The
`try*` wrappers give the same `{ ok }` shape with a typed `code` added. Both packages pin
`@noble/hashes` and `@noble/curves` at 2.5.0; this one also pins `@noble/ciphers` 2.5.0 for NIP-44, which
the sibling does not use.

## Development

```bash
npm install
npm test
npm run lint
npm run build
```

## License

MIT
