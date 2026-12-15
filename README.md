# nostr-companion-pairing

<div align="center">

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue.svg)](https://www.typescriptlang.org/)

</div>

**Approve sensitive Nostr actions on your phone, even when they start in your browser.**

A Nostr signer in a browser extension pairs with a phone approver app. When a site asks the extension for
something sensitive (a decrypt, a payment), the extension sends an encrypted approval request to the phone
over Nostr relays, and acts only on a signed approval bound to that exact request.

> Status: **DRAFT 0.1.** Read **[SPEC.md](SPEC.md)** for the protocol and **[SECURITY.md](SECURITY.md)**
> for the threat model. Event kinds are provisional.

## What it gives you

- **Pairing** by QR code or URI, with a one-time secret, expiry, and a six-digit short authentication
  string (SAS) shown on both screens to defeat a man in the middle.
- **Identity binding.** The pairing record is signed by the user's identity key and countersigned by the
  phone, so the approver belongs to that npub.
- **No silent re-pairing.** Replacing or removing the approver needs a signed authorisation from the
  current approver.
- **Approval protocol.** Encrypted request (id, method, origin, summary, optional params hash, expiry,
  nonce); signed approve or deny bound to the request hash; replay, expiry and wrong-device checks.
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
  generateSecretKey, createPairingOffer, parsePairingUri, createPairResponse,
  acceptPairResponse, createPairingRecord, signBindingAsIdentity, signBindingAsApprover,
  verifyPairedState, acceptNewPairing,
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

// Browser extension, on receiving the event
const pending = acceptPairResponse({ offer, deviceSecretKey: deviceKey, event });
// show pending.sas; the user confirms both screens match
const record = createPairingRecord({ pending, sasConfirmed: true });
const identityBinding = signBindingAsIdentity(record, identitySecretKey);
// send record + identityBinding to the phone (privately); the phone checks it and countersigns
const approverBinding = signBindingAsApprover(record, approverKey);

const paired = acceptNewPairing(null, { record, identityBinding, approverBinding });
```

## Approving a request

```ts
import { createApprovalRequest, openApprovalRequest, createApprovalResponse,
  verifyApprovalResponse, createReplayState } from 'nostr-companion-pairing';

// Extension
const { request, event } = createApprovalRequest({
  paired, deviceSecretKey: deviceKey,
  method: 'nip44_decrypt', origin: 'https://app.example.com',
  summary: 'Decrypt a message from alice', paramsHash,
});

// Phone
let phoneReplay = createReplayState();
const opened = openApprovalRequest({ paired, approverSecretKey: approverKey, event, replay: phoneReplay });
phoneReplay = opened.replay; // persist
const { event: reply } = createApprovalResponse({ paired, approverSecretKey: approverKey, request: opened.request, decision: 'approve' });

// Extension
let extReplay = createReplayState();
const result = verifyApprovalResponse({ paired, deviceSecretKey: deviceKey, request, event: reply, replay: extReplay });
extReplay = result.replay; // persist
if (result.decision === 'approve') { /* act */ }
```

## Re-pairing and unpairing

```ts
// Phone (current approver) authorises
const auth = authoriseTransition({ current: paired, approverSecretKey: approverKey, action: 'replace', nextPairingId: next.record.pairingId });
// Anyone holding the current pairing
const active = acceptNewPairing(paired, next, auth);

const revoke = authoriseTransition({ current: paired, approverSecretKey: approverKey, action: 'revoke' });
applyRevocation(paired, revoke); // returns null
```

## API

| Function | Side | Purpose |
| --- | --- | --- |
| `createPairingOffer`, `encodePairingUri` | Browser | Offer and QR URI |
| `parsePairingUri` | Phone | Strict URI parsing |
| `createPairResponse` | Phone | Kind 24250 response and SAS |
| `acceptPairResponse` | Browser | Verify response, derive SAS |
| `computeSas` | Both | SAS from transcript hash |
| `createPairingRecord`, `validatePairingRecord` | Both | Record after SAS confirmation |
| `signBindingAsIdentity`, `signBindingAsApprover`, `verifyPairedState` | Both | Kind 24251 bindings |
| `authoriseTransition`, `verifyTransition`, `acceptNewPairing`, `applyRevocation` | Both | Kind 24254 re-pair and unpair |
| `createApprovalRequest`, `openApprovalRequest` | Browser, Phone | Kind 24252 |
| `createApprovalResponse`, `verifyApprovalResponse` | Phone, Browser | Kind 24253 |
| `hashApprovalRequest`, `validateApprovalRequest` | Both | Request hash and validation |
| `createReplayState`, `recordOnce`, `pruneReplayState` | Both | Pure replay ledger |
| `createWakePayload` | Either | Content-free push payload |
| `generateSecretKey`, `getPublicKey`, `signEvent`, `verifyEvent`, `nip44Encrypt`, `nip44Decrypt`, `getConversationKey` | Both | Primitives |

Every rejection throws `PairingError` with a stable `code` (`EXPIRED`, `REPLAY`, `WRONG_SENDER`,
`REQUEST_MISMATCH`, `UNAUTHORISED_TRANSITION`, and so on).

## Development

```bash
npm install
npm test
npm run lint
npm run build
```

## License

MIT
