# nostr-companion-pairing

**Approve sensitive Nostr actions on your phone, even when they start in your browser.**

A Nostr signer in a browser extension pairs with a phone approver app. When a site asks the extension for
something sensitive (a decrypt, a payment), the extension sends an encrypted approval request to the phone
over Nostr relays, and acts only on a signed approval bound to that exact request.

> Status: **DRAFT 0.3 (protocol version 3).** Read **[SPEC.md](SPEC.md)** for the protocol and **[SECURITY.md](SECURITY.md)**
> for the threat model. Event kinds are provisional.

## What it gives you

- **Pairing** by QR code or URI, with a one-time secret, expiry, and a six-digit short authentication
  string (SAS) shown on both screens to defeat a man in the middle.
- **Identity binding.** The pairing record is signed by the user's identity key and countersigned by the
  phone, so the approver belongs to that npub.
- **One guess per offer.** Each offer accepts a single pair response, so a QR-reading attacker gets one
  online SAS guess.
- **Private bindings.** Binding and transition events travel sealed between the device and approver keys.
- **No silent re-pairing.** Every change needs a signed authorisation from the approver. An
  identity-signed epoch anchor stops a wiped extension from restarting at epoch 0.
- **One approver per pairing, with a recovery code.** A lost phone can be recovered with the identity key
  plus a recovery code (24 h, cannot be cancelled), or with the identity key alone (72 h, the phone may
  cancel at most twice, then a 30-day recovery that cannot be cancelled).
- **Approval protocol.** Encrypted request (id, method, origin, summary, params hash, expiry, nonce);
  signed approve or deny bound to the request hash; per-method `paramsHash` rules; replay, expiry and
  wrong-device checks.
- **Pure functions.** No network I/O, no timers, no storage. You move events over your relays and persist
  the small state objects yourself.
- Built on `@noble/curves`, `@noble/hashes` and `@noble/ciphers`. ESM, CommonJS and a browser bundle.
  Node 24.24 or newer.

## Install

```bash
npm install nostr-companion-pairing
```

In a page without a bundler, the browser bundle exposes a global `NostrCompanionPairing`:

```html
<script src="https://unpkg.com/nostr-companion-pairing@0.3.0/dist/browser/nostr-companion-pairing.min.js"></script>
```

The same file is exported as `nostr-companion-pairing/browser` for tooling that copies or serves it. It is a
classic script that sets a global, not a module to import.

## Usage

Every snippet in this section runs as written, in order (the test suite executes them). Keys that live
elsewhere in a real app are created at the top so the flow is self-contained.

### Pairing

```ts
import {
  generateSecretKey, getPublicKey, createPairingOffer, parsePairingUri, createPairResponse,
  acceptPairResponse, createPairingRecordWithRecoveryCode, signBindingAsIdentity, signBindingAsApprover,
  sealPairingEvent, openPairingSeal, acceptNewPairing, createReplayState,
} from 'nostr-companion-pairing';

// The user's identity key, held by the signer in the browser extension
const identitySecretKey = generateSecretKey();
const identityPubkey = getPublicKey(identitySecretKey);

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
const { pending } = acceptPairResponse({ offer, deviceSecretKey: deviceKey, event, replay: createReplayState() });
// show pending.sas; the user confirms both screens match (on a mismatch, discard and make a new offer)
const { record, recoveryCode } = createPairingRecordWithRecoveryCode({ pending, sasConfirmed: true });
// show `recoveryCode` once, e.g. "7KQ2M-...". The record keeps only a salted commitment.
const identityBinding = signBindingAsIdentity(record, identitySecretKey);
// send it to the phone sealed; the phone opens it, checks it and countersigns
const sealed = sealPairingEvent({ inner: identityBinding, senderSecretKey: deviceKey, recipientPubkey: pending.approverPubkey });
const inner = openPairingSeal({ event: sealed, recipientSecretKey: approverKey, expectedSenders: [record.devicePubkey] });
const approverBinding = signBindingAsApprover(record, approverKey);

const paired = acceptNewPairing(null, { record, identityBinding: inner, approverBinding });
```

Pass `recoveryCode: null` to `createPairingRecord` (or generate one yourself with `generateRecoveryCode`
and pass its `bytes`) to control whether a pairing has a recovery code.

### Approving a request

```ts
import { createApprovalRequest, openApprovalRequest, createApprovalResponse,
  verifyApprovalResponse, verifyRequestParams, createReplayState } from 'nostr-companion-pairing';

// What a site asked the extension to decrypt
const alicePubkey = getPublicKey(generateSecretKey());
const ciphertext = 'AgAB';

// Extension: one event, encrypted to the approver; paramsHash is computed from params
const request = createApprovalRequest({
  paired, deviceSecretKey: deviceKey,
  method: 'nip44_decrypt', origin: 'https://app.example.com',
  summary: 'Decrypt a message from alice', params: { peerPubkey: alicePubkey, ciphertext },
});

// Phone
let phoneReplay = createReplayState();
const opened = openApprovalRequest({ paired, approverSecretKey: approverKey, event: request.event, replay: phoneReplay });
phoneReplay = opened.replay; // persist
verifyRequestParams(opened.request, { peerPubkey: alicePubkey, ciphertext }); // what the phone displays
const { event: reply } = createApprovalResponse({ paired, approverSecretKey: approverKey, request: opened.request, decision: 'approve' });

// Extension
let extReplay = createReplayState();
const result = verifyApprovalResponse({ paired, deviceSecretKey: deviceKey, request: request.request, event: reply, replay: extReplay });
extReplay = result.replay; // persist
if (result.decision === 'approve') { /* act */ }
```

### Recovery

There are three ways to move to a new phone. Each needs the new phone paired with SAS first, chained
from the current record (`previous`), which gives the new pairing its own recovery code.

1. **Old phone present:** the approver signs `replace`. Applies immediately.
2. **Identity key plus recovery code:** `authoriseRecovery` with `mode: 'code'`. Applies 24 h after the
   extension first sees it. The approver cannot cancel it.
3. **Identity key only:** `mode: 'identity'`. Applies after 72 h. The approver may cancel it, at most
   twice per pairing. With two cancels in hand, `mode: 'escalated'` embeds them and applies after 30 days
   without any possible cancel.

Delays live in the identity-signed record (`recoveryDelays`), set at pairing. The person recovering
cannot choose them.

```ts
import { authoriseTransition, authoriseRecovery, applyRevocation, createEpochAnchor,
  latestEpochAnchor, tryAcceptNewPairing } from 'nostr-companion-pairing';

// A new phone, SAS-paired the same way as above, chained from the current record
const newApproverKey = generateSecretKey();
const offer2 = createPairingOffer({ deviceSecretKey: deviceKey, identityPubkey, relays: ['wss://relay.example.com'] }).offer;
const reply2 = createPairResponse({ offer: offer2, approverSecretKey: newApproverKey, label: 'New phone' });
const pending2 = acceptPairResponse({ offer: offer2, deviceSecretKey: deviceKey, event: reply2.event, replay: createReplayState() }).pending;
const next2 = createPairingRecordWithRecoveryCode({ pending: pending2, sasConfirmed: true, previous: paired.record });
const next = {
  record: next2.record,
  identityBinding: signBindingAsIdentity(next2.record, identitySecretKey),
  approverBinding: signBindingAsApprover(next2.record, newApproverKey),
};

// Path 1: the old phone approves the replacement; send `auth` sealed
const auth = authoriseTransition({ current: paired, approverSecretKey: approverKey, action: 'replace', nextPairingId: next.record.pairingId });
const active = acceptNewPairing(paired, next, auth);

// Path 2: phone lost. The identity key plus the code the user wrote down.
const now = Math.floor(Date.now() / 1000);
const rec = authoriseRecovery({ current: paired, identitySecretKey, nextPairingId: next.record.pairingId, mode: 'code', recoveryCode, now });
const recoverySeenAt = now; // persist when the extension first verifies `rec`
const later = recoverySeenAt + paired.record.recoveryDelays.withCode;
acceptNewPairing(paired, next, rec, later, { recoverySeenAt });

// Path 3: identity key only. Pass every cancel the phone sent; a cancelled recovery is refused.
const idRec = authoriseRecovery({ current: paired, identitySecretKey, nextPairingId: next.record.pairingId, mode: 'identity', now });
const cancel = authoriseTransition({ current: paired, approverSecretKey: approverKey, action: 'cancel_recovery', recoveryId: idRec.id, now: now + 60 });
const cancellations = [cancel];
const blocked = tryAcceptNewPairing(paired, next, idRec, now + 72 * 3600, { recoverySeenAt: now, cancellations });
// blocked.ok === false, blocked.code === 'UNAUTHORISED_TRANSITION'

// Unpair
const revoke = authoriseTransition({ current: active, approverSecretKey: newApproverKey, action: 'revoke' });
applyRevocation(active, revoke); // returns null

// After every change, publish an anchor so a wiped extension cannot restart at epoch 0
const anchorEvent = createEpochAnchor({ paired: active, status: 'active', identitySecretKey });
const fetchedAnchorEvents = [anchorEvent]; // what your relays returned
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
| `createPairingRecord`, `createPairingRecordWithRecoveryCode`, `validatePairingRecord` | Both | Records |
| `generateRecoveryCode`, `parseRecoveryCode`, `formatRecoveryCode`, `createRecoveryCommitment` | Browser | Recovery code |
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

## Errors and results

Every rejection throws `PairingError` with a stable `code` (`EXPIRED`, `REPLAY`, `WRONG_SENDER`,
`WRONG_PROTOCOL`, `REQUEST_MISMATCH`, `UNAUTHORISED_TRANSITION`, `RECOVERY_CODE_CHECKSUM`,
`RECOVERY_CODE_MISMATCH`, `RECOVERY_UNAVAILABLE`, and so on; the full list is in SPEC.md section 8).
`toResult` and the `try*` wrappers (`tryAcceptPairResponse`, `tryVerifyPairedState`,
`tryAcceptNewPairing`, `tryOpenApprovalRequest`, `tryVerifyApprovalResponse`, `tryParseRecoveryCode`,
`tryAuthoriseRecovery` and others) return `{ ok: true, value } | { ok: false, code, reason }` and never
throw.

### Differences from nostr-pq-shadow

The sibling `nostr-pq-shadow` verifiers return `{ ok, reason }` and never throw. This library throws by
default because pairing callers branch on many failure classes (`REPLAY`, `EXPIRED`,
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
npm run check:pkg   # publint, are-the-types-wrong, npm pack --dry-run
```

## License

MIT

## Support

☕ If this project saved you time or taught you something, you can [buy me a coffee](https://buymeacoffee.com/vveerrgg). Built and shared freely by [@vveerrgg](https://github.com/vveerrgg).
