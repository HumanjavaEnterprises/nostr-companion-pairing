# nostr-companion-pairing protocol

Status: **DRAFT, version 1.** Event kinds below are provisional and may change before a stable release.
Nothing here is a ratified NIP.

## 1. Roles and keys

| Role | Key | Lives in |
| --- | --- | --- |
| Identity | The user's Nostr key (`npub`) | The signer (browser extension) |
| Device | A dedicated keypair for this pairing | The browser extension |
| Approver | A dedicated keypair | The phone app |

All three keys MUST be distinct. Device and approver keys are not the identity key and should never sign
anything other than the events in this document.

## 2. Event kinds (provisional)

All kinds are in the ephemeral range (20000 to 29999) so relays do not store them.

| Kind | Name | Author | Content |
| --- | --- | --- | --- |
| 24250 | Pair response | Approver | NIP-44 v2 to device |
| 24251 | Pairing binding | Identity, and separately Approver | Canonical JSON pairing record (plaintext, signed) |
| 24252 | Approval request | Device | NIP-44 v2 to approver |
| 24253 | Approval response | Approver | NIP-44 v2 to device |
| 24254 | Pairing transition | Approver | Canonical JSON transition (plaintext, signed) |

Events are standard NIP-01 events with BIP-340 Schnorr signatures. Encrypted content uses NIP-44 version 2.
Events addressed to a peer carry exactly one `p` tag. Binding and transition events carry exactly one
`pairing` tag holding the pairing id.

Canonical JSON: object keys sorted lexicographically, no whitespace, no `undefined`, finite numbers only.

## 3. Pairing

### 3.1 Offer (browser)

The browser generates a device keypair and shows:

```
nostr+companionpair:<devicePubkey>?v=1&id=<identityPubkey>&relay=<wss url>[&relay=...]&secret=<64 hex>&exp=<unix>
```

- `secret` is 32 random bytes, single use. The offer is sensitive while it is valid.
- `exp` is at most 900 seconds ahead (default 300).
- Parsers MUST reject unknown parameters, repeated single-valued parameters, uppercase hex, non-`ws(s)`
  relays, and expired offers.

### 3.2 Response (phone)

The phone generates an approver keypair and a 32-byte `approverNonce`, then sends kind 24250 to the device:

```json
{ "v":1, "type":"pair-response", "identityPubkey", "devicePubkey", "approverNonce", "label", "proof", "respondedAt" }
```

`proof = HMAC-SHA256(secret, "nostr-companion-pairing/v1/pair-response|" + identity + "|" + device + "|" + approver + "|" + approverNonce)`.

The device verifies the signature, the `p` tag, decryption, exact field set, offer match, expiry and the
proof (constant-time compare).

### 3.3 Short authentication string

```
transcript = sha256(canonicalJson({ domain:"nostr-companion-pairing/v1/transcript",
  identityPubkey, devicePubkey, approverPubkey, relays, secret, expiresAt, approverNonce, label }))
sas = (uint32_be(sha256("nostr-companion-pairing/v1/sas:" + hex(transcript))[0..4]) mod 1000000), 6 digits
pairingId = hex(transcript)
```

Both screens show the SAS. The user confirms they match on both. Implementations MUST NOT create a
pairing record without that confirmation (`sasConfirmed: true`).

Why it works: anyone who reads the QR code learns the secret and can answer, but their approver key
differs from the real phone's, so the transcript and SAS differ. The `approverNonce` travels encrypted to
the device key, so a man in the middle cannot predict the real phone's SAS to grind a collision.
A random guess matches with probability 1 in 10^6 per pairing attempt.

### 3.4 Pairing record and bindings

```json
{ "v":1, "pairingId", "identityPubkey", "devicePubkey", "approverPubkey", "relays", "label",
  "createdAt", "epoch", "prevPairingId" }
```

The record is signed twice as kind 24251 with content = canonical JSON of the record:

1. by the **identity** key (the user's npub vouches for this approver), and
2. by the **approver** key (the phone accepts the role).

A paired state is the record plus both binding events. Verifiers check both signatures, both authors and
that each content equals the canonical record byte for byte.

## 4. Re-pairing and unpairing

Changing or removing the approver must be authorised by the **current** approver. The approver signs a
kind 24254 event:

```json
{ "v":1, "type":"pairing-transition", "action":"revoke"|"replace", "pairingId", "nextPairingId", "createdAt" }
```

- `revoke`: `nextPairingId` is null. The pairing ends.
- `replace`: `nextPairingId` names the replacement. The replacement record MUST have
  `prevPairingId = current.pairingId`, `epoch = current.epoch + 1` and the same identity.
- An authorisation is valid for 600 seconds after `createdAt` (with 120 seconds of clock tolerance).

A new pairing while one is active is refused without a matching `replace` authorisation. A first pairing
MUST be epoch 0. Typically the device asks for the authorisation through the approval protocol (method
`pairing.replace` or `pairing.revoke`), and the phone emits the transition event when the user approves.

## 5. Approval protocol

### 5.1 Request (device to approver, kind 24252)

```json
{ "v":1, "type":"approval-request", "id":<32 hex>, "pairingId", "method", "origin", "summary",
  "paramsHash"?, "createdAt", "expiresAt", "nonce":<32 hex> }
```

- `method`: `[a-z0-9_.:-]{1,64}`. `origin`: a URL-like `scheme://...` up to 256 chars.
- `summary`: up to 280 chars, no control or bidi override characters.
- `paramsHash`: optional sha256 hex of the exact parameters the device will act on.
- Lifetime: `0 < expiresAt - createdAt <= 600` (default 120).
- `requestHash = sha256(canonicalJson(request))`.

The approver checks: author is the paired device, `p` is itself, decryption, exact field set,
`pairingId`, not from the future (120 s tolerance), not expired, and that `id` has not been seen (replay
ledger kept until `expiresAt + 120`).

### 5.2 Response (approver to device, kind 24253)

```json
{ "v":1, "type":"approval-response", "pairingId", "requestId", "requestHash", "decision":"approve"|"deny", "respondedAt" }
```

The device checks: author is the paired approver, `p` is itself, decryption, exact field set,
`pairingId`, `requestId` and `requestHash` equal to the pending request, and that this request has not
already been answered. An `approve` is honoured only if both `respondedAt` and the local clock are at or
before `expiresAt`. A late `deny` is still honoured.

## 6. Wake payload

Push notifications are out of scope. A push MAY carry only `{"type":"wake","v":1}`. The app then fetches
from its relays. No ids, methods, origins or keys go through a push provider.

## 7. Versioning

`v` is 1 everywhere. Any field set not exactly matching this document is rejected.
