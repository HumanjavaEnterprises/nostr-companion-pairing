# nostr-companion-pairing protocol

Status: **DRAFT, protocol version 3.** Event kinds below are provisional and may change before a stable
release. Nothing here is a ratified NIP.

History: version 1 used kinds 24250 to 24254. Versions 2 and 3 use 24260 to 24266. Version 3 has one
approver per pairing and adds the recovery code (3.6, 4.1). It is not wire compatible with version 2.

## 1. Roles and keys

| Role | Key | Lives in |
| --- | --- | --- |
| Identity | The user's Nostr key (`npub`) | The signer (browser extension) |
| Device | A dedicated keypair for this pairing | The browser extension |
| Approver | One dedicated keypair per pairing | The phone approver app |

All keys MUST be distinct. Device and approver keys are not the identity key and should never sign
anything other than the events in this document.

## 2. Event kinds (provisional)

One contiguous block in the ephemeral range (20000 to 29999), so relays do not store these events, plus one
addressable kind for the epoch anchor.

| Kind | Name | Author | Content | Sent |
| --- | --- | --- | --- | --- |
| 24260 | Pair response | Approver | NIP-44 v2 to device | Directly |
| 24261 | Pairing binding | Identity, and the approver | Canonical JSON pairing record | Only inside 24265 |
| 24262 | Approval request | Device | NIP-44 v2 to the approver | Directly |
| 24263 | Approval response | Approver | NIP-44 v2 to device | Directly |
| 24264 | Pairing transition | Approver, or identity for `recover` | Canonical JSON transition | Only inside 24265 |
| 24265 | Sealed pairing event | Device or approver | NIP-44 v2 of a signed 24261 or 24264 | Directly |
| 24266 | Reserved | | | Not emitted |
| 34260 | Epoch anchor | Identity | NIP-44 v2 to the identity's own key | Addressable, `d` = `nostr-companion-pairing` |

Version 1 used 24250 to 24254, which overlap another project's kinds. Version 2 moved to 24260 to 24266
and version 3 keeps them; only the protocol tag changes.
At the time of writing these kinds did not appear in the registry of kinds or the NIPs README. The block
is not registered upstream.

### 2.1 Protocol tag

Every event in this protocol, inner or outer, carries exactly one tag:

```
["proto", "nostr-companion-pairing", "3"]
```

Verifiers check the kind, then the protocol tag, before decrypting or parsing content. A missing,
duplicated or different protocol tag fails with `WRONG_PROTOCOL`.

Events are standard NIP-01 events with BIP-340 Schnorr signatures. Encrypted content uses NIP-44 version 2.
Events addressed to a peer carry exactly one `p` tag. Binding and transition events carry exactly one
`pairing` tag holding the pairing id.

Canonical JSON: object keys sorted lexicographically, no whitespace, no `undefined`, finite numbers only.

## 3. Pairing

### 3.1 Offer (browser)

The browser generates a device keypair and shows:

```
nostr+companionpair:<devicePubkey>?v=3&id=<identityPubkey>&relay=<wss url>[&relay=...]&secret=<64 hex>&exp=<unix>
```

- `secret` is 32 random bytes, single use. The offer is sensitive while it is valid.
- `exp` is at most 900 seconds ahead (default 300).
- Parsers MUST reject unknown parameters, repeated single-valued parameters, uppercase hex, non-`ws(s)`
  relays, and expired offers. A `v` other than 3 fails with `WRONG_PROTOCOL`.

### 3.2 Response (phone)

The phone generates an approver keypair and a 32-byte `approverNonce`, then sends kind 24260 to the device:

```json
{ "v":3, "type":"pair-response", "identityPubkey", "devicePubkey", "approverNonce", "label", "proof", "respondedAt" }
```

`proof = HMAC-SHA256(secret, "nostr-companion-pairing/v3/pair-response|" + identity + "|" + device + "|" + approver + "|" + approverNonce)`.

The device verifies the signature, kind, protocol tag, `p` tag, decryption, exact field set, offer match,
expiry and the proof (constant-time compare).

**One response per offer.** The device accepts exactly one valid response per offer. After it, the offer
is consumed (replay ledger key `offer:` + sha256 of a domain-separated secret, kept until expiry plus
tolerance) and any later response fails with `REPLAY`, whoever sent it. Invalid responses (wrong proof,
bad encryption) do not consume the offer.

### 3.3 Short authentication string

```
transcript = sha256(canonicalJson({ domain:"nostr-companion-pairing/v3/transcript",
  identityPubkey, devicePubkey, approverPubkey, relays, secret, expiresAt, approverNonce, label }))
sas = (uint32_be(sha256("nostr-companion-pairing/v3/sas:" + hex(transcript))[0..4]) mod 1000000), 6 digits
pairingId = hex(transcript)
```

Both screens show the SAS. No pairing record is created, and nothing from the pairing is acted on, until
both the transcript is verified and the user has confirmed that the SAS matches on both screens
(`sasConfirmed: true`). After a mismatch or a cancel, both sides discard the pending state and the offer and
start again with a new offer.

Why six digits is enough: anyone who reads the QR code learns the secret and can answer, but their
approver key differs from the real phone's, so the transcript and SAS differ. The honest `approverNonce`
travels encrypted to the device key, so an attacker cannot see it and cannot grind a matching SAS offline.
Because each offer accepts one response, an attacker gets one online guess per offer the user scans,
succeeding with probability 1 in 10^6, and a failed guess is visible to the user as a mismatch.

### 3.4 Pairing record and bindings

```json
{ "v":3, "pairingId", "identityPubkey", "devicePubkey", "approverPubkey", "relays", "label",
  "createdAt", "epoch", "prevPairingId",
  "recoveryDelays": { "withCode", "identityOnly", "escalated" },
  "recoveryCode": { "commitment", "salt" } | null }
```

- `recoveryDelays` (seconds) is always present. Defaults: `withCode` 86400 (24 h), `identityOnly`
  259200 (72 h), `escalated` 2592000 (30 days). Bounds: `withCode >= 3600`, `identityOnly >= 86400`,
  `escalated >= identityOnly`, each at most 90 days. The delays are fixed by the identity-signed record,
  so the party starting a recovery cannot choose them.
- `recoveryCode` is null when no code was set up at pairing. Otherwise it holds the commitment and salt
  of 3.6, both 64 lowercase hex. Exact keys everywhere.

The record is signed as kind 24261 with content = canonical JSON of the record and tags `proto` and
`pairing`:

1. by the **identity** key (the user's npub vouches for this approver), then
2. by the **approver** key.

A paired state is the record, the identity binding and the approver binding. Verifiers check both
signatures, authors and that each content equals the canonical record byte for byte.

### 3.5 Sealed transport

Binding (24261) and transition (24264) events are inner events. They are never published bare. To send
one, the sender wraps it:

```
outer = { kind:24265, pubkey:<sender device or approver key>, tags:[proto, ["p", recipient]],
          content: nip44_v2(JSON(inner), conversationKey(sender, recipient)) }
```

The recipient checks the outer signature, kind, protocol tag, that `p` is itself, that the outer signer is
an expected pairing key, decrypts, then verifies the inner event in full (signature, kind, protocol tag)
and, where known, that the inner signer is expected. The outer event shows only the two pairing keys,
kind and timing. Identity key, label, relays, pairing id and epoch stay inside. This is a NIP-17 style
seal without a gift-wrap random key: the kinds are ephemeral and the `p` tag reveals the counterparty in
either case.

### 3.6 Recovery code

An optional, high-entropy secret shown to the user once at pairing, for the lost-phone case.

- **Body:** 17 random bytes with the top 6 bits cleared (130 bits), written as 26 Crockford Base32
  characters (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), most significant first.
- **Checksum:** the first 20 bits of `sha256(utf8("nostr-companion-pairing/v3/recovery-code") || body)`,
  as 4 more characters.
- **Display:** the 30 characters as 6 groups of 5 joined by `-`.
- **Parsing:** remove spaces and hyphens, uppercase, read `I` and `L` as `1` and `O` as `0`. Any other
  character outside the alphabet (including `U`) or a length other than 30 fails with `MALFORMED`. A
  checksum mismatch fails with `RECOVERY_CODE_CHECKSUM`, before any key derivation.
- **Commitment:** `salt` is 32 random bytes per pairing.
  `recoveryKey = HKDF-SHA256(ikm = body, salt = salt, info = "nostr-companion-pairing/v3/recovery-key", L = 32)`.
  If that is not a valid secp256k1 secret key (probability about 2^-128), retry with one counter byte
  (1, 2, ...) appended to `info`. `commitment` is the x-only public key of `recoveryKey`.
- **Proof:** the code is never transmitted. A `recover` with `mode: "code"` carries
  `recoveryProof`, a BIP-340 signature by `recoveryKey` over
  `sha256(canonicalJson({ domain:"nostr-companion-pairing/v3/recovery-proof", pairingId, nextPairingId,
  createdAt, notBefore, identityPubkey }))`. It is bound to that one transition and cannot be moved to
  another `nextPairingId`, timing or pairing.

130 bits with a per-pairing salt make precomputation across pairings pointless, so a fast KDF is enough
(this follows the look-up secret guidance of NIST SP 800-63B; no slow password hash is needed).

The caller shows the code once and never stores or sends it. Using the code does not consume it, but a
successful recovery creates a new pairing, which gets a new code. A pairing created without a code has no
code path.

## 4. Changes to a pairing

Every change produces a new record with `prevPairingId = current.pairingId`, `epoch = current.epoch + 1`
and the same identity. Transitions are kind 24264:

```json
{ "v":3, "type":"pairing-transition", "action", "pairingId", "nextPairingId", "createdAt", "notBefore",
  "recoveryId", "mode", "recoveryProof", "cancellations" }
```

| Action | Signed by | `nextPairingId` | Extra rule |
| --- | --- | --- | --- |
| `revoke` | approver | null | The pairing ends. |
| `replace` | approver | required | New phone via SAS. Applies immediately. |
| `recover` | identity key | required | `mode` is `code`, `identity` or `escalated`; `notBefore - createdAt >= recoveryDelays[mode]` (`code` uses `withCode`). |
| `cancel_recovery` | approver | null | `recoveryId` = event id of the `recover` being cancelled. Only affects `mode: "identity"`. |

Fields that do not apply to an action MUST be null: `notBefore` and `mode` are set only for `recover`,
`recoveryProof` only for `recover` with `mode: "code"` (128 hex), `cancellations` only for `recover` with
`mode: "escalated"`, and `recoveryId` only for `cancel_recovery`.

- `revoke` and `replace` are valid for 600 seconds after `createdAt` (with 120 seconds of clock
  tolerance). A `cancel_recovery` has no lifetime of its own: it stays valid as long as the recovery it
  cancels.
- A new pairing while one is active is refused without a matching authorisation. With nothing active and
  no anchor, a first pairing MUST be epoch 0. Typically the device asks for the authorisation through the
  approval protocol (method `pairing.replace` and so on), and the phone emits the transition event when
  the user approves.
- The epoch is the `pairingId`. `replace` and `revoke` move to a new pairing (or none), which voids every
  pending `recover` against the old one, including an escalated one.

### 4.1 Recovery paths

1. **Identity key plus recovery code** (`mode: "code"`). Applies `withCode` (default 24 h) after it is
   first seen. The record must carry a code (`RECOVERY_UNAVAILABLE` otherwise) and `recoveryProof` must
   verify against `recoveryCode.commitment`. The approver CANNOT cancel it.
2. **Identity key only** (`mode: "identity"`). Applies `identityOnly` (default 72 h) after it is first
   seen. It is void if the approver of the current record has signed a valid `cancel_recovery` naming it
   with `createdAt < notBefore`.
   - **Escalation** (`mode: "escalated"`). Once the approver has cancelled 2 identity-mode recoveries in
     this pairing, the identity key may sign a recovery that embeds those 2 `cancel_recovery` events in
     `cancellations`. It applies after `escalated` (default 30 days) and cannot be cancelled. The verifier
     checks that there are exactly 2, each a valid `cancel_recovery` signed by the approver of this record,
     for this `pairingId`, naming distinct `recoveryId`s, with `createdAt` strictly before the escalated
     recovery's `createdAt`.
   - The cap is counted by distinct `recoveryId` within one `pairingId`, and is proven by data inside the
     event, so no verifier needs a local counter. A third identity-mode recovery is still allowed and
     cancellable, but escalation makes it pointless.
   - Cancels are taken at face value: the verifier does not check that each `recoveryId` names a real
     identity-mode recovery. Only the approver can sign a cancel, so the only party that could inflate the
     count is the approver itself, which can always cancel anyway. Embedding the cancelled recoveries as
     well would make the event larger and adds no protection.
3. **Replace with the old phone present** (`replace`). Approver-authorised and immediate, with SAS for the
   new phone and a new recovery code.

### 4.2 Timing

- The identity key chooses `createdAt`, so the verifier MUST count the delay from the local time it first
  saw and verified the `recover` (`recoverySeenAt`, persisted before acting). It applies only when
  `now >= notBefore` and `now >= recoverySeenAt + (notBefore - createdAt)`. A backdated `recover`
  therefore cannot skip the delay. `recoverySeenAt` earlier than `createdAt - 120` is `MALFORMED`.
- If the local clock is earlier than `recoverySeenAt` (a clock rollback), the recovery fails with
  `NOT_YET_VALID`.
- A `recover` may be applied until `notBefore + 7 days`; after that it fails with `EXPIRED`.

## 5. Epoch anchor

To survive an extension wipe, the identity key keeps an addressable kind 34260 record, `d` tag
`nostr-companion-pairing`, whose content is NIP-44 v2 encrypted to the identity's own key (conversation
key of the identity secret with its own public key):

```json
{ "v":3, "status":"active"|"revoked", "paired":<PairedState> }
```

Only the owner can read it. The caller republishes it after every change; the library does no I/O.
When several are found, the newest `created_at` wins, then the higher epoch.

The anchor is signed by the identity key alone, so anyone holding that key can mint one. It therefore
never outranks verified local state: with a local pairing present, an anchor is used only if it names that
same pairing (for example to report it revoked), and any other anchor is ignored. With no local state
(after a wipe) the anchor is authoritative:

- `active`: the candidate is either the anchored pairing itself (restore), or a properly authorised
  change chaining from it. An epoch 0 pairing is rejected.
- `revoked`: the candidate MUST chain from the revoked pairing (`prevPairingId`, `epoch + 1`). No further
  authorisation is needed because the revoke was already authorised.

## 6. Approval protocol

### 6.1 Request (device to approver, kind 24262)

```json
{ "v":3, "type":"approval-request", "id":<32 hex>, "pairingId", "method", "origin", "summary",
  "paramsHash"?, "createdAt", "expiresAt", "nonce":<32 hex> }
```

- `method`: `[a-z0-9_.:-]{1,64}`. `origin`: a URL-like `scheme://...` up to 256 chars.
- `summary`: up to 280 chars, no control or bidi override characters.
- `paramsHash`: required for the methods in 6.3, optional otherwise.
- Lifetime: `0 < expiresAt - createdAt <= 600` (default 120).
- `requestHash = sha256(canonicalJson(request))`.
- The device sends the request to the approver, one event per request.

The approver checks: kind and protocol tag, author is the paired device, `p` is itself and it is the approver of the pairing,
decryption, exact field set, `pairingId`, not from the future (120 s tolerance), not expired, and that `id`
has not been seen (replay ledger kept until `expiresAt + 120`). Before offering "approve" it recomputes
`paramsHash` from the parameters it displays (`REQUEST_MISMATCH` otherwise).

### 6.2 Response (approver to device, kind 24263)

```json
{ "v":3, "type":"approval-response", "pairingId", "requestId", "requestHash", "decision":"approve"|"deny", "respondedAt" }
```

The device checks: kind and protocol tag, author is the approver, `p` is itself, decryption,
exact field set, `pairingId`, `requestId` and `requestHash` equal to the pending request, and that this
request has not already been answered (one answer per request). An `approve` is honoured
only if both `respondedAt` and the local clock are at or before `expiresAt`. A late `deny` is still
honoured.

### 6.3 paramsHash rules

```
paramsHash = sha256(canonicalJson({ domain:"nostr-companion-pairing/params/v1", method, ...fields }))
```

| Method | Fields |
| --- | --- |
| `sign_event` | `preimage` = the NIP-01 id preimage `JSON.stringify([0,pubkey,created_at,kind,tags,content])`, `id` |
| `nip04_encrypt`, `nip44_encrypt` | `peerPubkey`, `plaintextSha256` = sha256 hex of the UTF-8 plaintext |
| `nip04_decrypt`, `nip44_decrypt` | `peerPubkey`, `ciphertextSha256` = sha256 hex of the ciphertext string. The plaintext is never included. |
| `get_public_key` | none |
| `pay_invoice` | `amountMsat` (integer, at least 1), `payeeNodeId` (66 hex), `descriptionHash` (invoice `h`, or sha256 of `d`), `paymentHash` |

Methods not listed have no rule: the caller supplies `paramsHash` itself, or omits it. Whether
`pay_invoice` belongs in this protocol at all is open; its rule is provisional.

## 7. Wake payload

Push notifications are out of scope. A push MAY carry only the fixed 256-byte string
`{"type":"wake","v":3,"p":"000...0"}` (padding to exactly 256 bytes). It never carries a request hash, kind,
pairing id, method, origin or key. The app then fetches from its relays.

Guidance, not enforced: add random delay (jitter) before sending a wake, consider occasional cover wakes,
and use high push priority only for approval prompts.

## 8. Errors and results

Every rejection throws `PairingError` with a typed `code`: `MALFORMED`, `BAD_SIGNATURE`, `WRONG_KIND`,
`WRONG_PROTOCOL`, `WRONG_SENDER`, `WRONG_RECIPIENT`, `DECRYPT_FAILED`, `EXPIRED`, `NOT_YET_VALID`, `REPLAY`,
`SECRET_MISMATCH`, `PAIRING_MISMATCH`, `REQUEST_MISMATCH`, `UNAUTHORISED_TRANSITION`, `SAS_NOT_CONFIRMED`,
`RECOVERY_CODE_CHECKSUM` (a typo in an entered code), `RECOVERY_CODE_MISMATCH` (a code that parses but
does not open the commitment) and `RECOVERY_UNAVAILABLE` (a code recovery for a record with no code).
`try*` wrappers and `toResult` return `{ ok: true, value } | { ok: false, code, reason }` instead.

## 9. Versioning

`v` is 3 everywhere and the protocol tag carries `"3"`. Any field set not exactly matching this document
is rejected. Version 1 and version 2 events fail with `WRONG_PROTOCOL`.

The paramsHash domain stays `nostr-companion-pairing/params/v1` on purpose: the paramsHash rules did not
change between versions, so the same parameters hash the same way.
