# Security Policy

## Reporting a vulnerability

Please report security problems privately. Do not open a public issue.

Use GitHub's private reporting: https://github.com/HumanjavaEnterprises/nostr-companion-pairing/security/advisories/new

Please include what is affected, how to reproduce it, and the version you used.

## What to expect

- We acknowledge reports within **3 business days**.
- We give an initial assessment within **7 business days**.
- We agree a disclosure timeline with you before anything is made public, and credit you
  if you wish once a fix is released.

## Supported versions

Security fixes go into the latest published version on npm. Please update before
reporting.

| Version | Supported |
|---|---|
| 0.4.x | Yes |
| Older | No, please update |

## Status

This is a DRAFT protocol (protocol version 3, package 0.4.0). It has not been independently audited. The cryptography is
delegated to the audited `@noble/curves`, `@noble/hashes` and `@noble/ciphers` packages (pinned exact
versions). NIP-44 v2 is checked against the published spec vector.

## Threat model

### What it defends against

| Threat | Defence |
| --- | --- |
| Someone photographs the QR code and races the phone | Different approver key gives a different SAS; the user sees a mismatch and does not confirm. Each offer accepts one response, so the attacker gets one guess (1 in 10^6) per scanned offer and cannot grind offline: the honest `approverNonce` is encrypted to the device key. |
| Network attacker without the QR secret answers the offer | HMAC proof over the one-time secret fails (`SECRET_MISMATCH`). |
| Relay reads traffic | Pair responses, requests and responses are NIP-44 v2 encrypted. Bindings and transitions travel sealed (kind 24265), so the identity key, label, relays, pairing id and epoch never appear in clear. The relay sees kinds, the two pairing keys, `p` tags and timing. |
| Events from another protocol on overlapping kinds | Dedicated kind block and a mandatory `proto` tag, checked before any decrypt or parse (`WRONG_PROTOCOL`). |
| Approval for different parameters than shown | `paramsHash` rules per method; the approver recomputes the hash from what it displays. |
| Relay or attacker replays a request or an approval | Replay ledger on both sides, keyed by request id, kept until expiry plus tolerance. |
| Old approval reused for a new action | Response is bound to the exact `requestHash`, including method, origin, summary and `paramsHash`. |
| Late approval | `approve` after `expiresAt` is refused on both sides. |
| Another device or phone injects events | Author and `p` tag must match the pairing record. |
| Extension silently re-pairs to skip the approver | Every change needs a signed transition from the approver, and records chain by epoch and `prevPairingId`. |
| Extension wipes its state to restart at epoch 0 | The identity-signed epoch anchor (kind 34260) records the latest pairing; with it present, epoch 0 is rejected and a revoked pairing must be chained from. An anchor never overrides verified local state, because the identity key alone can mint one. |
| Identity key holder backdates a `recover` to skip the delay | The delay is also counted from the local time the device first saw the `recover` (`recoverySeenAt`). |
| Lost phone | Three paths. Identity key plus recovery code: unpair after 24 h (configurable, minimum 1 h) with no cancel. Identity key only: 72 h, and the approver may cancel up to 2 times per pairing, after which an identity-only recovery runs on a 30-day delay that cannot be cancelled. Old phone still present: `replace`, immediate. |
| A stolen phone blocks recovery forever | The cancel cap is bounded: after 2 cancels the escalated recovery embeds both approver-signed cancels and cannot be cancelled. The proof is data inside the event, so no verifier keeps a counter. |
| A recovery code leaks from the wire | The code is never sent. A recovery carries only a signature by a code-derived key, bound to one transition (`pairingId`, `nextPairingId`, `createdAt`, `notBefore`, identity). |
| Precomputing codes across pairings | Per-pairing 32-byte salt and 130 bits of entropy. A fast HKDF is enough for a random look-up secret of this size (NIST SP 800-63B), so no slow KDF is used. |
| Tampered events or records | NIP-01 id and Schnorr signature checks; bindings must cover the canonical record exactly. |
| Malformed or hostile input | Strict field sets, lengths, formats, no control or bidi override characters in human-readable text. |

### What it does not defend against

- **A fully compromised extension.** The extension holds the identity key. If it is malicious it can sign
  with the identity key directly without asking anyone. The approver protects honest-but-pressured code
  paths and gives the user a second screen; it is not a hardware boundary for the identity key.
- **The recovery path is an identity-key power.** Whoever holds the identity key can start a `recover`.
  The delays and the cancel exist so the user notices; they only help if the approver is online during
  the delay and the cancel reaches the verifying device. A malicious extension already holds the identity key
  (see above).
- **Anchor availability.** The epoch anchor only helps if the caller publishes it after each change and
  fetches it before accepting a pairing. A wipe combined with relays that withhold the anchor falls back to
  the version 1 behaviour.
- **A compromised phone.** It can approve anything it is asked.
- **The user confirming a SAS without comparing it.**
- **Metadata.** Relays observe which pairing keys talk, when, and how often. The constant-size wake
  payload hides content from push providers but not timing; jitter and cover wakes are caller choices.
- **Clock manipulation** beyond the 120 second tolerance window on either device.

### Caller responsibilities

- Keep device and approver secret keys in platform secure storage. Never reuse the identity key for them.
- Persist the `ReplayState` returned by each call. Discarding it re-opens replay windows.
- Display `summary` and `origin` exactly, and make the SAS confirmation an explicit user action.
- Send binding and transition events only through `sealPairingEvent`; publishing the inner events links
  the identity to the approver keys.
- Persist the replay ledger passed to `acceptPairResponse` until the offer expires, and start a new offer
  after any SAS mismatch or cancel.
- Use `computeParamsHash` on the device and `verifyRequestParams` on the approver, over the exact
  parameters the device will act on.
- Publish a fresh epoch anchor after every pairing change, and pass the latest one to `acceptNewPairing`.
- Show the recovery code once at pairing. Never store it and never send it.
- Persist `recoverySeenAt` before acting on a `recover`.
- Pass every identity-mode `cancel_recovery` seen to `acceptNewPairing` before applying a recovery.
- Show "Recovery was cancelled from your phone" (or equivalent) on every cancel.
- Republish the epoch anchor after every change.

## Residual risks found in review

Accepted trade-offs:

- **Identity key plus 2 cancels reaches an uncancellable unpair in 30 days.** Someone holding only the
  identity key can start two identity-mode recoveries; once the owner cancels both, the escalated path
  runs. The owner's defence in that window is `replace` or `revoke`, which move the epoch and void it.
- **Identity key plus recovery code unpairs in 24 h with no cancel.** The code is as sensitive as the
  phone. Store it offline.
- **Single approver.** Losing both the phone and the code leaves only the 72 h or 30-day path.
- **After a wipe the anchor is trusted.** With no local state, an anchor minted by someone holding the
  identity key is accepted. That attacker can already sign as the user, so this adds no new power over the
  identity, but it does bypass the approver gate for this extension.
- **Anchor metadata.** The anchor's `d` and `proto` tags are public and show that the identity uses this
  protocol, though not the pairing contents.
