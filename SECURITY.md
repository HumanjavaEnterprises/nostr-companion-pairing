# Security Policy

## Reporting

Please report vulnerabilities privately through GitHub security advisories on this repository rather than
in a public issue.

## Status

This is a DRAFT protocol at version 0.1.0. It has not been independently audited. The cryptography is
delegated to the audited `@noble/curves`, `@noble/hashes` and `@noble/ciphers` packages (pinned exact
versions). NIP-44 v2 is checked against the published spec vector.

## Threat model

### What it defends against

| Threat | Defence |
| --- | --- |
| Someone photographs the QR code and races the phone | Different approver key gives a different SAS; the user sees a mismatch and does not confirm. |
| Network attacker without the QR secret answers the offer | HMAC proof over the one-time secret fails (`SECRET_MISMATCH`). |
| Relay reads traffic | Pair responses, requests and responses are NIP-44 v2 encrypted. The relay sees kinds, pubkeys, `p` tags and timing. |
| Relay or attacker replays a request or an approval | Replay ledger on both sides, keyed by request id, kept until expiry plus tolerance. |
| Old approval reused for a new action | Response is bound to the exact `requestHash`, including method, origin, summary and `paramsHash`. |
| Late approval | `approve` after `expiresAt` is refused on both sides. |
| Another device or approver injects events | Author and `p` tag must match the pairing record. |
| Extension silently re-pairs to skip the approver | Re-pair and unpair need a signed transition from the current approver, and records chain by epoch and `prevPairingId`. |
| Tampered events or records | NIP-01 id and Schnorr signature checks; bindings must cover the canonical record exactly. |
| Malformed or hostile input | Strict field sets, lengths, formats, no control or bidi override characters in human-readable text. |

### What it does not defend against

- **A fully compromised extension.** The extension holds the identity key. If it is malicious it can sign
  with the identity key directly without asking anyone. The approver protects honest-but-pressured code
  paths and gives the user a second screen; it is not a hardware boundary for the identity key.
- **Losing state on the device side.** An extension that deletes its pairing state and starts again at
  epoch 0 can only be caught by a party that remembers the previous pairing (the phone, or any verifier
  that tracks the latest binding). See open questions in the README.
- **A compromised phone.** It can approve anything it is asked.
- **The user confirming a SAS without comparing it.**
- **Metadata.** Relays observe which keys talk, when, and how often.
- **Clock manipulation** beyond the 120 second tolerance window on either device.

### Caller responsibilities

- Keep device and approver secret keys in platform secure storage. Never reuse the identity key for them.
- Persist the `ReplayState` returned by each call. Discarding it re-opens replay windows.
- Display `summary` and `origin` exactly, and make the SAS confirmation an explicit user action.
- Transport binding and transition events privately (for example inside NIP-44 content to the peer);
  publishing them links the identity to the approver key.
- Compute `paramsHash` over the exact bytes the device will act on, and re-check it before acting.
