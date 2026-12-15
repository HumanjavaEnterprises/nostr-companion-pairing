# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - unreleased

Protocol version 2. Not wire compatible with 0.1.0.

### Breaking

- `acceptNewPairing` needs `recoverySeenAt` to apply a `recover`; the delay is counted from it as well as from `notBefore`.
- An epoch anchor no longer overrides a verified local pairing unless it names that same pairing.
- Event kinds moved to the block 24260-24266 (24250-24254 overlapped another project). New kinds:
  24265 sealed pairing event, 24266 reserved, 34260 epoch anchor.
- `PROTOCOL_VERSION` is 2. Every event carries `["proto","nostr-companion-pairing","2"]`, checked before
  decrypt or parse (new error code `WRONG_PROTOCOL`). Offer URIs use `v=2`.
- `PairingRecord.approverPubkey` is now `approverPubkeys` (1 to 3); `PairedState.approverBinding` is now
  `approverBindings`.
- `acceptPairResponse` takes a `replay` ledger and returns `{ pending, replay }`.
- Binding and transition events no longer carry a `p` tag and are sent only inside the sealed kind.
- Transition content adds `notBefore` and `recoveryId`.
- Approval requests for listed methods require `paramsHash`.
- Wake payload is a constant 256-byte string with `v: 2`.

### Added
- One pair response per offer (closes repeated online SAS guessing).
- `sealPairingEvent` / `openPairingSeal` private wrapper for bindings and transitions.
- `computeParamsHash`, `verifyRequestParams`, per-method rules for signing, encrypt, decrypt,
  `get_public_key` and `pay_invoice`.
- Multiple approvers: `add_approver`, `revoke_approver`, `createRecordWithoutApprover`; approval requests
  fan out to every approver and any approver may answer.
- Lost-phone recovery: `authoriseRecovery` (identity key, delayed), `cancel_recovery`.
- Epoch anchor: `createEpochAnchor`, `openEpochAnchor`, `latestEpochAnchor`, and an `anchor` option on
  `acceptNewPairing`.
- Non-throwing `try*` wrappers and `toResult`.

### Changed
- `@noble/hashes`, `@noble/curves` and `@noble/ciphers` pinned to 2.5.0.

## [0.1.0] - unreleased

### Added
- Pairing offer URI (`nostr+companionpair:`) with one-time secret and expiry.
- Approver pair response (kind 24250) with HMAC proof of the secret.
- Six-digit short authentication string derived from the full pairing transcript.
- Pairing record bound by both the identity key and the approver key (kind 24251).
- Authorised re-pairing and unpairing by the current approver (kind 24254), with epoch chaining.
- Approval request and response (kinds 24252 and 24253), NIP-44 v2 encrypted, bound to the request hash.
- Pure replay ledger, expiry and clock-skew checks, strict input validation.
- Content-free wake payload helper.
- NIP-44 v2 and NIP-01 events implemented on `@noble/curves`, `@noble/hashes` and `@noble/ciphers`.
- ESM, CommonJS and browser IIFE builds.
