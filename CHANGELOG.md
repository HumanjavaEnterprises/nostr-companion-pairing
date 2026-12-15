# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions before the first npm release were never published; the version number tracks the wire format.

## [0.4.0] - 2026-12-15

- Minimum Node.js is now 24.24.0 (Node security release 2026-12-07).

## [0.3.0] - 2026-12-15

Protocol version 3. Not wire compatible with 0.2.0.

### Breaking

- One approver per pairing: `PairingRecord.approverPubkey` and `PairedState.approverBinding` replace the
  arrays. `MAX_APPROVERS`, the `add_approver` and `revoke_approver` actions, `createRecordWithoutApprover`
  and the `mode` option of `createPairingRecord` are removed.
- `createApprovalRequest` returns a single `event` (no `events` array).
- Records add `recoveryDelays` and `recoveryCode`. Transitions add `mode`, `recoveryProof` and
  `cancellations`.
- `authoriseRecovery` takes a `mode` (`code`, `identity` or `escalated`); `delaySeconds` is removed (delays
  come from the record). `RECOVERY_DELAY` and `MIN_RECOVERY_DELAY` are replaced by
  `DEFAULT_RECOVERY_DELAYS`, `MIN_CODE_DELAY`, `MIN_IDENTITY_DELAY` and `MAX_RECOVERY_DELAY`.
- `cancel_recovery` only affects identity-mode recoveries.
- All domain strings use `/v3/`, the protocol tag is `"3"`, offer URIs use `v=3`, the wake payload has `v: 3`.

### Added

- Recovery code: `generateRecoveryCode`, `parseRecoveryCode`, `formatRecoveryCode`,
  `createRecoveryCommitment`, `createPairingRecordWithRecoveryCode`. 130 bits, Crockford Base32 with a
  checksum; the record stores only a salted commitment and the code is never sent.
- Three recovery paths: identity key plus code (24 h, no cancel), identity key only (72 h, cancellable),
  escalated identity-only (30 days, no cancel) after 2 approver cancels per pairing.
- Error codes `RECOVERY_CODE_CHECKSUM`, `RECOVERY_CODE_MISMATCH` and `RECOVERY_UNAVAILABLE`.
- `tryParseRecoveryCode` and `tryAuthoriseRecovery`.
- `acceptNewPairing` rejects a recover when the clock is earlier than `recoverySeenAt`.
- `check:pkg` script (publint, are-the-types-wrong, `npm pack --dry-run`) run before publishing; typedoc
  `docs` script.

### Changed

- Exports map: `import` and `require` conditions each with their own types, a `./browser` subpath for the
  IIFE bundle, and no `browser` condition (it pointed bundlers at a file with no exports). `main` points at
  the CommonJS build.
- Sourcemaps are no longer built or shipped. `CHANGELOG.md` is included in the package. README usage is
  executed by the test suite. Static badges removed from the README.

## [0.2.0] - not published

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

## [0.1.0] - not published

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
