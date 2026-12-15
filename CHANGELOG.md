# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
