# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- Standard-library JWT signing and verification for HMAC, RSA, ECDSA, and EdDSA, with pinned algorithms, PEM and encrypted PKCS#8 keys, and static key rotation by `kid`.
- Token issuance, claim accessors and matching, time and subject checks, issuer and audience allowlists, and refresh that preserves the validated audience.
- Revocation with atomic store insertion, optional grace, immediate zero-grace enforcement across workers, and logout of expired access tokens within their refresh window.
- Laravel for Go integration with typed guards, optional authentication, authorization and renewal middleware, and cache-backed revocation. Renewal sends the replacement only after a buffered 2xx response without a cause and sets `Cache-Control: no-store`.
- Configurable header, query, input, route, and cookie parsers, including strict header-only credential handling and authenticated cookie decryption.
- `jwt:secret` and `jwt:generate-certs` commands available on first install before signing keys are configured.
- Redacted formatting, logging, and marshaling for credential types and configuration.
- PHP conformance coverage (112 fixtures) and a [migration guide](docs/migrating-from-php.md).
