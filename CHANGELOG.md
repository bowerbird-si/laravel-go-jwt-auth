# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-30

### Changed

- **Breaking:** `Issue` rejects custom `sub`, `prv`, `jti`, `iss`, `iat`, `nbf` and `exp` claims from subjects and inline options.
- **Breaking:** `AuthenticateAndRenew` checks the refresh window before calling the handler.
- Register parser input keys with Laravel's old input exclusions. Key and dotenv reads require regular files. The certificate command accepts `--passphrase-file`.

### Migration from 0.3

Before:

```go
manager.Issue(ctx, user, jwtauth.WithIssueClaims(map[string]any{"iss": issuer}))
```

After:

```go
manager.Issue(ctx, user, jwtauth.WithIssuer(issuer))
```

Set the user ID through `JWTIdentifier`, the lifetime through `WithIssueTTL` and the ID generator through `Config.JTI`. Use ordinary authentication on routes that do not require renewal.

## [0.3.1] - 2026-12-29

### Changed

- Declare `MIT AND BSD-3-Clause` as the package licence to cover the code translated from `lcobucci/jwt` 5.7.0, and include the BSD-3-Clause text in `LICENSES/BSD-3-Clause.txt`.

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-jwt-auth v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-jwt-auth@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-jwt-auth v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).
- Implemented `auth.Users.FindByEmail` on test user stores for Laravel for Go v0.4.0.

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-jwt-auth v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-jwt-auth@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-jwt-auth v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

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
