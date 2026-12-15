# 0001: Use the Go standard library for JWS signing and verification

Date: 2026-12-15
Status: Accepted

## Context

`laravel-go-jwt-auth` implements RFC 7515 / RFC 7519 JSON Web Tokens matching `php-open-source-saver/jwt-auth` v2.10.0 on `lcobucci/jwt` 5.7.0, supporting HS256/384/512, RS256/384/512, ES256/384/512, and EdDSA.

Two implementation options were evaluated for the framework-free core package:

1. Use the Go standard library (`crypto/hmac`, `crypto/sha256`, `crypto/sha512`, `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/x509`, `crypto/pbkdf2`, `crypto/aes`, `crypto/cipher`, `crypto/rand`, `crypto/subtle`, `encoding/base64`, `encoding/json`, `encoding/pem`, `encoding/asn1`).
2. Depend on `github.com/golang-jwt/jwt/v5` (MIT).

## Decision

Use the Go standard library in the core package (`package jwtauth`), with zero third-party dependencies.

## Consequences

- **Zero external dependencies in core:** keeps the supply-chain surface minimal and guarantees clean 32-bit (`GOARCH=386`) and cross-platform builds. A unit test (`stdlib_test.go`) enforces that root production files import only the Go standard library.
- **Exact algorithm and key enforcement:** the verifier pins the configured algorithm and key type directly, rejects `"none"` and unsupported `crit` headers unconditionally, enforces RFC 7518 section 3.2 minimum HMAC key lengths (32/48/64 bytes for HS256/384/512) and RSA >= 2048-bit keys, enforces exact ECDSA curve and fixed-width raw `R || S` signature lengths (64/96/132 bytes), and performs strict duplicate-key and canonical base64url checks.
- **Exact claim semantics:** timestamp boundaries (`exp`, `nbf`, `iat`, `refresh_ttl`, `leeway`), required claims, and integer timestamp handling match the PHP fixtures without working around a third-party library's claim defaults.
- **Passphrase-encrypted PEM private keys:** Go 1.24+ includes `crypto/pbkdf2` in the standard library, enabling pure-stdlib PKCS#8 PBES2 decryption (`ENCRYPTED PRIVATE KEY`) alongside unencrypted PKCS#8, PKCS#1, and SEC1 PEM keys.
- **Maintenance trade-off:** we own and fuzz the JWS parser, base64url decoder, and PBES2 PEM helper directly. Native Go fuzz targets cover every parser of untrusted input.
