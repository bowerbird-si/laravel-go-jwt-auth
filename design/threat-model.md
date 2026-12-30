# Threat model

`laravel-go-jwt-auth` issues, parses, verifies, refreshes, and blacklists JSON Web Tokens (JWTs) for stateless authentication in Go and Laravel for Go applications.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`jwtauth.Config`, `laraveljwt.Config`, signing/verification keys, pinned algorithm, static `kid` keyring, TTLs, leeway, required claims) | Raw JWT strings submitted in `Authorization` headers, cookies, query strings, form/JSON bodies, or route parameters |
| Server clock (`Clock`, default UTC wall clock) and configured blacklist storage backend (`Storage` / Laravel `cache.Store`) | Unverified JWT headers (`alg`, `typ`, `kid`, `crit`), unverified payload JSON, and all claim values until the signature and validation checks pass |
| Application user store (`auth.Users[U]`) | Client-supplied credentials and HTTP request headers |

Adversaries:

- A remote unauthenticated attacker sending forged, tampered, replayed, expired, not-yet-valid, oversized, or syntactically malformed JWTs.
- A remote attacker attempting algorithm confusion (`alg: none`, `RS256` signed as `HS256` with the public key, cross-curve ECDSA), `kid` injection (path traversal, unknown/untrusted `kid`), duplicate JSON keys, or unsupported critical header extensions (`crit`).
- A remote attacker racing concurrent refresh or logout requests with the same token to bypass revocation or mint multiple valid sessions from a single-use refresh.
- A local log observer or error-response consumer inspecting application logs, HTTP 401 responses, or debug dumps for leaked bearer tokens, signing secrets, or private keys.

## Assets

- Integrity of authentication: only tokens signed with the pinned algorithm and a trusted key, containing all required claims, within their validity window, matching any subject lock (`prv`), and not revoked on the blacklist may authenticate a request.
- Confidentiality of cryptographic material and bearer tokens in package-controlled sinks. Package diagnostics omit key material and raw tokens. Renewal deliberately returns the new bearer token in the response header.
- Integrity of revocation and refresh rotation: once a token is invalidated or refreshed (past any configured grace period), it must be rejected; storage backend errors must fail closed.
- Server CPU and memory availability. Reject oversized tokens and invalid compact structure before base64 decoding. Within the size bound, checking encoding, JSON, or signatures still consumes resources.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Algorithm confusion (`alg: none`, `RS256` -> `HS256`, algorithm downgrade) | Algorithm is pinned in server configuration. Header `alg` is never used to choose a verifier or key; it must exactly equal the configured algorithm. Symmetric (`HS*`) and asymmetric (`RS*`, `ES*`, `EdDSA`) key constructors are distinct and reject mismatched key types. | `algorithm.go`, `keys.go`, `jws.go` |
| Weak HMAC secrets or undersized asymmetric keys | Enforces RFC 7518 section 3.2 minimum secret lengths (`HS256` >= 32 bytes, `HS384` >= 48 bytes, `HS512` >= 64 bytes), RSA keys >= 2048 bits, exact ECDSA curve binding (`P-256`/`P-384`/`P-521`), and exact Ed25519 key lengths at configuration time. | `algorithm.go`, `keys.go` |
| `kid` header injection or untrusted key lookup | Never treats `kid` as a file path, URL, or query. When a static verification keyring is configured, `kid` is looked up only in that in-memory map, every key in the map is pre-validated for the pinned algorithm, and missing or unknown `kid` fails closed. Single-key mode validates `kid` syntax when present and ignores it for key selection unless `RequireKeyID` is set. | `keys.go`, `jws.go` |
| Unsupported critical headers (`crit`), duplicate JSON keys, non-canonical base64url | Rejects tokens exceeding `MaxTokenBytes` (16 KiB default) before decoding. Requires exact 3 non-empty raw base64url segments (`RawURLEncoding.Strict()`), rejects any `crit` header, rejects duplicate keys and trailing data in header and payload JSON objects, and verifies signatures before trusting claims. | `jws.go` |
| Timing side channels on signature or claim comparison | HMAC signatures use `hmac.Equal`. Subject-lock (`prv`) hashes and required `kid` checks use `crypto/subtle.ConstantTimeCompare`. | `jws.go`, `payload.go`, `keys.go` |
| Clock skew abuse and missing required claims | Validates `required_claims` (default `iss`, `iat`, `exp`, `nbf`, `sub`, `jti`), rejects non-numeric or non-finite timestamp claims, rejects negative leeway/TTL configuration, enforces `iat <= now`, `nbf <= now + leeway`, `exp + leeway >= now`, and enforces `iat + refresh_ttl + leeway >= now` during refresh. | `claims.go`, `payload.go` |
| Refresh and blacklist race conditions (TOCTOU double refresh or grace-period reset) | `Storage.AddIfAbsent` performs atomic insert-if-absent (backed by `sync.Mutex` in `MemoryStorage` and `cache.Store.CompareAndSwap` in `laraveljwt`). `Blacklist.Add` never extends an existing grace timestamp. `Manager.Refresh` atomically claims the old token before issuing a replacement, rejecting concurrent duplicate refreshes when `gracePeriod == 0` or `WithForceForever()` is set, and enforcing existing expiry/forever state when `gracePeriod > 0`. `Refresh(WithForceForever())` stores an immediate permanent revocation atomically and rejects tokens that already have a blacklist entry; `Invalidate(ctx, token, true)` unconditionally upgrades any existing grace entry to permanent revocation. Permanent entries have no expiry in `MemoryStorage` and a 100-year TTL in `CacheStorage`. Zero-grace finite entries block even when the verifier clock lags. Storage errors fail closed. | `blacklist.go`, `manager.go`, `laraveljwt/storage.go` |
| Blacklist bypass via misconfiguration or storage failure | `Storage` errors during `Has`, `Add`, or `AddForever` fail closed with `ErrStorage`. Blacklist enforcement is enabled by default. The adapter rejects `DiscardStore` and `FailoverStore`. Revocation requires one authoritative store with atomic insertion, durable writes, and no eviction of active entries. | `blacklist.go`, `manager.go` |
| Secret, key, or bearer token leakage into logs and errors | `Token`, `Secret`, `KeySet`, `Payload`, `Manager`, and both config types redact credential values for `fmt`, `slog`, JSON, and text marshaling. Package errors use safe diagnostics. Direct reflection, passing raw values such as `token.Raw()`, `secret.Bytes()`, or `cfg.PrivateKey`, and CLI `.env` output are outside automatic redaction. | `errors.go`, `keys.go`, `jws.go`, `laraveljwt/config.go` |
| Cross-model subject impersonation | `LockSubject` defaults to `true`, adding a `prv` claim (SHA-1 hex of the subject model identifier for wire compatibility) and verifying it in constant time when a typed guard authenticates, refreshes, or invalidates a token. Legacy missing-`prv` handling is opt-in. | `payload.go`, `manager.go`, `laraveljwt/guard.go` |
| Cross-service token acceptance | Configured issuer and audience allowlists apply during authentication and refresh. Rotation preserves the audience across claim resets unless an explicit allowed override is provided. | `claims.go`, `manager.go` |
| Token leakage in URLs (query strings / route params) | `AuthHeaders` is the primary parser. Strict header mode accepts a single credential in the configured header. Compatibility parsers also support URL tokens. The default issuer excludes the query string and redacts recognizable JWTs from path segments. The package log handler scrubs compact JWTs and matched token route values when available from request log messages and path attributes. Proxy logs, tracing, application-controlled output, and `Referer` headers are outside that filter. | `parser.go`, `laraveljwt/parser.go`, `docs/security.md` |
| Cookie tampering or unencrypted cookie acceptance | When `DecryptCookies` is enabled, cookie values are decrypted via Laravel's authenticated `crypt` encrypter and fail closed with `ErrTokenInvalid` on decryption failure without falling back to plaintext. | `parser.go`, `laraveljwt/parser.go` |
| Parser crashes or DoS on hostile input | Native Go fuzz targets exercise token structure parsing, JWS decoding/verification, HTTP header, query, cookie and body parsing, and PBES2 PEM key decryption with committed seed corpora. | `fuzz_test.go` |

## Assumptions

- Applications serve JWT-authenticated endpoints over TLS (HTTPS).
- In multi-instance deployments, all workers use the same authoritative revocation store (such as Redis or a database configured for durable writes and no active-entry eviction).
- Applications without issuer and audience allowlists use signing keys isolated to the application and token purpose.
- Clock synchronization (NTP) across servers stays within the configured `Leeway` (default `0`).

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all conformance and security tests, race detector (`go test -race`), and the Go fuzz targets over their seed corpora.

## Issuance and renewal

The subject and inline claim maps cannot replace registered issuance fields. Renewal checks the refresh window before entering a handler and checks again during rotation. A precheck reserves no storage entry. Use idempotent handlers for concurrent requests. Registered form input keys are excluded from flashed input.
