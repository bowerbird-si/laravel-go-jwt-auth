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
- Confidentiality of cryptographic material and bearer tokens: HMAC secrets, private keys, passphrases, and raw JWTs must never appear in error strings, `fmt` formatting, structured logs, or HTTP responses.
- Integrity of revocation and refresh rotation: once a token is invalidated or refreshed (past any configured grace period), it must be rejected; storage backend errors must fail closed.
- Server CPU and memory availability: oversized or malformed tokens must be rejected before base64 decoding, JSON parsing, or cryptographic verification.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Algorithm confusion (`alg: none`, `RS256` -> `HS256`, algorithm downgrade) | Algorithm is pinned in server configuration. Header `alg` is never used to choose a verifier or key; it must exactly equal the configured algorithm. Symmetric (`HS*`) and asymmetric (`RS*`, `ES*`, `EdDSA`) key constructors are distinct and reject mismatched key types. | `algorithm.go`, `keys.go`, `jws.go` |
| Weak HMAC secrets or undersized asymmetric keys | Enforces RFC 7518 section 3.2 minimum secret lengths (`HS256` >= 32 bytes, `HS384` >= 48 bytes, `HS512` >= 64 bytes), RSA keys >= 2048 bits, exact ECDSA curve binding (`P-256`/`P-384`/`P-521`), and exact Ed25519 key lengths at configuration time. | `algorithm.go`, `keys.go` |
| `kid` header injection or untrusted key lookup | Never treats `kid` as a file path, URL, or query. When a static verification keyring is configured, `kid` is looked up only in that in-memory map, every key in the map is pre-validated for the pinned algorithm, and missing or unknown `kid` fails closed. Single-key mode validates `kid` syntax when present and ignores it for key selection unless `RequireKeyID` is set. | `keys.go`, `jws.go` |
| Unsupported critical headers (`crit`), duplicate JSON keys, non-canonical base64url | Rejects tokens exceeding `MaxTokenBytes` (16 KiB default) before decoding. Requires exact 3 non-empty raw base64url segments (`RawURLEncoding.Strict()`), rejects any `crit` header, rejects duplicate keys and trailing data in header and payload JSON objects, and verifies signatures before trusting claims. | `jws.go` |
| Timing side channels on signature or claim comparison | HMAC signatures use `hmac.Equal`. Subject-lock (`prv`) hashes and required `kid` checks use `crypto/subtle.ConstantTimeCompare`. | `jws.go`, `payload.go`, `keys.go` |
| Clock skew abuse and missing required claims | Validates `required_claims` (default `iss`, `iat`, `exp`, `nbf`, `sub`, `jti`), rejects non-numeric or non-finite timestamp claims, rejects negative leeway/TTL configuration, enforces `iat <= now + leeway`, `nbf <= now + leeway`, `exp + leeway >= now`, and enforces `iat + refresh_ttl + leeway >= now` during refresh. | `claims.go`, `payload.go` |
| Refresh and blacklist race conditions (TOCTOU double refresh or grace-period reset) | `Storage.AddIfAbsent` performs atomic insert-if-absent (backed by `sync.Mutex` in `MemoryStorage` and `cache.Store.CompareAndSwap` in `laraveljwt`). `Blacklist.Add` never extends an existing grace timestamp. `Manager.Refresh` atomically claims the old token before issuing a replacement, rejecting concurrent duplicate refreshes when `gracePeriod == 0` and enforcing existing expiry/forever state when `gracePeriod > 0`. `ForceForever` always upgrades to permanent revocation. Storage errors fail closed. | `blacklist.go`, `manager.go`, `laraveljwt/storage.go` |
| Blacklist bypass via misconfiguration or storage failure | `Storage` errors during `Has`, `Add`, or `AddForever` fail closed with `ErrStorage`. Blacklist enforcement is enabled by default (`BlacklistEnabled = true`). | `blacklist.go`, `manager.go` |
| Secret, key, or bearer token leakage into logs and errors | `Token` and `Secret` implement `fmt.Stringer`, `fmt.GoStringer`, and `slog.LogValuer` returning `"[REDACTED]"`. `Config` redacts secrets, private keys, and passphrases. Error values carry static categories and safe messages without echoing raw tokens, keys, or secrets. | `errors.go`, `keys.go`, `jws.go`, `laraveljwt/config.go` |
| Cross-model subject impersonation | `LockSubject` defaults to `true`, adding a `prv` claim (SHA-1 hex of the subject model identifier for wire compatibility) and verifying it in constant time when authenticating a typed user guard. | `payload.go`, `manager.go`, `laraveljwt/guard.go` |
| Token leakage in URLs (query strings / route params) | `AuthHeaders` is the primary parser. Query string and route parameter parsers are supported for compatibility and documented with explicit warnings against URL token leakage into proxy logs and `Referer` headers. | `parser.go`, `laraveljwt/parser.go`, `docs/security.md` |
| Cookie tampering or unencrypted cookie acceptance | When `DecryptCookies` is enabled, cookie values are decrypted via Laravel's authenticated `crypt` encrypter and fail closed with `ErrTokenInvalid` on decryption failure without falling back to plaintext. | `parser.go`, `laraveljwt/parser.go` |
| Parser crashes or DoS on hostile input | Native Go fuzz targets exercise token structure parsing, JWS decoding/verification, HTTP `Authorization` header parsing, and PBES2 PEM key decryption with committed seed corpora. | `fuzz_test.go` |

## Assumptions

- Applications serve JWT-authenticated endpoints over TLS (HTTPS).
- In multi-instance deployments, operators configure a shared cache store (such as Redis or Database) for the blacklist rather than per-process in-memory storage.
- Clock synchronization (NTP) across servers stays within the configured `Leeway` (default `0`).

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all conformance and security tests, race detector (`go test -race`), and the Go fuzz targets over their seed corpora.
