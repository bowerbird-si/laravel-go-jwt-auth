# Security

Trust boundaries, cryptographic guarantees, and operator responsibilities for `laravel-go-jwt-auth`. For vulnerability reporting, see [SECURITY.md](../SECURITY.md).

## What this package enforces

- **Pinned algorithms:** `VerifyAndDecode` requires the token's `alg` header to match the configured `Algorithm` exactly. `alg: none` (any case) and cross-algorithm attacks (such as signing an `RS256` token with `HS256` using the public key) are unconditionally rejected.
- **Key strength and type checks:** Symmetric and asymmetric key constructors are separate. Minimum key sizes are enforced at configuration time: 32 bytes for `HS256`, 48 bytes for `HS384`, 64 bytes for `HS512`, at least 2048 bits for `RS256`/`RS384`/`RS512`, exact curve matching (`P-256`/`P-384`/`P-521`) for `ES256`/`ES384`/`ES512`, and exact 32-byte/64-byte keys for `EdDSA`.
- **Safe `kid` lookup:** `kid` is never treated as a file path, URL, or query. When a static keyring is configured, `kid` is looked up only in that pre-validated in-memory map, and missing or unknown `kid` values fail closed.
- **Strict JWS and JSON parsing:** Tokens over `MaxTokenBytes` (16 KiB default) are rejected before decoding. Only three non-empty raw base64url segments are accepted. Any `crit` header, duplicate JSON key at any depth, JSON nesting beyond 256 levels, or trailing JSON token is rejected. Signatures are verified before payload claims are decoded.
- **Constant-time comparisons:** HMAC verification uses `hmac.Equal`. Subject-lock (`prv`) hashes and required single-key `kid` headers use `crypto/subtle.ConstantTimeCompare`.
- **Claim validation:** Authentication and refresh enforce `iat`, `nbf`, and configured issuer and audience allowlists. Refresh can use an expired access token within its refresh window. Typed guards enforce a matching `prv` by default on authentication, refresh, and invalidation.
- **Fail-closed revocation and race safety:** `Storage.AddIfAbsent` (backed by `sync.Mutex` in `MemoryStorage` and atomic `CompareAndSwap` in `laraveljwt.CacheStorage`) prevents concurrent double-refresh races when `BlacklistGracePeriod` is zero and prevents repeat blacklisting from extending an existing grace deadline. Zero-grace entries block immediately across workers with skewed clocks. Storage errors, `cache.DiscardStore`, and `cache.FailoverStore` fail closed with `jwtauth.ErrStorage`.
- **Renewal responses:** Refresh middleware verifies the token before running the handler and returns a replacement only after a buffered 2xx response without a cause (skipping deferred file, download, stream, and wrapped `http.Handler` responses whose final status is decided during write). Custom error renderers on renewed routes should return non-2xx statuses to suppress rotation. Responses carrying a replacement use `Cache-Control: no-store`.
- **Credential redaction:** `Token`, `Secret`, `KeySet`, `Payload`, `Manager`, and both configuration types redact values when passed to `fmt`, `slog`, JSON, or text marshaling. Direct reflection, passing raw values such as `token.Raw()`, `secret.Bytes()`, or `cfg.PrivateKey`, and CLI `.env` output are outside automatic redaction. JWT middleware returns generic authentication errors, registers `"token"` in `DontFlash`, and scrubs recognizable compact JWTs from the request log message and path. The default HTTP issuer excludes the query string.
- **Fuzzing:** Six native Go fuzz targets exercise token structure, JWS verification, header/payload JSON parsing, HTTP parsers, and PBES2 encrypted PEM parsing with committed seed corpora under `testdata/fuzz/`.

## What your application must still do

- **Serve over TLS (HTTPS):** Bearer tokens grant access to anyone who intercepts them in transit.
- **Restrict token parsers for APIs:** The default parser chain includes `QueryString`, `InputSource`, `RouteParams`, and `Cookies` for PHP compatibility. Tokens in URLs can leak into reverse-proxy logs, browser history, and `Referer` headers. For APIs, configure `cfg.Parsers = []laraveljwt.RequestParser{laraveljwt.AuthHeaders{Strict: true}}`. With compatibility mode, strip client-supplied `HTTP_AUTHORIZATION` and `REDIRECT_HTTP_AUTHORIZATION` at the proxy.
- **Use one authoritative revocation store:** Require atomic insertion, durable writes, and retention of active entries without eviction. Share the store across replicas. `MemoryStorage` and `cache.MemoryStore` hold entries in one process.
- **Isolate signing keys:** When you omit issuer and audience allowlists, dedicate signing keys to one application and token purpose. Reusing keys across trust boundaries can let a token issued for one service authenticate to another.
- **Rate-limit login and refresh endpoints:** Pair `/login` and `/refresh` routes with Laravel for Go's rate limiting to prevent credential stuffing and brute-force attacks.
- **Protect private key files:** Store PEM private keys with mode `0600` (which `jwt:generate-certs` sets automatically) and keep `.env` files out of version control.
- **Synchronize clocks:** Run NTP on servers and keep `JWT_LEEWAY` small (0 to a few seconds).

See the full threat model in [design/threat-model.md](../design/threat-model.md) and the standard-library crypto decision in [design/decisions/0001-stdlib-crypto.md](../design/decisions/0001-stdlib-crypto.md).

## Renewal and input keys

`AuthenticateAndRenew` checks access and refresh eligibility before the handler runs. The check does not reserve the token. Even with zero grace, concurrent requests can both enter the handler before one wins rotation. Make writes idempotent. A token can also expire during a handler.

Configure form and query parsers at registration time so Laravel excludes their keys from flashed input. A custom parser can supply `InputKeys() []string`. For parsers added after startup, register the keys yourself in `web.Errors.DontFlash`.

`jwt:generate-certs --passphrase-file path` reads a single line from a regular file of at most 64 KiB. Protect the file and any existing dotenv file, which receives the passphrase. If dotenv is absent, the command writes only the key pair.
