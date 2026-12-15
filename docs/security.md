# Security

Trust boundaries, cryptographic guarantees, and operator responsibilities for `laravel-go-jwt-auth`. For vulnerability reporting, see [SECURITY.md](../SECURITY.md).

## What this package enforces

- **Pinned algorithms:** `VerifyAndDecode` requires the token's `alg` header to match the configured `Algorithm` exactly. `alg: none` (any case) and cross-algorithm attacks (such as signing an `RS256` token with `HS256` using the public key) are unconditionally rejected.
- **Key strength and type checks:** Symmetric and asymmetric key constructors are separate. Minimum key sizes are enforced at configuration time: 32 bytes for `HS256`, 48 bytes for `HS384`, 64 bytes for `HS512`, at least 2048 bits for `RS256`/`RS384`/`RS512`, exact curve matching (`P-256`/`P-384`/`P-521`) for `ES256`/`ES384`/`ES512`, and exact 32-byte/64-byte keys for `EdDSA`.
- **Safe `kid` lookup:** `kid` is never treated as a file path, URL, or query. When a static keyring is configured, `kid` is looked up only in that pre-validated in-memory map, and missing or unknown `kid` values fail closed.
- **Strict JWS and JSON parsing:** Tokens over `MaxTokenBytes` (16 KiB default) are rejected before decoding. Only three non-empty raw base64url segments are accepted. Any `crit` header, duplicate JSON key at any depth, JSON nesting beyond 256 levels, or trailing JSON token is rejected. Signatures are verified before payload claims are decoded.
- **Constant-time comparisons:** HMAC verification uses `hmac.Equal`. Subject-lock (`prv`) hashes and required single-key `kid` headers use `crypto/subtle.ConstantTimeCompare`.
- **Fail-closed revocation and race safety:** `Storage.AddIfAbsent` (backed by `sync.Mutex` in `MemoryStorage` and atomic `CompareAndSwap` in `laraveljwt.CacheStorage`) prevents concurrent double-refresh races when `BlacklistGracePeriod` is zero and prevents repeat blacklisting from extending an existing grace deadline. Storage errors and `cache.DiscardStore` fail closed with `jwtauth.ErrStorage`.
- **Credential redaction:** `Token`, `Secret`, `KeySet`, `Config`, and `Payload` redact sensitive values in `fmt`, `slog`, and JSON output. HTTP `401` responses return generic messages (`Unauthenticated.`) with `WWW-Authenticate: jwt-auth`, and `laraveljwt.Package` registers `"token"` in `DontFlash`.
- **Fuzzing:** Six native Go fuzz targets exercise token structure, JWS verification, header/payload JSON parsing, HTTP parsers, and PBES2 encrypted PEM parsing with committed seed corpora under `testdata/fuzz/`.

## What your application must still do

- **Serve over TLS (HTTPS):** Bearer tokens grant access to anyone who intercepts them in transit.
- **Restrict token parsers for APIs:** The default parser chain includes `QueryString`, `InputSource`, `RouteParams`, and `Cookies` for PHP compatibility. Tokens in URLs can leak into reverse-proxy logs, browser history, and `Referer` headers. For APIs, configure `cfg.Parsers = []laraveljwt.RequestParser{laraveljwt.AuthHeaders{}}`.
- **Use shared cache storage across replicas:** `MemoryStorage` and `cache.MemoryStore` do not share revocations across processes. Configure Redis or Database cache in multi-instance deployments.
- **Rate-limit login and refresh endpoints:** Pair `/login` and `/refresh` routes with Laravel for Go's rate limiting to prevent credential stuffing and brute-force attacks.
- **Protect private key files:** Store PEM private keys with mode `0600` (which `jwt:generate-certs` sets automatically) and keep `.env` files out of version control.
- **Synchronize clocks:** Run NTP on servers and keep `JWT_LEEWAY` small (0 to a few seconds).

See the full threat model in [design/threat-model.md](../design/threat-model.md) and the standard-library crypto decision in [design/decisions/0001-stdlib-crypto.md](../design/decisions/0001-stdlib-crypto.md).
