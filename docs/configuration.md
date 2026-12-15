# Configuration

Configure `laraveljwt` through `JWT_*` environment variables and optional Go callbacks, or configure `jwtauth.Config` directly in framework-free services.

## Environment variables

`laraveljwt.New()` reads `JWT_*` variables from the application's environment first and then runs any configure callbacks in order. Malformed environment values fail application startup.

| Variable | Config field | Default | Notes |
| --- | --- | --- | --- |
| `JWT_ALGO` | `Algorithm` | `HS256` | One of `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, `EdDSA` |
| `JWT_SECRET` | `Secret` | empty | Symmetric signing secret; minimum 32/48/64 bytes for HS256/384/512 |
| `JWT_PRIVATE_KEY` | `PrivateKey` | empty | Inline PEM or `file://` path for asymmetric signing |
| `JWT_PUBLIC_KEY` | `PublicKey` | empty | Inline PEM or `file://` path for asymmetric verification (optional when `PrivateKey` is set) |
| `JWT_PASSPHRASE` | `Passphrase` | empty | Passphrase for PKCS#8 `ENCRYPTED PRIVATE KEY` PEM files |
| `JWT_TTL` | `TTL` | `60` (minutes) | Integer minutes, Go duration (`30m`), or `none` to omit `exp` |
| `JWT_REFRESH_TTL` | `RefreshTTL` | `20160` (minutes) | Integer minutes, Go duration (`336h`), or `none` for unlimited refresh |
| `JWT_REFRESH_IAT` | `RefreshIAT` | `false` | When `true`, refresh resets `iat` to the current time (rolling window) |
| `JWT_LEEWAY` | `Leeway` | `0` (seconds) | Integer seconds or Go duration (`10s`) applied to `nbf`, `exp`, and refresh deadline |
| `JWT_REQUIRED_CLAIMS` | `RequiredClaims` | `iss,iat,exp,nbf,sub,jti` | Comma-separated claim names required on decode |
| `JWT_PERSISTENT_CLAIMS` | `PersistentClaims` | empty | Comma-separated custom claim names preserved across refresh with `ResetClaims` |
| `JWT_LOCK_SUBJECT` | `LockSubject` | `true` | Adds `prv = sha1(model)` and requires it on typed guards by default |
| `JWT_BLACKLIST_ENABLED` | `BlacklistEnabled` | `true` | Enables token revocation and refresh invalidation |
| `JWT_BLACKLIST_GRACE_PERIOD` | `BlacklistGracePeriod` | `0` (seconds) | Integer seconds or Go duration allowing concurrent requests briefly after refresh |
| `JWT_DECRYPT_COOKIES` | `DecryptCookies` | `false` | Decrypts cookie tokens using Laravel for Go's `crypt` encrypter |
| `JWT_COOKIE_KEY_NAME` | `CookieKeyName` | `token` | Cookie name checked by the `Cookies` parser |
| `JWT_ISSUER` | `Issuer` | `""` | Default `iss` claim; falls back to the request URL without its query in HTTP handlers or `APP_URL` |
| `JWT_ALLOWED_ISSUERS` | `AllowedIssuers` | empty | Comma-separated accepted `iss` values |
| `JWT_ALLOWED_AUDIENCES` | `AllowedAudiences` | empty | Comma-separated accepted `aud` values |
| `JWT_KEY_ID` | `KeyID` | `""` | Optional `kid` header emitted on signed tokens |
| `JWT_REQUIRE_KEY_ID` | `RequireKeyID` | `""` | Requires a matching `kid` header in single-key verification mode |
| `JWT_BLACKLIST_CACHE_STORE` | `CacheStore` | `""` | Named Laravel cache store for blacklist entries; empty uses default cache |
| `JWT_BLACKLIST_CACHE_PREFIX` | `CachePrefix` | `jwt:blacklist:` | Key prefix for blacklist entries in Laravel cache |

Laravel for Go's environment parser treats literal `null` as unset. Set `JWT_TTL=none` or `JWT_REFRESH_TTL=none` (or set the pointer field to `nil` in a configure callback) to disable expiration or refresh limits.

## Configure callbacks

Pass one or more callbacks to `laraveljwt.New(...)` to customize settings in code:

```go
laraveljwt.New(func(cfg *laraveljwt.Config) {
	cfg.Algorithm = jwtauth.ES256
	cfg.TTL = jwtauth.Minutes(15)
	cfg.RefreshTTL = jwtauth.Minutes(7 * 24 * 60)
	cfg.BlacklistGracePeriod = 10 * time.Second
	cfg.PersistentClaims = []string{"tenant"}
})
```

## Issuer, audience, and subject

Each nonempty allowlist applies during authentication, refresh, and invalidation. The issuer must be an
exact string match. The audience can be a string or an array of strings and must contain at least one
allowed value. Set `JWT_ISSUER` to an accepted issuer for issuance and include an accepted `aud` in
your issue claims. Refresh preserves the audience even when resetting claims. An explicit audience
override must still pass the allowlist. Without issuer and audience allowlists, use signing keys
dedicated to this application and token purpose.

With subject locking enabled, typed guards require a matching `prv` for authentication, refresh,
and invalidation. To accept legacy tokens missing `prv` during migration, set
`WithStrictSubjectLock[User](false)`. A supplied hash must still match.

## Asymmetric keys and `kid` rotation

For `RS*`, `ES*`, and `EdDSA`, provide inline PEM strings or `file://` paths in `PrivateKey` and `PublicKey`. Relative `file://` paths resolve against `Config.BasePath`, which defaults to `app.Config().App.BasePath`
during registration. With neither set, relative paths use the working directory. Keys must be regular
files of at most 64 KiB.

To rotate keys without invalidating tokens signed by a previous key, set `KeyID` for newly signed tokens and provide an explicit static keyring (`VerificationKeyring` or `VerificationKeyringPEM`):

```go
laraveljwt.New(func(cfg *laraveljwt.Config) {
	cfg.Algorithm = jwtauth.ES256
	cfg.PrivateKey = string(currentPrivatePEM)
	cfg.KeyID = "key-2026-12"
	cfg.VerificationKeyringPEM = map[string][]byte{
		"key-2026-11": previousPublicPEM,
		"key-2026-12": currentPublicPEM,
	}
})
```

Every key in the keyring is validated against `cfg.Algorithm` at startup. When a verification keyring is configured, tokens without a `kid` or with an unknown `kid` are rejected with `jwtauth.ErrTokenInvalid`.

## Blacklist storage

When `BlacklistEnabled` is `true` and `Config.Storage` is `nil`, `laraveljwt` uses `CacheStorage` backed by Laravel for Go's cache (`cache.From(ctx)` or `cache.Use(cfg.CacheStore)`).

- `CacheStorage.AddIfAbsent` uses atomic `cache.Add` (`CompareAndSwap`) so concurrent refresh calls do not race.
- Permanent revocations (`ForceForever`, tokens without `exp`, or unlimited refresh) use a 100-year TTL in `CacheStorage` because zero TTL removes a Laravel cache entry.
- `cache.DiscardStore` and `cache.FailoverStore` are rejected with `jwtauth.ErrStorage`. Revocation requires one authoritative store with atomic insertion, durable writes, and no eviction of active entries. Share that store across workers.
- Use a dedicated named store if your application calls `Blacklist.Clear()`. `CacheStorage.Flush` clears the entire selected store, including keys outside the JWT prefix.

## Token parser chain

By default, `laraveljwt` extracts tokens in the same order as `LaravelServiceProvider`:

1. `AuthHeaders` (`Authorization: Bearer <token>`, falling back to `HTTP_AUTHORIZATION` and `REDIRECT_HTTP_AUTHORIZATION`)
2. `QueryString` (`?token=...`)
3. `InputSource` (JSON, form-encoded, or multipart `token` field)
4. `RouteParams` (`{token}` route parameter)
5. `Cookies` (cookie named `CookieKeyName`, optionally decrypted when `DecryptCookies` is `true`)

To restrict extraction to headers only (recommended for APIs), override `cfg.Parsers`:

```go
laraveljwt.New(func(cfg *laraveljwt.Config) {
	cfg.Parsers = []laraveljwt.RequestParser{
		laraveljwt.AuthHeaders{Strict: true},
	}
})
```

Strict mode reads only the configured header and rejects multiple values and comma-separated
credentials. When using compatibility mode through a reverse proxy, strip client-supplied
`HTTP_AUTHORIZATION` and `REDIRECT_HTTP_AUTHORIZATION` before forwarding.

## Error sentinels

Match errors with `errors.Is`:

| Sentinel | Parent sentinel | Meaning |
| --- | --- | --- |
| `jwtauth.ErrTokenAbsent` | — | No token present in request or empty token string |
| `jwtauth.ErrTokenInvalid` | — | Malformed token, bad signature, algorithm mismatch, unknown `kid`, missing required claims, rejected issuer or audience, or failed cookie decryption |
| `jwtauth.ErrTokenExpired` | — | `exp` timestamp is in the past beyond `Leeway` |
| `jwtauth.ErrTokenRefreshExpired` | `ErrTokenExpired` | `iat + RefreshTTL + Leeway` has passed |
| `jwtauth.ErrTokenNotYetValid` | `ErrTokenInvalid` | `nbf` timestamp is in the future beyond `Leeway` |
| `jwtauth.ErrTokenIssuedInFuture` | `ErrTokenInvalid` | `iat` timestamp is in the future |
| `jwtauth.ErrInvalidClaim` | `ErrTokenInvalid` | Non-numeric timestamp or unencodable claim value |
| `jwtauth.ErrSubjectMismatch` | `ErrTokenInvalid` | `prv` subject-lock hash is missing or does not match the guard's user model |
| `jwtauth.ErrTokenBlacklisted` | — | Token was invalidated or rotated and is past any grace period |
| `jwtauth.ErrBlacklistDisabled` | — | `Invalidate` called while `BlacklistEnabled` is `false` |
| `jwtauth.ErrInvalidAlgorithm` | — | Unsupported algorithm name (including `none`) |
| `jwtauth.ErrInvalidConfig` | — | Missing or weak secret/key, key-algorithm mismatch, or negative duration |
| `jwtauth.ErrUserNotDefined` | — | Authenticated user not found by the user provider |
| `jwtauth.ErrStorage` | — | Blacklist storage backend failed (always fails closed) |
