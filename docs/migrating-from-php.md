# Migrating from PHP

Side-by-side mapping from `php-open-source-saver/jwt-auth` v2.10.0 to `laravel-go-jwt-auth`, including every deliberate difference and migration pitfall.

## Configuration mapping

| PHP `config/jwt.php` | Go `laraveljwt.Config` | Environment variable | Default |
| --- | --- | --- | --- |
| `secret` | `Secret` (`jwtauth.Secret`) | `JWT_SECRET` | empty |
| `keys.public` | `PublicKey` | `JWT_PUBLIC_KEY` | empty |
| `keys.private` | `PrivateKey` | `JWT_PRIVATE_KEY` | empty |
| `keys.passphrase` | `Passphrase` (`jwtauth.Secret`) | `JWT_PASSPHRASE` | empty |
| `ttl` | `TTL` (`*time.Duration`) | `JWT_TTL` | 60 minutes |
| `refresh_ttl` | `RefreshTTL` (`*time.Duration`) | `JWT_REFRESH_TTL` | 20160 minutes (14 days) |
| `refresh_iat` | `RefreshIAT` | `JWT_REFRESH_IAT` | `false` |
| `algo` | `Algorithm` | `JWT_ALGO` | `HS256` |
| `required_claims` | `RequiredClaims` | `JWT_REQUIRED_CLAIMS` | `iss,iat,exp,nbf,sub,jti` |
| `persistent_claims` | `PersistentClaims` | `JWT_PERSISTENT_CLAIMS` | empty |
| `lock_subject` | `LockSubject` | `JWT_LOCK_SUBJECT` | `true` |
| `leeway` | `Leeway` | `JWT_LEEWAY` | `0s` |
| `blacklist_enabled` | `BlacklistEnabled` | `JWT_BLACKLIST_ENABLED` | `true` |
| `blacklist_grace_period` | `BlacklistGracePeriod` | `JWT_BLACKLIST_GRACE_PERIOD` | `0s` |
| `decrypt_cookies` | `DecryptCookies` | `JWT_DECRYPT_COOKIES` | `false` |
| `cookie_key_name` | `CookieKeyName` | `JWT_COOKIE_KEY_NAME` | `token` |

## API and middleware mapping

| PHP `php-open-source-saver/jwt-auth` | Go (`jwtauth` / `laraveljwt`) |
| --- | --- |
| `auth('api')->attempt($credentials)` | `guard.Attempt(r, login, password)` |
| `auth('api')->login($user)` | `guard.Login(r, &user)` |
| `auth('api')->user()` / `userOrFail()` | `guard.User(r)` / `guard.UserOrFail(r)` / `auth.User[User](r)` |
| `auth('api')->id()` | `guard.ID(r)` |
| `auth('api')->refresh($forceForever, $resetClaims)` | `guard.Refresh(r, jwtauth.WithForceForever(), jwtauth.WithResetClaims())` |
| `auth('api')->invalidate($forceForever)` | `guard.Invalidate(r, forceForever)` |
| `auth('api')->logout($forceForever)` | `guard.Logout(r, forceForever)` |
| `auth('api')->tokenById($id)` | `guard.TokenByID(r, id)` |
| `auth('api')->once($credentials)` / `onceUsingId($id)` | `guard.Once(r, login, password)` / `guard.OnceUsingID(r, id)` |
| `JWTAuth::fromUser($user)` | `guard.FromUser(ctx, &user)` or `manager.Issue(ctx, subject)` |
| `JWTAuth::parseToken()->getPayload()` | `guard.Payload(r)` or `laraveljwt.PayloadFrom(r)` |
| `jwt.auth` middleware | `laraveljwt.Authenticate[User]{}` |
| `jwt.check` middleware | `laraveljwt.Check[User]{}` |
| `jwt.refresh` middleware | `laraveljwt.RefreshToken{}` |
| `jwt.renew` middleware | `laraveljwt.AuthenticateAndRenew[User]{}` |
| `php artisan jwt:secret` | `go run . jwt:secret` |
| `php artisan jwt:generate-certs` | `go run . jwt:generate-certs` |

## Before and after

PHP:

```php
// Login
if (!$token = auth('api')->attempt($request->only('email', 'password'))) {
    return response()->json(['error' => 'Unauthorized'], 401);
}

// Protected route
Route::middleware('jwt.auth')->get('/me', fn () => auth('api')->user());
```

Go:

```go
guard := laraveljwt.NewGuard[User]()

// Login
token, err := guard.Attempt(r, body.Email, body.Password)
if err != nil {
	return web.Fail(err)
}
return web.JSON(map[string]any{"access_token": token.Raw(), "token_type": "bearer"})

// Protected route
routes.Get("/me", func(r *web.Request) *web.Response {
	return web.JSON(auth.User[User](r))
}).Middleware(laraveljwt.Authenticate[User]{Guard: guard})
```

## Deliberate differences from PHP

See [the parity matrix](../parity.toml) for the fixture and test references.

- When the blacklist is enabled, revoked tokens always fail closed with `jwtauth.ErrTokenBlacklisted`. Expired access tokens can still be revoked while refreshable. `CacheStorage.Flush` clears the entire selected store, including entries outside the JWT prefix.
- Laravel for Go wires typed Go implementations of key, user, and storage providers. Register `laraveljwt.New()` and configure it with `JWT_*` variables or Go callbacks. Go apps use `laraveljwt.RouteParams` for route parameters.
- Go's standard library handles HS, RS, and ES signing and verification at 256, 384, and 512 bits. EdDSA interoperability uses an injected `lcobucci/jwt` 5.7.0 signer in the PHP oracle because upstream `Lcobucci::$signers` omits EdDSA by default. The deprecated Namshi provider is omitted.
- Supply only application claims as Go maps. The subject and inline maps cannot set `sub`, `prv`, `jti`, `iss`, `iat`, `nbf` or `exp`. Use `WithIssuer` and `WithIssueTTL` for per-call overrides. Use these maps in place of PHP's `ClaimFactory::extend` class map. `Payload.Get("profile.role")` looks for the literal key `profile.role`. To read nested claims, get `profile` and inspect the map it contains.
- JWT middleware integrates with Go `auth` and exposes the verified payload through `laraveljwt.PayloadFrom`. Use Go application code for actions formerly handled by PHP guard lifecycle events. `jwtauth.Manager` takes each raw token and its options per call.
- The Go parser rejects ambiguous credentials and requires raw base64url JWT segments. Use `AuthHeaders{Strict: true}` for a single credential in the configured header. Tokens with duplicate JSON keys are rejected.
- Typed guards require a matching `prv` on authentication, refresh, and invalidation. Use `WithStrictSubjectLock[User](false)` to accept tokens missing that claim during migration. Refresh checks `nbf` and preserves `aud` even with `WithResetClaims()`. Configured issuer and audience allowlists apply to both the incoming token and the replacement.
- `Check` clears earlier identity on a guest request and propagates infrastructure and user-store errors. Both renewal middleware rotate only after a buffered 2xx response without a cause (skipping deferred file, download, stream, and wrapped `http.Handler` responses) and set `Cache-Control: no-store`.
- `go run . jwt:generate-certs` generates RSA, EC, or Ed25519 keypairs with `--algo` for the key family, `--bits` for RSA key size, `--sha` for the signing hash size, `--passphrase-file` or `--passphrase` for private-key encryption, `--dir` for the key directory, `--force` to replace existing files, and `--env` to update an existing dotenv file, instead of PHP's `--curve` and interactive `--ask-passphrase` flags.

## Migration traps

- **Disabling `ttl` or `refresh_ttl` via `.env`:** Laravel for Go's environment parser treats literal `null` as unset. Use `JWT_TTL=none` or `JWT_REFRESH_TTL=none` (or set `cfg.TTL = nil` / `cfg.RefreshTTL = nil` in Go). Remember to remove `"exp"` from `RequiredClaims` when `TTL` is `nil`.
- **Reading raw tokens:** `jwtauth.Token.String()` returns `[REDACTED]` to prevent accidental log exposure. Call `token.Raw()` when serializing a response or setting a header.
- **Secret length minimums:** HS256 requires at least 32 bytes, HS384 at least 48 bytes, and HS512 at least 64 bytes. Short development secrets such as `"secret"` are rejected at startup.
- **Subject lock (`prv`) hashes:** `SubjectModelHash` computes lowercase SHA-1 hex matching PHP's `sha1($model)`. Implement `JWTSubjectModel() string` returning the exact PHP class name (for example `"App\\Models\\User"`) if Go and PHP services share tokens during migration.
