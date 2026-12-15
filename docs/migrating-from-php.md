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

The coverage matrix in [`parity.toml`](../parity.toml) marks five upstream rows as `diverged`:

1. **`config.show_black_list_exception`**: When `BlacklistEnabled` is `true`, revoked tokens always fail closed with `jwtauth.ErrTokenBlacklisted`. Applications control logging instead of suppressing revocation errors.
2. **`config.providers`**: Laravel for Go wires typed Go interfaces and structs (`jwtauth.KeySet`, `auth.Users[U]`, `jwtauth.Storage`) through `laraveljwt.Package` and `laraveljwt.Config` rather than PHP class-name strings.
3. **`jwt.namshi_provider`**: The deprecated Namshi provider is omitted. Signing and verification use Go's standard library cryptography matching `Lcobucci` and `lcobucci/jwt` 5.7.0 (HS/RS/ES 256/384/512 and EdDSA).
4. **`parser.lumen_route_params`**: Lumen is a separate PHP micro-framework. Use `laraveljwt.RouteParams` for route parameters in Laravel for Go.
5. **`provider.publish_and_lumen`**: Laravel for Go reads typed `laraveljwt.Config` settings from `JWT_*` environment variables and registers immutable per-application services without `vendor:publish` PHP config files, global facade caches, or Lumen bindings.

## Migration traps

- **Disabling `ttl` or `refresh_ttl` via `.env`:** Laravel for Go's environment parser treats literal `null` as unset. Use `JWT_TTL=none` or `JWT_REFRESH_TTL=none` (or set `cfg.TTL = nil` / `cfg.RefreshTTL = nil` in Go). Remember to remove `"exp"` from `RequiredClaims` when `TTL` is `nil`.
- **Reading raw tokens:** `jwtauth.Token.String()` returns `[REDACTED]` to prevent accidental log exposure. Call `token.Raw()` when serializing a response or setting a header.
- **Secret length minimums:** HS256 requires at least 32 bytes, HS384 at least 48 bytes, and HS512 at least 64 bytes. Short development secrets such as `"secret"` are rejected at startup.
- **Subject lock (`prv`) hashes:** `SubjectModelHash` computes lowercase SHA-1 hex matching PHP's `sha1($model)`. Implement `JWTSubjectModel() string` returning the exact PHP class name (for example `"App\\Models\\User"`) if Go and PHP services share tokens during migration.
- **Stateless concurrency:** `jwtauth.Manager` is immutable and safe for concurrent use across goroutines without mutable request-scoped `refreshFlow` or `customClaims` state.
