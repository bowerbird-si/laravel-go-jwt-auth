# Troubleshooting

Common failure symptoms, underlying error sentinels, causes, and fixes when running `laravel-go-jwt-auth`.

## Startup and configuration errors

| Symptom | Cause | Fix |
| --- | --- | --- |
| `invalid configuration: signing secret is too short` (`ErrInvalidConfig`) | `JWT_SECRET` is shorter than RFC 7518 minimums (32 bytes for HS256, 48 for HS384, 64 for HS512). | Run `go run . jwt:secret --force` to generate a 64-character secret, or provide a longer key. |
| `invalid signing algorithm` (`ErrInvalidAlgorithm`) | `JWT_ALGO` is unsupported (such as `none` or a typo). | Set `JWT_ALGO` to one of `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, or `EdDSA`. |
| `invalid configuration: invalid private PEM` or `unable to decrypt private PEM` | Key file is missing, is not a regular file, exceeds 64 KiB, uses an unsupported PEM header, or has the wrong `JWT_PASSPHRASE`. | Verify the `file://` path, file permissions, and `JWT_PASSPHRASE`. For RSA keys, confirm the key size is at least 2048 bits. |
| `JWT_TTL=null` leaves TTL at 60 minutes | Laravel for Go's env loader treats literal `null` as unset. | Set `JWT_TTL=none` (or `JWT_REFRESH_TTL=none`), or set `cfg.TTL = nil` in a configure callback, and remove `"exp"` from `RequiredClaims`. |
| `GOARCH=386` build fails in `laraveljwt` | `go.laravel.com@v0.3.0/pagination` has an integer overflow on 32-bit targets. | Import the root `jwtauth` package for 32-bit builds, or exclude `./laraveljwt/...` when testing with `GOARCH=386`. |

## Token verification and refresh errors

| Symptom / Sentinel | Cause | Fix |
| --- | --- | --- |
| `jwtauth.ErrTokenAbsent` | No parser in the configured chain found a token on the request. | Send `Authorization: Bearer <token>`, or verify `cfg.Parsers` includes the source your client uses. |
| `jwtauth.ErrTokenInvalid` | Malformed token, wrong signature, algorithm mismatch, unknown `kid`, missing `RequiredClaims`, duplicate JSON key, `crit` header, or failed cookie decryption. | Confirm client and server share the same algorithm and key (and `kid` when using a keyring). Check `RequiredClaims` matches issued claims. |
| `jwtauth.ErrTokenExpired` | Token `exp + Leeway < now`. | Refresh the token if within `RefreshTTL`, or re-authenticate the user. |
| `jwtauth.ErrTokenRefreshExpired` | Token `iat + RefreshTTL + Leeway < now`. | Require the user to sign in again, or enable `JWT_REFRESH_IAT=true` if rolling refresh windows are intended. |
| `jwtauth.ErrTokenNotYetValid` | Token `nbf > now + Leeway`. | Sync server clocks with NTP or configure a small `JWT_LEEWAY`. |
| `jwtauth.ErrTokenIssuedInFuture` | Token `iat > now` (matching PHP `IssuedAt` validation). | Sync server clocks with NTP across issuers and verifiers. |
| `jwtauth.ErrSubjectMismatch` | Token `prv` is missing or does not match the guard's user model identifier. | Ensure the token was issued for the same user model, or implement `JWTSubjectModel() string` consistently across services. |
| `jwtauth.ErrTokenBlacklisted` | Token was invalidated or rotated and any grace period has elapsed, or a second concurrent refresh raced with `BlacklistGracePeriod == 0`. | Use the replacement token returned in `Authorization: Bearer ...`, or configure a short `JWT_BLACKLIST_GRACE_PERIOD` for concurrent SPA requests. |
| `jwtauth.ErrBlacklistDisabled` | `Invalidate` called while `BlacklistEnabled` is `false`. | Enable `JWT_BLACKLIST_ENABLED=true` if your application needs revocation. |
| `jwtauth.ErrStorage` | Cache backend error, missing application context, or a rejected `DiscardStore` or `FailoverStore`. | Use a single authoritative store with atomic insertion, durable writes, and no eviction of active entries. |
| `jwtauth.ErrUserNotDefined` | Valid JWT `sub` claim did not match any record in `auth.Users[U]`. | Verify the user exists in the store and that `AuthIdentifier()` returns the same string used in `sub`. |

## Frequently asked questions

### Why does logging a `jwtauth.Token` print `[REDACTED]`?

`Token`, `Secret`, `KeySet`, `Payload`, `Manager`, and both config types redact credential values in `fmt` and `slog` output. Call `token.Raw()` only where you intentionally serialize the JWT to the client.

### How do I inspect decoded claims inside a Laravel for Go handler?

Use `laraveljwt.PayloadFrom(r)` inside routes protected by `laraveljwt.Authenticate[U]{}`, `laraveljwt.Check[U]{}`, or `laraveljwt.AuthenticateAndRenew[U]{}`:

```go
payload, ok := laraveljwt.PayloadFrom(r)
if ok {
	role, _ := payload.GetString("role")
	_ = role
}
```
