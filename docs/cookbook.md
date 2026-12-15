# Cookbook

End-to-end recipes for login, refresh, logout, asymmetric key rotation, encrypted cookie tokens, optional authentication, and framework-free usage.

## 1. Login, profile, refresh, and logout flow

**Goal:** build a complete stateless API authentication flow with login, protected routes, token rotation, and logout revocation.

**Setup:** register `laraveljwt.New()` in `laravel.Options.Packages` with `JWT_SECRET` set (at least 32 bytes for HS256). Your user struct implements `auth.Authenticatable` and optionally `laraveljwt.CustomClaims` and `laraveljwt.SubjectModel`.

```go
type account struct {
	ID       string
	Email    string
	Password string
	Role     string
}

func (a account) AuthIdentifier() string        { return a.ID }
func (a account) AuthPassword() string          { return a.Password }
func (a account) AuthRememberToken() string     { return "" }
func (a account) JWTSubjectModel() string       { return "App\\Models\\Account" }
func (a account) JWTCustomClaims() map[string]any {
	return map[string]any{"role": a.Role}
}

func registerAuthRoutes(routes *routing.Router, guard *laraveljwt.Guard[account]) {
	routes.Post("/auth/login", func(r *web.Request) *web.Response {
		var body struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := r.JSONInto(&body); err != nil {
			return web.Fail(err)
		}
		token, err := guard.Attempt(r, body.Email, body.Password)
		if err != nil {
			return web.Fail(err)
		}
		return web.JSON(map[string]any{
			"access_token": token.Raw(),
			"token_type":   "bearer",
		})
	})

	routes.Middleware(laraveljwt.Authenticate[account]{Guard: guard}).Group(func(authed *routing.Router) {
		authed.Get("/auth/me", func(r *web.Request) *web.Response {
			user := auth.User[account](r)
			payload, _ := laraveljwt.PayloadFrom(r)
			role, _ := payload.GetString("role")
			return web.JSON(map[string]any{"id": user.ID, "role": role})
		})

		authed.Post("/auth/logout", func(r *web.Request) *web.Response {
			if err := guard.Logout(r, true); err != nil {
				return web.Fail(err)
			}
			return web.NoContent()
		})
	})

	routes.Post("/auth/refresh", func(r *web.Request) *web.Response {
		return web.NoContent()
	}).Middleware(laraveljwt.RefreshToken{ResetClaims: true})
}
```

**How it works and pitfalls:**

- `guard.Logout(r, true)` revokes the token immediately and permanently (`forceForever = true`), bypassing any configured grace period.
- `RefreshToken` verifies the old token before the handler. On a buffered 2xx response without a cause (excluding deferred file, download, stream, and wrapped `http.Handler` responses), it atomically blacklists the old token and writes the new bearer token into the response `Authorization` header with `Cache-Control: no-store`. Custom error renderers on renewed routes should return a non-2xx status to suppress rotation.
- When `ResetClaims` is `true`, `sub`, `iat` (unless `RefreshIAT` is enabled), `aud`, `prv` (when subject locking is enabled), and configured `PersistentClaims` carry over to the refreshed token.

## 2. Asymmetric ES256 signing with `kid` key rotation

**Goal:** sign tokens with an ECDSA P-256 private key and accept tokens signed by either the current key or the previous key during a rotation window.

**Setup:** generate two ES256 keypairs (`jwtauth.GenerateKeyPair(jwtauth.ES256)` or `jwt:generate-certs --algo ec --sha 256`).

```go
prevPriv, prevPub, err := jwtauth.GenerateKeyPair(jwtauth.ES256)
if err != nil {
	return err
}
currPriv, currPub, err := jwtauth.GenerateKeyPair(jwtauth.ES256)
if err != nil {
	return err
}

// Configure the application with the current signing key and a static keyring
// holding both the previous and current public keys.
pkg := laraveljwt.New(func(cfg *laraveljwt.Config) {
	cfg.Algorithm = jwtauth.ES256
	cfg.PrivateKey = string(currPriv)
	cfg.PublicKey = string(currPub)
	cfg.KeyID = "es256-v2"
	cfg.VerificationKeyringPEM = map[string][]byte{
		"es256-v1": prevPub,
		"es256-v2": currPub,
	}
})
```

**How it works and pitfalls:**

- Tokens signed earlier with `prevPriv` and `KeyID: "es256-v1"` verify against `prevPub` while newly issued tokens carry `kid: "es256-v2"`.
- Any token with a missing `kid` or an unknown `kid` fails closed with `jwtauth.ErrTokenInvalid`.
- Every key in `VerificationKeyringPEM` must match `cfg.Algorithm` (`ES256` / P-256). Mixing an RSA or P-384 key fails startup with `jwtauth.ErrInvalidConfig`.

## 3. Encrypted cookie tokens for browser clients

**Goal:** store a JWT in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie encrypted with Laravel for Go's `crypt` encrypter so browser JavaScript cannot read the token.

**Setup:** set `DecryptCookies = true`, restrict `Parsers` to `laraveljwt.Cookies`, and configure `APP_KEY`.

```go
pkg := laraveljwt.New(func(cfg *laraveljwt.Config) {
	cfg.Secret = jwtauth.NewSecret([]byte(secret))
	cfg.DecryptCookies = true
	cfg.CookieKeyName = "jwt_token"
	cfg.Parsers = []laraveljwt.RequestParser{
		laraveljwt.Cookies{Key: "jwt_token", Decrypt: true},
	}
})
```

In your login handler, encrypt the token string with `crypt.EncryptString` before attaching the cookie:

```go
encrypted, err := crypt.EncryptString(r, token.Raw())
if err != nil {
	return web.Fail(err)
}
res := web.NoContent()
res.WithCookie(&http.Cookie{
	Name:     "jwt_token",
	Value:    encrypted,
	Path:     "/",
	HttpOnly: true,
	Secure:   true,
	SameSite: http.SameSiteLaxMode,
})
return res
```

**How it works and pitfalls:**

- Tampered, truncated, or unencrypted cookie values fail closed with `jwtauth.ErrTokenInvalid` and never fall back to plaintext parsing.
- Duplicate cookies with the same name are rejected as ambiguous (`jwtauth.ErrTokenInvalid`).

## 4. Optional authentication and per-request renewal

**Goal:** personalize public endpoints when a valid JWT is present (`Check`) and rotate tokens automatically on sensitive routes (`AuthenticateAndRenew`).

**Setup:** attach `laraveljwt.Check[account]{}` to mixed public/authenticated routes and `laraveljwt.AuthenticateAndRenew[account]{}` to rolling-session routes. Set a short `BlacklistGracePeriod` (for example `10 * time.Second`) when clients issue parallel requests.

```go
routes.Get("/feed", func(r *web.Request) *web.Response {
	if payload, ok := laraveljwt.PayloadFrom(r); ok {
		sub, _ := payload.Subject()
		return web.JSON(map[string]any{"viewer": sub})
	}
	return web.JSON(map[string]any{"viewer": "guest"})
}).Middleware(laraveljwt.Check[account]{Guard: guard})

routes.Get("/account/settings", func(r *web.Request) *web.Response {
	user := auth.User[account](r)
	return web.JSON(map[string]any{"id": user.ID})
}).Middleware(laraveljwt.AuthenticateAndRenew[account]{Guard: guard})
```

**How it works and pitfalls:**

- On `Check`, guests proceed without a user attached to context; check `laraveljwt.PayloadFrom(r)` before calling `auth.User[account](r)` on stateless routes without `auth.Session`.
- `AuthenticateAndRenew` authenticates the request first, runs the handler, then refreshes the token and attaches `Authorization: Bearer <new-token>` on successful 2xx responses without a cause.

## 5. Framework-free JWT core in a Go service

**Goal:** issue, verify, refresh, and revoke JWTs in a plain `net/http` service or worker with zero third-party dependencies.

```go
keys, err := jwtauth.NewSymmetricKeySet(jwtauth.HS256, []byte(secret))
if err != nil {
	return err
}
cfg := jwtauth.DefaultConfig()
cfg.Keys = keys
cfg.DefaultIssuer = "https://auth.example.test"

manager, err := jwtauth.NewManager(cfg)
if err != nil {
	return err
}

token, err := manager.Issue(ctx, serviceAccount("svc-1"))
if err != nil {
	return err
}

// Extract bearer token from a standard *http.Request
raw, err := (jwtauth.AuthHeaders{}).Parse(req)
if err != nil {
	return err
}
payload, err := manager.Decode(ctx, raw)
```

**How it works and pitfalls:**

- `MemoryStorage` is process-local. For multi-replica services without Laravel for Go, implement `jwtauth.Storage` backed by Redis or a database with atomic `AddIfAbsent`.
- All five recipes above are compiled and tested in `laraveljwt/cookbook_test.go`.
