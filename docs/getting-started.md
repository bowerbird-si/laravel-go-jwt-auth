# Getting started

Install `laravel-go-jwt-auth`, generate a signing secret, register `laraveljwt.New()`, and protect a Laravel for Go API route in minutes.

## Prerequisites

- Go 1.27 or newer
- Laravel for Go (`go.laravel.com`) v0.3.0 when using the `laraveljwt` adapter

## Install

```sh
go get github.com/bowerbird-si/laravel-go-jwt-auth
```

## Generate a signing secret

Add `laraveljwt.New()` to your application packages so the `jwt:secret` and `jwt:generate-certs` console commands are available, then run `jwt:secret`:

```sh
go run . jwt:secret
```

Both key generation commands run before keys are configured. While the app has no keys, JWT middleware rejects requests and `laraveljwt.From(ctx)` returns `nil`. Malformed settings or supplied keys still fail startup.

This writes a 64-character random `JWT_SECRET` and `JWT_ALGO=HS256` to `.env`. Pass `--show` to print a secret without modifying `.env`, or `--force` to replace an existing secret.

For asymmetric signing (`RS256`/`RS384`/`RS512`, `ES256`/`ES384`/`ES512`, or `EdDSA`), generate a PEM keypair:

```sh
go run . jwt:generate-certs --algo ec --sha 256
```

## Wire the package into Laravel for Go

Register `laraveljwt.New()` in `laravel.Options.Packages` and protect routes with `laraveljwt.Authenticate[User]{}`:

```go
package main

import (
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-jwt-auth/laraveljwt"
)

func options() laravel.Options {
	guard := laraveljwt.NewGuard[User]()

	return laravel.Options{
		Packages: []laravel.Package{laraveljwt.New()},
		Routes: laravel.Routes{
			API: func(routes *routing.Router, _ *config.Config) {
				routes.Post("/login", func(r *web.Request) *web.Response {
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

				routes.Get("/me", func(r *web.Request) *web.Response {
					user := auth.User[User](r)
					payload, _ := laraveljwt.PayloadFrom(r)
					jti, _ := payload.JWTID()
					return web.JSON(map[string]any{
						"id":  user.AuthIdentifier(),
						"jti": jti,
					})
				}).Middleware(laraveljwt.Authenticate[User]{Guard: guard})
			},
		},
	}
}
```

Requests without a valid bearer token receive HTTP `401 Unauthorized` with `WWW-Authenticate: jwt-auth`.

## Use the core package without Laravel for Go

You can import `github.com/bowerbird-si/laravel-go-jwt-auth` directly in any Go service or CLI with zero third-party dependencies:

```go
secret, err := jwtauth.GenerateSecret(64)
if err != nil {
	return err
}

cfg := jwtauth.DefaultConfig()
cfg.Keys, err = jwtauth.NewSymmetricKeySet(cfg.Algorithm, []byte(secret))
if err != nil {
	return err
}

manager, err := jwtauth.NewManager(cfg)
if err != nil {
	return err
}

token, err := manager.Issue(ctx, account("account-42"))
if err != nil {
	return err
}

payload, err := manager.Decode(ctx, token.Raw())
```

Call `token.Raw()` only at the boundary where you return the JWT to the caller. Formatting `token` with `fmt` or `slog` prints `[REDACTED]`.

## Next

- Read [Configuration](configuration.md) for all `JWT_*` environment variables, key loading, and blacklist storage options.
- Read [Cookbook](cookbook.md) for complete login/refresh/logout, key-rotation, and encrypted cookie recipes.
- Read [Security](security.md) before deploying to production.
