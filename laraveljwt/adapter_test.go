package laraveljwt_test

import (
	"bytes"
	"context"
	"encoding"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	jwt "github.com/bowerbird-si/laravel-go-jwt-auth/laraveljwt"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type account struct{ password string }

func (account) AuthIdentifier() string          { return "42" }
func (a account) AuthPassword() string          { return a.password }
func (account) AuthRememberToken() string       { return "" }
func (account) JWTSubjectModel() string         { return "Account" }
func (account) JWTCustomClaims() map[string]any { return map[string]any{"role": "reader"} }

type accountStore struct {
	user  *account
	finds atomic.Int64
}

func (s *accountStore) Find(_ context.Context, id string) (*account, error) {
	s.finds.Add(1)
	if id == "42" {
		return s.user, nil
	}
	return nil, nil
}

func (s *accountStore) FindForLogin(_ context.Context, login string) (*account, error) {
	if login == "reader" {
		return s.user, nil
	}
	return nil, nil
}

func (s *accountStore) FindByEmail(ctx context.Context, email string) (*account, error) {
	return s.FindForLogin(ctx, email)
}

func (*accountStore) UpdatePassword(context.Context, *account, string) error      { return nil }
func (*accountStore) UpdateRememberToken(context.Context, *account, string) error { return nil }

func secret(t testing.TB) string {
	t.Helper()
	value, err := jwtauth.GenerateSecret(64)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func baseOptions(t testing.TB, packages ...laravel.Package) laravel.Options {
	t.Helper()
	return laravel.Options{
		Env:      config.NewEnv(nil),
		Config:   laraveltest.Config(),
		Packages: packages,
	}
}

func TestGuardAndMiddleware(t *testing.T) {
	var logs bytes.Buffer
	rawSecret, password := secret(t), secret(t)
	opts := baseOptions(t, jwt.New())
	opts.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	opts.Config.App.Debug = false
	store := &accountStore{}
	guard := jwt.NewGuard(jwt.WithUsers[account](store), jwt.WithStrictSubjectLock[account](true))
	assertUser := func(r *web.Request) *web.Response {
		payload, hasPayload := jwt.PayloadFrom(r)
		token, hasToken := jwt.TokenFrom(r)
		if !auth.Check(r) || auth.ID(r) != "42" || auth.User[account](r) == nil ||
			!hasPayload || !hasToken || token.Raw() == "" || !payload.RequireSubjectModel("Account") {
			return web.Abort(http.StatusInternalServerError)
		}
		return web.Text("reader")
	}
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		route.Get("/login", func(r *web.Request) *web.Response {
			if found, err := guard.Once(r, "reader", password); found != store.user || err != nil {
				t.Error("Once rejected valid credentials")
			}
			if _, err := guard.Attempt(r, "reader", password+"invalid"); !errors.Is(err, auth.ErrUnauthenticated) {
				t.Error("Attempt accepted invalid credentials")
			}
			token, err := guard.Attempt(r, "reader", password)
			if err != nil {
				return web.Fail(err)
			}
			return web.Text(token.Raw())
		})
		route.Get("/guard", func(r *web.Request) *web.Response {
			before := store.finds.Load()
			if id, err := guard.ID(r); id != "42" || err != nil || before != store.finds.Load() {
				t.Error("ID did not return the verified subject without lookup")
			}
			if found, err := guard.User(r); found != store.user || err != nil {
				t.Error("User did not resolve the authenticated user")
			}
			if found, err := guard.UserOrFail(r); found != store.user || err != nil || !guard.Check(r) {
				t.Error("UserOrFail or Check failed")
			}
			return web.Text("reader")
		})
		route.Get("/guest", func(r *web.Request) *web.Response {
			if found, err := guard.User(r); found != nil || err != nil {
				t.Error("User did not return a guest")
			}
			if _, err := guard.UserOrFail(r); !errors.Is(err, jwtauth.ErrUserNotDefined) || guard.Check(r) {
				t.Error("UserOrFail or Check accepted guest")
			}
			if err := guard.Logout(r, false); err != nil {
				t.Error("Logout rejected a guest")
			}
			return web.Text("guest")
		})
		route.Get("/private", assertUser).Middleware(jwt.Authenticate[account]{Guard: guard})
		route.Post("/private", assertUser).Middleware(jwt.Authenticate[account]{Guard: guard})
		route.Get("/route/{token}", assertUser).Middleware(jwt.Authenticate[account]{Guard: guard})
		route.Get("/optional", func(r *web.Request) *web.Response {
			if auth.ID(r) == "" {
				return web.Text("guest")
			}
			return assertUser(r)
		}).Middleware(jwt.Check[account]{Guard: guard})
		route.Get("/via", func(r *web.Request) *web.Response {
			return web.Text(auth.ID(r))
		}).Middleware(guard.Via())
		route.Get("/refresh", func(*web.Request) *web.Response {
			return web.Text("refreshed")
		}).Middleware(jwt.RefreshToken{ForceForever: true})
		route.Get("/renew", assertUser).Middleware(jwt.AuthenticateAndRenew[account]{Guard: guard})
		route.Get("/invalidate", func(r *web.Request) *web.Response {
			if err := guard.Invalidate(r, true); err != nil {
				return web.Fail(err)
			}
			return web.Text("invalidated")
		})
		route.Get("/logout", func(r *web.Request) *web.Response {
			if err := guard.Logout(r, false); err != nil {
				return web.Fail(err)
			}
			return web.Text("logged out")
		})
		route.Get("/guard-refresh", func(r *web.Request) *web.Response {
			token, err := guard.Refresh(r)
			if err != nil {
				return web.Fail(err)
			}
			return web.Text(token.Raw())
		})
	}
	c := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"JWT_SECRET": rawSecret, "JWT_TTL": "3", "JWT_REFRESH_TTL": "4h",
		"JWT_PERSISTENT_CLAIMS": "role, aud", "JWT_REFRESH_IAT": "yes", "JWT_KEY_ID": "active",
	}))
	ctx := c.Context()
	digest, err := hash.Make(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	store.user = &account{password: digest}
	cfg := jwt.ConfigFrom(ctx)
	if *cfg.TTL != 3*time.Minute || *cfg.RefreshTTL != 4*time.Hour || !cfg.RefreshIAT ||
		len(cfg.PersistentClaims) != 2 || cfg.KeyID != "active" {
		t.Fatal("package did not apply the JWT environment")
	}
	cfg.RequiredClaims[0] = "changed"
	if jwt.ConfigFrom(ctx).RequiredClaims[0] != "iss" {
		t.Fatal("configuration snapshot changed the application")
	}
	if found, err := guard.OnceUsingID(ctx, "42"); err != nil || found != store.user {
		t.Fatal("OnceUsingID did not resolve the user")
	}
	if found, err := guard.ByID(ctx, "unknown"); err != nil || found != nil {
		t.Fatal("ByID did not return a missing user")
	}
	if _, err := guard.TokenByID(ctx, "unknown"); !errors.Is(err, jwtauth.ErrUserNotDefined) {
		t.Fatal("TokenByID accepted a missing user")
	}
	if _, err := guard.FromUser(ctx, nil); !errors.Is(err, jwtauth.ErrUserNotDefined) {
		t.Fatal("FromUser accepted a nil user")
	}

	login := c.Get("/login?private=issuer-query-marker").AssertOK().Body
	payload, err := jwt.From(ctx).Decode(ctx, login)
	if err != nil {
		t.Fatal(err)
	}
	if issuer, _ := payload.Issuer(); !strings.HasSuffix(issuer, "/login") {
		t.Fatal("HTTP issuance did not use the request URL")
	}
	authed := c.WithHeader("Authorization", "Bearer "+login)
	authed.Get("/guard").AssertOK()
	authed.Get("/private").AssertOK().AssertSee("reader")
	authed.Get("/optional").AssertOK().AssertSee("reader")
	authed.Get("/via").AssertOK().AssertSee("42")
	c.Get("/guest").AssertOK()
	c.Get("/optional").AssertOK().AssertSee("guest")
	c.Get("/private?token=" + url.QueryEscape(login)).AssertOK()
	c.Get("/route/" + login).AssertOK()
	if strings.Contains(logs.String(), login) || !strings.Contains(logs.String(), "/route/[redacted]") {
		t.Fatal("request log did not redact the route token")
	}
	c.PostJSON("/private", map[string]string{"token": login}).AssertOK()
	c.WithCookie("token", login).Get("/private").AssertOK()
	c.WithHeader("Cookie", "token="+login+"; token="+login).Get("/private").AssertStatus(401)

	refresh := c.Get("/refresh?token="+url.QueryEscape(login)).AssertOK().AssertHeader("Cache-Control", "no-store")
	replacement := strings.TrimPrefix(refresh.Header.Get("Authorization"), "Bearer ")
	if replacement == "" || replacement == login {
		t.Fatal("refresh did not rotate the JWT")
	}
	payload, err = jwt.From(ctx).Decode(ctx, replacement)
	if err != nil {
		t.Fatal(err)
	}
	if issuer, _ := payload.Issuer(); strings.Contains(issuer, login) {
		t.Fatal("refresh copied the original JWT into the issuer")
	}
	logs.Reset()
	rejected := authed.Get("/private").AssertStatus(401).AssertHeader("WWW-Authenticate", "jwt-auth")
	routeRejected := c.Get("/route/" + login).AssertStatus(401)
	if strings.Contains(routeRejected.Body, login) || strings.Contains(rejected.Body, login) ||
		strings.Contains(rejected.Body, rawSecret) {
		t.Fatal("401 leaked credentials")
	}
	for _, path := range []string{"/private", "/renew", "/refresh"} {
		c.Get(path).AssertStatus(401).AssertHeader("WWW-Authenticate", "jwt-auth")
	}
	authed.Get("/optional").AssertOK().AssertSee("guest")

	renewed := c.WithHeader("Authorization", "Bearer "+replacement).Get("/renew").AssertOK().AssertSee("reader")
	fresh := strings.TrimPrefix(renewed.Header.Get("Authorization"), "Bearer ")
	if fresh == "" || fresh == replacement {
		t.Fatal("renew did not rotate the JWT")
	}
	c.WithHeader("Authorization", "Bearer "+fresh).Get("/guard-refresh").AssertOK()
	issued, err := guard.TokenByID(ctx, "42")
	if err != nil {
		t.Fatal(err)
	}
	c.WithHeader("Authorization", "Bearer "+issued.Raw()).Get("/invalidate").AssertOK()
	outside, err := guard.FromUser(ctx, store.user)
	if err != nil {
		t.Fatal(err)
	}
	payload, err = jwt.From(ctx).Decode(ctx, outside.Raw())
	if err != nil {
		t.Fatal(err)
	}
	if issuer, _ := payload.Issuer(); issuer != opts.Config.App.URL {
		t.Fatal("non-HTTP issuance did not use the app URL")
	}
	c.WithHeader("Authorization", "Bearer "+outside.Raw()).Get("/logout").AssertOK()
	if strings.Contains(logs.String(), rawSecret) || strings.Contains(logs.String(), login) {
		t.Fatal("application logs leaked credentials")
	}
}

func TestEncryptedCookies(t *testing.T) {
	store := &accountStore{user: &account{}}
	guard := jwt.NewGuard(jwt.WithUsers[account](store))
	opts := baseOptions(t, jwt.New())
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		route.Get("/private", func(*web.Request) *web.Response {
			return web.Text("reader")
		}).Middleware(jwt.Authenticate[account]{Guard: guard})
	}
	c := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"JWT_SECRET": secret(t), "JWT_DECRYPT_COOKIES": "true", "JWT_COOKIE_KEY_NAME": "credential",
	}))
	token, err := guard.FromUser(c.Context(), store.user)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypt.EncryptString(c.Context(), token.Raw())
	if err != nil {
		t.Fatal(err)
	}
	c.WithCookie("credential", sealed).Get("/private").AssertOK()
	c.WithCookie("credential", "x"+sealed).Get("/private").AssertStatus(401)
	c.WithCookie("credential", token.Raw()).Get("/private").AssertStatus(401)
	c.WithHeader("Cookie", "credential="+sealed+"; credential="+sealed).Get("/private").AssertStatus(401)
}

func TestInvalidEnvironmentAndPEM(t *testing.T) {
	raw := secret(t)
	for _, name := range []string{"JWT_TTL", "JWT_REFRESH_TTL", "JWT_ALGO", "JWT_DECRYPT_COOKIES",
		"JWT_BLACKLIST_ENABLED", "JWT_LOCK_SUBJECT", "JWT_LEEWAY", "JWT_BLACKLIST_GRACE_PERIOD", "JWT_MAX_TOKEN_BYTES"} {
		t.Run(name, func(t *testing.T) {
			opts := baseOptions(t, jwt.New())
			opts.Env = config.NewEnv(map[string]string{"JWT_SECRET": raw, name: raw})
			_, err := laravel.New(opts)
			if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), raw) {
				t.Fatal("invalid environment was accepted or error exposed its value")
			}
		})
	}

	private, public, err := jwtauth.GenerateKeyPair(jwtauth.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(t.TempDir(), "private.pem")
	if err := os.WriteFile(privatePath, private, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := baseOptions(t, jwt.New())
	c := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"JWT_ALGO": "EdDSA", "JWT_PRIVATE_KEY": "file://" + privatePath, "JWT_PUBLIC_KEY": string(public),
		"JWT_TTL": "none", "JWT_REFRESH_TTL": "NONE",
	}))
	guard := jwt.NewGuard[account]()
	token, err := guard.FromUser(c.Context(), &account{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := jwt.From(c.Context()).Decode(c.Context(), token.Raw())
	if err != nil || p.Has("exp") || jwt.ConfigFrom(c.Context()).RefreshTTL != nil {
		t.Fatal("PEM configuration or unlimited lifetimes did not take effect")
	}
	for _, key := range []string{"file://" + filepath.Dir(privatePath), "file://" + privatePath + ".missing", raw} {
		cfg := jwt.DefaultConfig()
		cfg.Algorithm, cfg.PrivateKey = jwtauth.EdDSA, key
		err := cfg.Validate()
		if err == nil || strings.Contains(err.Error(), key) {
			t.Fatal("unsafe PEM accepted or echoed")
		}
	}
}

func TestCacheFailureFailsClosed(t *testing.T) {
	store := &accountStore{user: &account{}}
	guard := jwt.NewGuard(jwt.WithUsers[account](store))
	opts := baseOptions(t, jwt.New())
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		route.Get("/private", func(*web.Request) *web.Response {
			t.Error("cache failure allowed request through")
			return web.Text("reader")
		}).Middleware(jwt.Authenticate[account]{Guard: guard})
	}
	c := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"JWT_SECRET": secret(t), "JWT_BLACKLIST_CACHE_STORE": "unknown-store",
	}))
	token, err := guard.FromUser(c.Context(), store.user)
	if err != nil {
		t.Fatal(err)
	}
	c.WithHeader("Authorization", "Bearer "+token.Raw()).Get("/private").
		AssertStatus(401).AssertHeader("WWW-Authenticate", "jwt-auth")
	if _, _, err := jwt.NewCacheStorage(jwt.WithCache(cache.New(cache.DiscardStore{}, ""))).Get(c.Context(), "key"); !errors.Is(err, jwtauth.ErrStorage) {
		t.Fatal("discard cache was accepted as a blacklist store")
	}
}

func TestSharedPackageAndRedaction(t *testing.T) {
	packageValue := jwt.New()
	for _, name := range []string{"first", "second"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw := secret(t)
			c := laraveltest.New(t, baseOptions(t, packageValue), laraveltest.Env(map[string]string{
				"JWT_SECRET": raw, "JWT_ISSUER": name,
			}))
			ctx := c.Context()
			cfg := jwt.ConfigFrom(ctx)
			if cfg.Issuer != name || string(cfg.Secret.Bytes()) != raw {
				t.Fatal("package state crossed application contexts")
			}
			cfg.PrivateKey, cfg.Passphrase = secret(t), jwtauth.NewSecret([]byte(secret(t)))
			var log bytes.Buffer
			slog.New(slog.NewTextHandler(&log, nil)).Info("configuration", "jwt", cfg)
			printed := fmt.Sprintf("%v %+v %#v", cfg, cfg, cfg) + log.String()
			for _, credential := range []string{raw, cfg.PrivateKey, string(cfg.Passphrase.Bytes())} {
				if strings.Contains(printed, credential) {
					t.Fatal("configuration formatting leaked credentials")
				}
			}
		})
	}
}

func TestExpiredAndMismatchedToken(t *testing.T) {
	clock := time.Now().UTC().Truncate(time.Second)
	var seconds atomic.Int64
	opts := baseOptions(t, jwt.New(func(cfg *jwt.Config) {
		cfg.Clock = func() time.Time { return clock.Add(time.Duration(seconds.Load()) * time.Second) }
		cfg.TTL, cfg.RefreshTTL = jwtauth.Minutes(1), jwtauth.Minutes(2)
	}))
	store := &accountStore{user: &account{}}
	guard := jwt.NewGuard(jwt.WithUsers[account](store), jwt.WithStrictSubjectLock[account](true))
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		ok := func(*web.Request) *web.Response { return web.Text("reader") }
		route.Get("/private", ok).Middleware(jwt.Authenticate[account]{Guard: guard})
		route.Get("/refresh", ok).Middleware(jwt.RefreshToken{})
	}
	c := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"JWT_SECRET": secret(t)}))
	token, err := guard.FromUser(c.Context(), store.user)
	if err != nil {
		t.Fatal(err)
	}
	wrongGuard := jwt.NewGuard(jwt.WithSubjectModelName[account]("OtherAccount"))
	wrong, err := wrongGuard.FromUser(c.Context(), store.user)
	if err != nil {
		t.Fatal(err)
	}
	c.WithHeader("Authorization", "Bearer "+wrong.Raw()).Get("/private").
		AssertStatus(401).AssertHeader("WWW-Authenticate", "jwt-auth")
	withoutLock, err := jwt.From(c.Context()).Encode(map[string]any{
		"iss": "example", "sub": "42", "jti": "no-subject-lock",
		"iat": clock.Unix(), "nbf": clock.Unix(), "exp": clock.Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	c.WithHeader("Authorization", "Bearer "+withoutLock.Raw()).Get("/private").AssertStatus(401)

	seconds.Store(61)
	request := c.WithHeader("Authorization", "Bearer "+token.Raw())
	request.Get("/private").AssertStatus(401).AssertHeader("WWW-Authenticate", "jwt-auth")
	refreshed := request.Get("/refresh").AssertOK()
	if refreshed.Header.Get("Authorization") == "" {
		t.Fatal("expired JWT within refresh period did not rotate")
	}
	next := strings.TrimPrefix(refreshed.Header.Get("Authorization"), "Bearer ")
	seconds.Store(121)
	c.WithHeader("Authorization", "Bearer "+next).Get("/refresh").
		AssertStatus(401).AssertHeader("WWW-Authenticate", "jwt-auth")
}

func TestRenewalRequiresSuccessfulResponse(t *testing.T) {
	for _, tc := range []struct {
		name       string
		middleware web.Middleware
	}{
		{"refresh", jwt.RefreshToken{}},
		{"renew", jwt.AuthenticateAndRenew[account]{Guard: jwt.NewGuard(jwt.WithUsers[account](&accountStore{user: &account{}}))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := baseOptions(t, jwt.New())
			var calls atomic.Int64
			opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
				route.Get("/ok", func(*web.Request) *web.Response {
					calls.Add(1)
					return web.Text("ok").WithHeader("Cache-Control", "public, max-age=300")
				}).Middleware(tc.middleware)
				route.Get("/denied", func(*web.Request) *web.Response {
					return web.Abort(http.StatusForbidden)
				}).Middleware(tc.middleware)
				route.Get("/failure", func(*web.Request) *web.Response {
					return web.Fail(errors.New("handler failure"))
				}).Middleware(tc.middleware)
				route.Get("/panic", func(*web.Request) *web.Response {
					panic("handler panic")
				}).Middleware(tc.middleware)
			}
			app := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"JWT_SECRET": secret(t)}))
			ctx := app.Context()
			manager := jwt.From(ctx)
			token, err := jwt.NewGuard[account]().FromUser(ctx, &account{})
			if err != nil {
				t.Fatal(err)
			}
			app.Get("/ok").AssertStatus(401)
			if calls.Load() != 0 {
				t.Fatal("handler ran before verifying the credential")
			}
			authed := app.WithToken(token.Raw())
			for _, rejected := range []struct {
				path   string
				status int
			}{{"/denied", 403}, {"/failure", 500}, {"/panic", 500}} {
				t.Run(rejected.path, func(t *testing.T) {
					res := authed.Get(rejected.path).AssertStatus(rejected.status)
					if res.Header.Get("Authorization") != "" {
						t.Fatal("error response emitted a replacement token")
					}
					if _, err := manager.Decode(ctx, token.Raw()); err != nil {
						t.Fatalf("error response revoked the old token: %v", err)
					}
				})
			}
			res := authed.Get("/ok").AssertOK().AssertHeader("Cache-Control", "no-store")
			bearer, ok := strings.CutPrefix(res.Header.Get("Authorization"), "Bearer ")
			if !ok || bearer == token.Raw() {
				t.Fatal("successful response did not rotate token")
			}
			if _, err := manager.Decode(ctx, bearer); err != nil {
				t.Fatalf("replacement was unusable: %v", err)
			}
			if _, err := manager.Decode(ctx, token.Raw()); !errors.Is(err, jwtauth.ErrTokenBlacklisted) {
				t.Fatalf("old token was not revoked: %v", err)
			}
			authed.Get("/ok").AssertStatus(401)
			if calls.Load() != 1 {
				t.Fatal("handler ran with an already consumed token")
			}
		})
	}
}

func TestTypedGuardSubjectPolicy(t *testing.T) {
	store := &accountStore{user: &account{}}
	strict := jwt.NewGuard(jwt.WithUsers[account](store))
	legacy := jwt.NewGuard(jwt.WithUsers[account](store), jwt.WithStrictSubjectLock[account](false))
	other := jwt.NewGuard(jwt.WithSubjectModelName[account]("Other"))
	opts := baseOptions(t, jwt.New())
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		for _, tc := range []struct {
			path  string
			guard *jwt.Guard[account]
		}{{"/strict", strict}, {"/legacy", legacy}} {
			route.Get(tc.path+"/authenticate", func(r *web.Request) *web.Response {
				_, _, _, err := tc.guard.Authenticate(r)
				return subjectResult(t, err)
			})
			route.Get(tc.path+"/refresh", func(r *web.Request) *web.Response {
				_, err := tc.guard.Refresh(r)
				return subjectResult(t, err)
			})
			route.Get(tc.path+"/invalidate", func(r *web.Request) *web.Response {
				return subjectResult(t, tc.guard.Invalidate(r, true))
			})
		}
	}
	app := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"JWT_SECRET": secret(t)}))
	ctx := app.Context()
	manager := jwt.From(ctx)
	token, err := strict.FromUser(ctx, store.user)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := manager.Decode(ctx, token.Raw())
	if err != nil {
		t.Fatal(err)
	}
	claims := payload.Claims()
	delete(claims, "prv")
	unlocked, err := manager.Encode(claims)
	if err != nil {
		t.Fatal(err)
	}
	mismatched, err := other.FromUser(ctx, store.user)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/authenticate", "/refresh", "/invalidate"} {
		app.WithToken(unlocked.Raw()).Get("/strict" + path).AssertStatus(401)
		app.WithToken(mismatched.Raw()).Get("/strict" + path).AssertStatus(401)
		app.WithToken(mismatched.Raw()).Get("/legacy" + path).AssertStatus(401)
	}
	app.WithToken(unlocked.Raw()).Get("/legacy/authenticate").AssertOK()
	app.WithToken(unlocked.Raw()).Get("/legacy/refresh").AssertOK()
}

func subjectResult(t *testing.T, err error) *web.Response {
	t.Helper()
	switch {
	case err == nil:
		return web.Text("ok")
	case errors.Is(err, jwtauth.ErrSubjectMismatch):
		return web.Abort(401)
	default:
		t.Errorf("unexpected guard error: %v", err)
		return web.Fail(err)
	}
}

func TestLogoutRevokesExpiredRefreshableToken(t *testing.T) {
	for _, limit := range []struct {
		name string
		ttl  *time.Duration
	}{{"finite", jwtauth.Minutes(60)}, {"unlimited", nil}} {
		t.Run(limit.name, func(t *testing.T) {
			var clock atomic.Int64
			clock.Store(1000)
			guard := jwt.NewGuard[account]()
			opts := baseOptions(t, jwt.New(func(cfg *jwt.Config) {
				cfg.Clock = func() time.Time { return time.Unix(clock.Load(), 0) }
				cfg.TTL, cfg.RefreshTTL = jwtauth.Minutes(1), limit.ttl
			}))
			opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
				route.Get("/logout", func(r *web.Request) *web.Response {
					if err := guard.Logout(r, false); err != nil {
						return web.Fail(err)
					}
					return web.NoContent()
				})
			}
			app := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"JWT_SECRET": secret(t)}))
			ctx := app.Context()
			manager := jwt.From(ctx)
			token, err := guard.FromUser(ctx, &account{})
			if err != nil {
				t.Fatal(err)
			}
			clock.Store(1061)
			if _, err := manager.Decode(ctx, token.Raw()); !errors.Is(err, jwtauth.ErrTokenExpired) {
				t.Fatalf("access token was not expired: %v", err)
			}
			if err := manager.VerifyRefreshable(ctx, token.Raw()); err != nil {
				t.Fatalf("token was not refreshable before logout: %v", err)
			}
			app.WithToken(token.Raw()).Get("/logout").AssertStatus(204)
			if _, err := manager.Refresh(ctx, token.Raw()); !errors.Is(err, jwtauth.ErrTokenBlacklisted) {
				t.Fatalf("logout did not revoke the expired token: %v", err)
			}
		})
	}
}

func TestStackedJWTGuards(t *testing.T) {
	store := &accountStore{user: &account{}}
	guard := jwt.NewGuard(jwt.WithUsers[account](store))
	storage := &outageStorage{Storage: jwtauth.NewMemoryStorage()}
	opts := baseOptions(t, jwt.New(func(cfg *jwt.Config) { cfg.Storage = storage }))
	stripToken := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		r.Header.Del("Authorization")
		return next(r)
	})
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		route.Get("/optional", func(r *web.Request) *web.Response {
			_, hasPayload := jwt.PayloadFrom(r)
			_, hasToken := jwt.TokenFrom(r)
			if auth.Check(r) || auth.User[account](r) != nil || hasPayload || hasToken {
				t.Error("optional authentication leaked an earlier identity")
			}
			return web.Text("guest")
		}).Middleware(jwt.Authenticate[account]{Guard: guard}, stripToken, jwt.Check[account]{Guard: guard})
		unreachable := func(*web.Request) *web.Response {
			t.Error("guard allowed the request to reach the handler")
			return web.Text("unexpected")
		}
		route.Get("/via", unreachable).Middleware(guard.Via())
		route.Get("/authenticate", unreachable).Middleware(jwt.Authenticate[account]{Guard: guard})
		route.Get("/outage", unreachable).Middleware(jwt.Check[account]{Guard: guard})
		failing := jwt.NewGuard(jwt.WithUsers[account](failingAccountStore{store}))
		route.Get("/provider-fail", unreachable).Middleware(jwt.Check[account]{Guard: failing})
	}
	app := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"JWT_SECRET": secret(t)}))
	token, err := guard.FromUser(app.Context(), store.user)
	if err != nil {
		t.Fatal(err)
	}
	app.WithToken(token.Raw()).Get("/optional").AssertOK().AssertSee("guest")
	acting := app.WithContext(func(ctx context.Context) context.Context { return auth.WithUser(ctx, store.user) })
	acting.Get("/via").AssertStatus(401)
	acting.Get("/authenticate").AssertStatus(401)
	acting.WithToken(token.Raw()).Get("/provider-fail").AssertStatus(500)
	storage.down.Store(true)
	acting.WithToken(token.Raw()).Get("/outage").AssertStatus(500)
	app.AssertReported(jwtauth.ErrStorage)
}

type outageStorage struct {
	jwtauth.Storage
	down atomic.Bool
}

func (s *outageStorage) Get(ctx context.Context, key string) (jwtauth.BlacklistEntry, bool, error) {
	if s.down.Load() {
		return jwtauth.BlacklistEntry{}, false, jwtauth.ErrStorage
	}
	return s.Storage.Get(ctx, key)
}

type failingAccountStore struct{ *accountStore }

func (failingAccountStore) Find(context.Context, string) (*account, error) {
	return nil, errors.New("user store unavailable")
}

func TestJWTClaimPolicyEnvironment(t *testing.T) {
	app := laraveltest.New(t, baseOptions(t, jwt.New()), laraveltest.Env(map[string]string{
		"JWT_SECRET": secret(t), "JWT_ISSUER": "issuer",
		"JWT_ALLOWED_ISSUERS": "issuer, other-issuer", "JWT_ALLOWED_AUDIENCES": "api, reports",
	}))
	ctx := app.Context()
	cfg := jwt.ConfigFrom(ctx)
	if !slices.Equal(cfg.AllowedIssuers, []string{"issuer", "other-issuer"}) ||
		!slices.Equal(cfg.AllowedAudiences, []string{"api", "reports"}) {
		t.Fatal("issuer or audience policy was not loaded from the environment")
	}
	cfg.AllowedAudiences[0], cfg.AllowedIssuers[0] = "changed", "changed"
	guard := jwt.NewGuard[account]()
	if _, err := guard.FromUser(ctx, &account{}, jwtauth.WithIssueClaims(map[string]any{"aud": "api"})); err != nil {
		t.Fatal(err)
	}
	if _, err := guard.FromUser(ctx, &account{}); !errors.Is(err, jwtauth.ErrTokenInvalid) {
		t.Fatalf("issuance without audience returned %v", err)
	}
}

func TestJWTRequiredClaimsEnvironment(t *testing.T) {
	app := laraveltest.New(t, baseOptions(t, jwt.New()), laraveltest.Env(map[string]string{
		"JWT_SECRET": secret(t), "JWT_REQUIRED_CLAIMS": "sub,jti",
	}))
	ctx := app.Context()
	manager := jwt.From(ctx)
	for _, tc := range []struct {
		claims map[string]any
		want   error
	}{
		{map[string]any{"sub": "42", "jti": "test-token"}, nil},
		{map[string]any{"jti": "test-token"}, jwtauth.ErrTokenInvalid},
	} {
		token, err := manager.Encode(tc.claims)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := manager.Decode(ctx, token.Raw()); !errors.Is(err, tc.want) {
			t.Fatalf("configured required claims returned %v, want %v", err, tc.want)
		}
	}
}

func TestRelativePEMUsesApplicationBasePath(t *testing.T) {
	t.Chdir(t.TempDir())
	root := t.TempDir()
	private, _, err := jwtauth.GenerateKeyPair(jwtauth.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	certs := filepath.Join(root, "certs")
	if err := os.Mkdir(certs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certs, "key.pem"), private, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := baseOptions(t, jwt.New())
	opts.Config.App.BasePath = root
	app := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"JWT_ALGO": "EdDSA", "JWT_PRIVATE_KEY": "file://certs/key.pem",
	}))
	ctx := app.Context()
	token, err := jwt.NewGuard[account]().FromUser(ctx, &account{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jwt.From(ctx).Decode(ctx, token.Raw()); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidStartupConfigurations(t *testing.T) {
	for _, name := range []string{"JWT_ALLOWED_ISSUERS", "JWT_ALLOWED_AUDIENCES"} {
		opts := baseOptions(t, jwt.New())
		opts.Env = config.NewEnv(map[string]string{name: ","})
		if _, err := laravel.New(opts); !errors.Is(err, jwtauth.ErrInvalidConfig) {
			t.Fatalf("malformed %s without keys returned %v", name, err)
		}
	}
	for _, tc := range []struct {
		name      string
		configure func(*jwt.Config)
	}{
		{"nil storage", func(cfg *jwt.Config) {
			var nilStore *jwtauth.MemoryStorage
			cfg.Storage = nilStore
		}},
		{"incompatible key IDs", func(cfg *jwt.Config) { cfg.KeyID, cfg.RequireKeyID = "signer", "verifier" }},
		{"negative TTL without keys", func(cfg *jwt.Config) { cfg.TTL = jwtauth.Minutes(-1) }},
		{"weak secret", func(cfg *jwt.Config) { cfg.Secret = jwtauth.NewSecret([]byte("short")) }},
		{"invalid PEM", func(cfg *jwt.Config) {
			cfg.Algorithm, cfg.PrivateKey = jwtauth.EdDSA, "-----BEGIN PRIVATE KEY-----"
		}},
		{"unexpected PEM for HMAC", func(cfg *jwt.Config) { cfg.PrivateKey = "file://key.pem" }},
		{"asymmetric passphrase without key", func(cfg *jwt.Config) {
			cfg.Algorithm, cfg.Passphrase = jwtauth.EdDSA, jwtauth.NewSecret([]byte("passphrase"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := laravel.New(baseOptions(t, jwt.New(tc.configure))); !errors.Is(err, jwtauth.ErrInvalidConfig) {
				t.Fatalf("invalid startup config returned %v", err)
			}
		})
	}
}

func TestParserAdd(t *testing.T) {
	p := jwt.NewParser(jwt.AuthHeaders{})
	r := web.NewRequest(&http.Request{URL: &url.URL{Path: "/"}, Header: http.Header{"X-Credential": {"Key test-value"}}})
	if _, err := p.Parse(r); !errors.Is(err, jwtauth.ErrTokenAbsent) {
		t.Fatal("token was extracted before installing the parser")
	}
	p.Add(requestParserFunc(func(r *web.Request) (string, error) {
		token, ok := strings.CutPrefix(r.Header.Get("X-Credential"), "Key ")
		if !ok {
			return "", jwtauth.ErrTokenAbsent
		}
		return token, nil
	}))
	if token, err := p.Parse(r); err != nil || token != "test-value" {
		t.Fatalf("appended parser did not extract the token: %v", err)
	}
}

type requestParserFunc func(*web.Request) (string, error)

func (f requestParserFunc) Parse(r *web.Request) (string, error) { return f(r) }

func TestCredentialRedaction(t *testing.T) {
	signingSecret := "synthetic-signing-secret-marker"
	private, public, err := jwtauth.GenerateKeyPair(jwtauth.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jwtauth.NewAsymmetricKeySetFromPEM(jwtauth.EdDSA, private, public, "")
	if err != nil {
		t.Fatal(err)
	}
	core := jwtauth.DefaultConfig()
	core.Algorithm, core.Keys = jwtauth.EdDSA, keys
	manager, err := jwtauth.NewManager(core)
	if err != nil {
		t.Fatal(err)
	}
	token, err := manager.Encode(map[string]any{"sensitive": signingSecret})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := jwtauth.ValidatePayload(map[string]any{"sensitive": signingSecret}, jwtauth.Header{},
		jwtauth.ValidatorConfig{RequiredClaims: []string{}}, time.Now(), false)
	if err != nil {
		t.Fatal(err)
	}
	adapter := jwt.DefaultConfig()
	adapter.Secret = jwtauth.NewSecret([]byte(signingSecret))
	adapter.PrivateKey = string(private)
	adapter.Passphrase = jwtauth.NewSecret([]byte("synthetic-passphrase"))
	for _, value := range []interface {
		fmt.Stringer
		encoding.TextMarshaler
	}{
		adapter.Secret, token, keys, payload, manager, core, adapter, &adapter,
	} {
		t.Run(fmt.Sprintf("%T", value), func(t *testing.T) {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d", "%q"} {
				if got := fmt.Sprintf(verb, value); got != value.String() {
					t.Fatalf("%s exposed data or changed the safe representation for %T", verb, value)
				}
			}
			var log bytes.Buffer
			slog.New(slog.NewJSONHandler(&log, nil)).Info("test", "value", value)
			var record map[string]any
			if err := json.Unmarshal(log.Bytes(), &record); err != nil || record["value"] != value.String() {
				t.Fatalf("unsafe log representation for %T: %v", value, err)
			}
			if got, err := json.Marshal(value); err != nil || string(got) != `"[REDACTED]"` {
				t.Fatalf("unsafe JSON representation for %T: %v", value, err)
			}
			if got, err := value.MarshalText(); err != nil || string(got) != "[REDACTED]" {
				t.Fatalf("unsafe text representation for %T: %v", value, err)
			}
		})
	}
}

func TestRequestLogsScrubLongJWTHeadersAndRouteCredentials(t *testing.T) {
	var logs bytes.Buffer
	opts := baseOptions(t, jwt.New(func(cfg *jwt.Config) {
		cfg.MaxTokenBytes = 32768
	}))
	opts.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var issuerSeen string
	guard := jwt.NewGuard[account]()
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		route.Get("/unparsed/{value}", func(r *web.Request) *web.Response {
			issued, err := guard.FromUser(r, &account{})
			if err != nil {
				return web.Fail(err)
			}
			payload, err := jwt.From(r).Decode(r, issued.Raw())
			if err != nil {
				return web.Fail(err)
			}
			issuerSeen, _ = payload.Issuer()
			return web.NoContent()
		})
		route.Get("/credential/{token}", func(*web.Request) *web.Response {
			return web.Fail(errors.New("request failed"))
		})
	}
	app := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"JWT_SECRET": secret(t)}))
	header := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(" ", 120) + `{"alg":"HS256"}`))
	longToken := header + ".e30.c2ln"
	app.Get("/unparsed/" + longToken).AssertStatus(204)

	// Issue a valid JWT exceeding the default 16 KiB limit (accepted under MaxTokenBytes=32768).
	oversized, err := guard.FromUser(app.Context(), &account{}, jwtauth.WithIssueClaims(map[string]any{
		"blob": strings.Repeat("a", 18000),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(oversized.Raw()) <= jwtauth.DefaultMaxTokenBytes {
		t.Fatalf("expected oversized token > %d bytes, got %d", jwtauth.DefaultMaxTokenBytes, len(oversized.Raw()))
	}
	app.Get("/unparsed/" + oversized.Raw()).AssertStatus(204)
	if strings.Contains(issuerSeen, oversized.Raw()) || !strings.HasSuffix(issuerSeen, "/unparsed/%5Bredacted%5D") {
		t.Fatalf("default issuer failed to scrub oversized JWT: %q", issuerSeen)
	}

	const routeValue = "opaque-route-credential"
	app.Get("/credential/" + routeValue).AssertStatus(500)
	if output := logs.String(); strings.Contains(output, longToken) || strings.Contains(output, oversized.Raw()) ||
		strings.Contains(output, routeValue) || !strings.Contains(output, "/unparsed/[redacted]") ||
		!strings.Contains(output, "/credential/[redacted]") {
		t.Fatal("request logs failed to scrub a potential JWT, oversized JWT, or bound token parameter")
	}
}

func TestRenewalSkipsDeferredFileResponses(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "report.txt")
	if err := os.WriteFile(filePath, []byte("hello world"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &accountStore{user: &account{}}
	guard := jwt.NewGuard(jwt.WithUsers[account](store))
	opts := baseOptions(t, jwt.New())
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		route.Get("/file-refresh", func(*web.Request) *web.Response {
			return web.File(filePath).WithHeader("Cache-Control", "public, max-age=60")
		}).Middleware(jwt.RefreshToken{})
		route.Get("/file-renew", func(*web.Request) *web.Response {
			return web.File(filePath).WithHeader("Cache-Control", "public, max-age=60")
		}).Middleware(jwt.AuthenticateAndRenew[account]{Guard: guard})
	}
	app := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"JWT_SECRET": secret(t)}))

	for _, tc := range []struct {
		name    string
		path    string
		headers map[string]string
		want    int
	}{
		{name: "refresh 200 file", path: "/file-refresh", want: http.StatusOK},
		{name: "refresh 304 conditional", path: "/file-refresh", headers: map[string]string{"If-Modified-Since": time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)}, want: http.StatusNotModified},
		{name: "refresh 416 bad range", path: "/file-refresh", headers: map[string]string{"Range": "bytes=999-1000"}, want: http.StatusRequestedRangeNotSatisfiable},
		{name: "renew 200 file", path: "/file-renew", want: http.StatusOK},
		{name: "renew 304 conditional", path: "/file-renew", headers: map[string]string{"If-Modified-Since": time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)}, want: http.StatusNotModified},
		{name: "renew 416 bad range", path: "/file-renew", headers: map[string]string{"Range": "bytes=999-1000"}, want: http.StatusRequestedRangeNotSatisfiable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := guard.FromUser(app.Context(), store.user)
			if err != nil {
				t.Fatal(err)
			}
			req := app.WithHeader("Authorization", "Bearer "+token.Raw())
			for k, v := range tc.headers {
				req = req.WithHeader(k, v)
			}
			res := req.Get(tc.path).AssertStatus(tc.want)
			if got := res.Header.Get("Authorization"); got != "" {
				t.Fatalf("deferred file response unexpectedly attached Authorization header")
			}
			if _, err := jwt.From(app.Context()).Decode(app.Context(), token.Raw()); err != nil {
				t.Fatalf("deferred file response unexpectedly revoked old token: %v", err)
			}
		})
	}
}

func TestRenewalWindowBeforeHandler(t *testing.T) {
	var elapsed atomic.Int64
	now := time.Now().Truncate(time.Second)
	opts := baseOptions(t, jwt.New(func(c *jwt.Config) {
		c.Clock = func() time.Time { return now.Add(time.Duration(elapsed.Load()) * time.Second) }
		c.RefreshTTL = jwtauth.DurationPtr(time.Second)
	}))
	var calls atomic.Int64
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		guard := jwt.NewGuard(jwt.WithUsers[account](&accountStore{user: &account{}}))
		route.Get("/renew", func(*web.Request) *web.Response { calls.Add(1); return web.Text("ok") }).Middleware(jwt.AuthenticateAndRenew[account]{Guard: guard})
	}
	app := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"JWT_SECRET": secret(t)}))
	token, err := jwt.NewGuard[account]().FromUser(app.Context(), &account{})
	if err != nil {
		t.Fatal(err)
	}
	elapsed.Store(2)
	if _, err := jwt.From(app.Context()).Decode(app.Context(), token.Raw()); err != nil {
		t.Fatal(err)
	}
	app.WithToken(token.Raw()).Get("/renew").AssertStatus(401)
	if calls.Load() != 0 {
		t.Fatal("handler ran outside the refresh window")
	}
}
