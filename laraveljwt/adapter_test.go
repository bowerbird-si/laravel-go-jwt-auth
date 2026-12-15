package laraveljwt_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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

	login := c.Get("/login").AssertOK().Body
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
