package laraveljwt_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	"github.com/bowerbird-si/laravel-go-jwt-auth/laraveljwt"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type cookbookAccount struct {
	ID       string
	Email    string
	Password string
	Role     string
}

func (a cookbookAccount) AuthIdentifier() string    { return a.ID }
func (a cookbookAccount) AuthPassword() string      { return a.Password }
func (a cookbookAccount) AuthRememberToken() string { return "" }
func (a cookbookAccount) JWTSubjectModel() string   { return "App\\Models\\Account" }
func (a cookbookAccount) JWTIdentifier() string     { return a.ID }
func (a cookbookAccount) JWTCustomClaims() map[string]any {
	return map[string]any{"role": a.Role}
}

type cookbookUsers struct {
	byID map[string]cookbookAccount
}

func (u *cookbookUsers) Find(_ context.Context, id string) (*cookbookAccount, error) {
	acc, ok := u.byID[id]
	if !ok {
		return nil, nil
	}
	return &acc, nil
}

func (u *cookbookUsers) FindForLogin(_ context.Context, login string) (*cookbookAccount, error) {
	for _, acc := range u.byID {
		if acc.Email == login {
			copied := acc
			return &copied, nil
		}
	}
	return nil, nil
}

func (u *cookbookUsers) FindByEmail(ctx context.Context, email string) (*cookbookAccount, error) {
	return u.FindForLogin(ctx, email)
}

func (*cookbookUsers) UpdatePassword(context.Context, *cookbookAccount, string) error { return nil }
func (*cookbookUsers) UpdateRememberToken(context.Context, *cookbookAccount, string) error {
	return nil
}

func TestCookbookLoginProfileRefreshLogout(t *testing.T) {
	t.Parallel()

	rawSecret, err := jwtauth.GenerateSecret(64)
	if err != nil {
		t.Fatal(err)
	}
	users := &cookbookUsers{byID: map[string]cookbookAccount{}}
	guard := laraveljwt.NewGuard[cookbookAccount](laraveljwt.WithUsers[cookbookAccount](users))

	opts := baseOptions(t, laraveljwt.New(func(cfg *laraveljwt.Config) {
		cfg.PersistentClaims = []string{"role"}
	}))
	opts.Env = config.NewEnv(map[string]string{"JWT_SECRET": rawSecret})
	opts.Routes = laravel.Routes{
		API: func(routes *routing.Router, _ *config.Config) {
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

			routes.Middleware(laraveljwt.Authenticate[cookbookAccount]{Guard: guard}).Group(func(authed *routing.Router) {
				authed.Get("/auth/me", func(r *web.Request) *web.Response {
					user := auth.User[cookbookAccount](r)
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
		},
	}

	app := laraveltest.New(t, opts)
	hashed, err := hash.Make(app.Context(), "synthetic-pass-123")
	if err != nil {
		t.Fatal(err)
	}
	users.byID["42"] = cookbookAccount{ID: "42", Email: "user@example.test", Password: hashed, Role: "member"}

	loginRes := app.PostJSON("/api/auth/login", map[string]string{
		"email":    "user@example.test",
		"password": "synthetic-pass-123",
	}).AssertOK()

	var loginBody struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal([]byte(loginRes.Body), &loginBody); err != nil {
		t.Fatal(err)
	}
	if loginBody.TokenType != "bearer" || loginBody.AccessToken == "" {
		t.Fatalf("unexpected login body: %+v", loginBody)
	}

	app.WithHeader("Authorization", "Bearer "+loginBody.AccessToken).
		Get("/api/auth/me").
		AssertOK().
		AssertJSON(map[string]any{"id": "42", "role": "member"})

	refreshRes := app.WithHeader("Authorization", "Bearer "+loginBody.AccessToken).
		Post("/api/auth/refresh", nil).
		AssertStatus(http.StatusNoContent)
	refreshedHeader := refreshRes.Header.Get("Authorization")
	if !strings.HasPrefix(refreshedHeader, "Bearer ") {
		t.Fatalf("missing refreshed bearer header: %q", refreshedHeader)
	}
	refreshedToken := strings.TrimPrefix(refreshedHeader, "Bearer ")

	// Old token is revoked after refresh.
	app.WithHeader("Authorization", "Bearer "+loginBody.AccessToken).
		Get("/api/auth/me").
		AssertStatus(http.StatusUnauthorized)

	// Refreshed token authenticates and preserves persistent role claim.
	app.WithHeader("Authorization", "Bearer "+refreshedToken).
		Get("/api/auth/me").
		AssertOK().
		AssertJSON(map[string]any{"id": "42", "role": "member"})

	// Logout revokes the refreshed token permanently.
	app.WithHeader("Authorization", "Bearer "+refreshedToken).
		Post("/api/auth/logout", nil).
		AssertStatus(http.StatusNoContent)

	app.WithHeader("Authorization", "Bearer "+refreshedToken).
		Get("/api/auth/me").
		AssertStatus(http.StatusUnauthorized)
}

func TestCookbookAsymmetricES256KeyRotation(t *testing.T) {
	t.Parallel()

	prevPriv, prevPub, err := jwtauth.GenerateKeyPair(jwtauth.ES256)
	if err != nil {
		t.Fatal(err)
	}
	currPriv, currPub, err := jwtauth.GenerateKeyPair(jwtauth.ES256)
	if err != nil {
		t.Fatal(err)
	}

	prevKeys, err := jwtauth.NewAsymmetricKeySetFromPEM(jwtauth.ES256, prevPriv, prevPub, "", jwtauth.WithSigningKeyID("es256-v1"))
	if err != nil {
		t.Fatal(err)
	}
	prevCfg := jwtauth.DefaultConfig()
	prevCfg.Algorithm = jwtauth.ES256
	prevCfg.Keys = prevKeys
	prevCfg.DefaultIssuer = "https://auth.example.test"
	prevMgr, err := jwtauth.NewManager(prevCfg)
	if err != nil {
		t.Fatal(err)
	}
	oldToken, err := prevMgr.Issue(context.Background(), cookbookAccount{ID: "42", Role: "member"})
	if err != nil {
		t.Fatal(err)
	}

	users := &cookbookUsers{byID: map[string]cookbookAccount{
		"42": {ID: "42", Email: "user@example.test", Role: "member"},
	}}
	guard := laraveljwt.NewGuard[cookbookAccount](laraveljwt.WithUsers[cookbookAccount](users))

	opts := baseOptions(t, laraveljwt.New(func(cfg *laraveljwt.Config) {
		cfg.Algorithm = jwtauth.ES256
		cfg.PrivateKey = string(currPriv)
		cfg.PublicKey = string(currPub)
		cfg.KeyID = "es256-v2"
		cfg.VerificationKeyringPEM = map[string][]byte{
			"es256-v1": prevPub,
			"es256-v2": currPub,
		}
	}))
	opts.Routes = laravel.Routes{
		API: func(routes *routing.Router, _ *config.Config) {
			routes.Get("/me", func(r *web.Request) *web.Response {
				payload, _ := laraveljwt.PayloadFrom(r)
				return web.JSON(map[string]any{"kid": payload.Header().Kid})
			}).Middleware(laraveljwt.Authenticate[cookbookAccount]{Guard: guard})
		},
	}

	app := laraveltest.New(t, opts)
	app.WithHeader("Authorization", "Bearer "+oldToken.Raw()).
		Get("/api/me").
		AssertOK().
		AssertJSON(map[string]any{"kid": "es256-v1"})
}

func TestCookbookEncryptedCookiesAndOptionalRenew(t *testing.T) {
	t.Parallel()

	rawSecret, err := jwtauth.GenerateSecret(64)
	if err != nil {
		t.Fatal(err)
	}
	users := &cookbookUsers{byID: map[string]cookbookAccount{
		"42": {ID: "42", Email: "user@example.test", Role: "member"},
	}}
	guard := laraveljwt.NewGuard[cookbookAccount](laraveljwt.WithUsers[cookbookAccount](users))

	opts := baseOptions(t, laraveljwt.New(func(cfg *laraveljwt.Config) {
		cfg.Secret = jwtauth.NewSecret([]byte(rawSecret))
		cfg.DecryptCookies = true
		cfg.CookieKeyName = "jwt_token"
		cfg.BlacklistGracePeriod = 10 * time.Second
		cfg.Parsers = []laraveljwt.RequestParser{
			laraveljwt.AuthHeaders{},
			laraveljwt.Cookies{Key: "jwt_token", Decrypt: true},
		}
	}))
	opts.Routes = laravel.Routes{
		API: func(routes *routing.Router, _ *config.Config) {
			routes.Post("/cookie-login", func(r *web.Request) *web.Response {
				token, err := guard.FromUser(r, &cookbookAccount{ID: "42", Role: "member"})
				if err != nil {
					return web.Fail(err)
				}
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
			})

			routes.Get("/feed", func(r *web.Request) *web.Response {
				if payload, ok := laraveljwt.PayloadFrom(r); ok {
					sub, _ := payload.Subject()
					return web.JSON(map[string]any{"viewer": sub})
				}
				return web.JSON(map[string]any{"viewer": "guest"})
			}).Middleware(laraveljwt.Check[cookbookAccount]{Guard: guard})

			routes.Get("/settings", func(r *web.Request) *web.Response {
				user := auth.User[cookbookAccount](r)
				return web.JSON(map[string]any{"id": user.ID})
			}).Middleware(laraveljwt.AuthenticateAndRenew[cookbookAccount]{Guard: guard})
		},
	}

	app := laraveltest.New(t, opts)

	// Guest request passes Check.
	app.Get("/api/feed").AssertOK().AssertJSON(map[string]any{"viewer": "guest"})

	// Obtain encrypted JWT cookie.
	loginRes := app.Post("/api/cookie-login", nil).AssertStatus(http.StatusNoContent)
	cookieVal := loginRes.Cookie("jwt_token")
	if cookieVal == nil {
		t.Fatal("expected encrypted jwt_token cookie")
	}

	// Authenticated request via encrypted cookie.
	app.WithCookie(cookieVal.Name, cookieVal.Value).Get("/api/feed").AssertOK().AssertJSON(map[string]any{"viewer": "42"})

	// Tampered cookie fails closed.
	app.WithCookie("jwt_token", "tampered-plaintext-value").Get("/api/settings").AssertStatus(http.StatusUnauthorized)

	// AuthenticateAndRenew authenticates via cookie and returns a renewed Bearer header.
	renewRes := app.WithCookie(cookieVal.Name, cookieVal.Value).Get("/api/settings").AssertOK()
	if !strings.HasPrefix(renewRes.Header.Get("Authorization"), "Bearer ") {
		t.Fatalf("expected renewed Authorization header, got %q", renewRes.Header.Get("Authorization"))
	}
}

func TestCookbookStandaloneCore(t *testing.T) {
	t.Parallel()

	rawSecret, err := jwtauth.GenerateSecret(64)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jwtauth.NewSymmetricKeySet(jwtauth.HS256, []byte(rawSecret))
	if err != nil {
		t.Fatal(err)
	}
	cfg := jwtauth.DefaultConfig()
	cfg.Keys = keys
	cfg.DefaultIssuer = "https://auth.example.test"
	manager, err := jwtauth.NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	token, err := manager.Issue(context.Background(), cookbookAccount{ID: "svc-1", Role: "worker"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://auth.example.test/jobs", nil)
	req.Header.Set("Authorization", "Bearer "+token.Raw())
	raw, err := (jwtauth.AuthHeaders{}).Parse(req)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := manager.Decode(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if sub, ok := payload.Subject(); !ok || sub != "svc-1" {
		t.Fatalf("got sub %q (%t), want svc-1", sub, ok)
	}
}
