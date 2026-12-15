package laraveljwt_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	ct "github.com/bowerbird-si/laravel-go-jwt-auth/internal/conformtest"
	jwt "github.com/bowerbird-si/laravel-go-jwt-auth/laraveljwt"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

const conformanceData = "../testdata"

func TestAdapterConformanceConfigDefaults(t *testing.T) {
	cfg := jwt.DefaultConfig()
	nullable := func(value string) any {
		if value == "" {
			return nil
		}
		return value
	}
	defaults := ct.Fields{
		"secret": nullable(string(cfg.Secret.Bytes())),
		"keys": ct.Fields{"public": nullable(cfg.PublicKey), "private": nullable(cfg.PrivateKey),
			"passphrase": nullable(string(cfg.Passphrase.Bytes()))},
		"ttl": *cfg.TTL / time.Minute, "refresh_ttl": *cfg.RefreshTTL / time.Minute,
		"refresh_iat": cfg.RefreshIAT, "algo": cfg.Algorithm, "required_claims": cfg.RequiredClaims,
		"persistent_claims": cfg.PersistentClaims, "lock_subject": cfg.LockSubject,
		"leeway": cfg.Leeway / time.Second, "blacklist_enabled": cfg.BlacklistEnabled,
		"blacklist_grace_period": cfg.BlacklistGracePeriod / time.Second,
		"decrypt_cookies":        cfg.DecryptCookies, "cookie_key_name": cfg.CookieKeyName,
	}
	ct.Run(t, conformanceData, "config-defaults.json", func(t *testing.T, tc ct.Case, _ time.Time, _ ct.Fields) {
		key := tc.In.Text("key")
		tc.Want.Match(t, ct.Fields{"key": key})
		switch key {
		case "show_black_list_exception", "providers":
			// A registered package installs typed defaults and always checks revocations.
			app := laraveltest.New(t, baseOptions(t, jwt.New(func(c *jwt.Config) {
				c.Secret = jwtauth.NewSecret([]byte(secret(t)))
			})))
			ctx := app.Context()
			manager := jwt.From(ctx)
			if key == "providers" {
				_, usesCache := jwt.ConfigFrom(ctx).Storage.(*jwt.CacheStorage)
				ct.Equal(t, "uses Laravel cache", usesCache, true)
				ct.Equal(t, "initialized typed signing key", manager.Keys() != nil, true)
				return
			}
			token, err := jwt.NewGuard[account]().FromUser(ctx, &account{})
			ct.OK(t, err)
			ct.OK(t, manager.Invalidate(ctx, token.Raw(), false))
			_, err = manager.Decode(ctx, token.Raw())
			ct.ErrorIs(t, err, jwtauth.ErrTokenBlacklisted)
			tc.Want.Match(t, ct.Fields{"default": true})
		default:
			value, ok := defaults[key]
			if !ok {
				t.Fatalf("unhandled config key %q", key)
			}
			tc.Want.Match(t, ct.Fields{"default": value})
		}
	})
}

func TestAdapterConformanceHTTPParsers(t *testing.T) {
	ct.Run(t, conformanceData, "http-parsers.json", func(t *testing.T, tc ct.Case, _ time.Time, _ ct.Fields) {
		in, want := tc.In, tc.Want
		r := web.NewRequest(in.Request())
		key := in.Text("key")
		var parser jwt.RequestParser
		switch tc.Kind {
		case "auth_headers":
			parser = jwt.AuthHeaders{Header: in.Text("header_name"), Prefix: in.Text("prefix")}
		case "query_string":
			parser = jwt.QueryString{Key: key}
		case "input_source":
			parser = jwt.InputSource{Key: key}
		case "route_params":
			parser = jwt.RouteParams{Key: key}
		case "cookies":
			parser = jwt.Cookies{Key: key, Decrypt: in.Bool("decrypt")}
		case "chain":
			chain := jwt.NewParser(jwt.DefaultParsers(jwt.DefaultConfig())...)
			want.Match(t, ct.Fields{"has_token": chain.HasToken(r)})
			parser = chain
		default:
			t.Fatalf("unhandled HTTP parser case %q", tc.Kind)
		}
		raw, err := parser.Parse(r)
		if want["parsed"] == nil {
			ct.ErrorIs(t, err, jwtauth.ErrTokenAbsent)
			ct.Equal(t, "absent token is empty", raw == "", true)
		} else {
			ct.OK(t, err)
			want.Match(t, ct.Fields{"parsed": raw})
		}
	})
}

func TestAdapterConformanceGuardAndMiddleware(t *testing.T) {
	ct.Run(t, conformanceData, "guard-and-middleware.json", func(t *testing.T, tc ct.Case, now time.Time, _ ct.Fields) {
		const login, password = "reader", "synthetic-secret-pw"
		store := &accountStore{}
		guard := jwt.NewGuard(jwt.WithUsers[account](store))
		opts := baseOptions(t, jwt.New(func(c *jwt.Config) {
			c.Secret = jwtauth.NewSecret([]byte(secret(t)))
			c.Clock = func() time.Time { return now }
			c.Storage = jwtauth.NewMemoryStorage(c.Clock)
		}))
		opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			user := func(r *web.Request) *web.Response { return web.Text(auth.ID(r)) }
			route.Get("/authenticate", user).Middleware(jwt.Authenticate[account]{Guard: guard})
			route.Get("/check", user).Middleware(jwt.Check[account]{Guard: guard})
			route.Get("/refresh", user).Middleware(jwt.RefreshToken{})
			route.Get("/renew", user).Middleware(jwt.AuthenticateAndRenew[account]{Guard: guard})
		}
		app := laraveltest.New(t, opts)
		ctx := app.Context()
		digest, err := hash.Make(ctx, password)
		ct.OK(t, err)
		store.user = &account{password: digest}
		request := func(token, path string) *web.Request {
			raw := httptest.NewRequest(http.MethodGet, "https://api.example.test/"+path, nil)
			if token != "" {
				raw.Header.Set("Authorization", "Bearer "+token)
			}
			return web.NewRequest(raw).WithContext(ctx)
		}
		guest := request("", "login")
		issue := func() jwtauth.Token {
			t.Helper()
			token, err := guard.Login(guest, store.user, jwtauth.WithIssueClaims(map[string]any{"role": "member"}))
			ct.OK(t, err)
			return token
		}
		userID := func(user *account, err error) any {
			t.Helper()
			ct.OK(t, err)
			if user == nil {
				return nil
			}
			return user.AuthIdentifier()
		}
		want := tc.Want
		switch tc.Kind {
		case "guard_attempt_and_user":
			token, err := guard.Attempt(guest, login, password, jwtauth.WithIssueClaims(map[string]any{"role": "member"}))
			ct.OK(t, err)
			// Laravel Go's guard is stateless. Carry the returned credential to
			// the ID lookup and use a fresh guard for the bearer request.
			id, err := guard.ID(request(token.Raw(), "login"))
			ct.OK(t, err)
			fresh := jwt.NewGuard(jwt.WithUsers[account](store))
			bearer := request(token.Raw(), "me")
			payload, err := fresh.Payload(bearer)
			ct.OK(t, err)
			role, _ := payload.GetString("role")
			want.Match(t, ct.Fields{"attempt_returned_token": token.Raw() != "", "logged_in_user_id": id,
				"bearer_user_id": userID(fresh.User(bearer)), "bearer_claim_role": role})
		case "guard_attempt_wrong_credentials":
			token, err := guard.Attempt(guest, login, "wrong-pw")
			ct.ErrorIs(t, err, auth.ErrUnauthenticated)
			want.Match(t, ct.Fields{"attempt_result": token.Raw() != "", "user_is_null": userID(guard.User(guest)) == nil})
		case "guard_validate_and_once":
			valid, err := guard.Validate(guest, login, password)
			ct.OK(t, err)
			invalid, err := guard.Validate(guest, login, "bad")
			ct.OK(t, err)
			afterValidate := userID(guard.User(guest))
			once, err := guard.Once(guest, login, password)
			// Go returns the one-request user directly.
			want.Match(t, ct.Fields{"validate_valid": valid != nil, "validate_invalid": invalid != nil,
				"user_after_validate_is_null": afterValidate == nil, "once_valid": once != nil,
				"user_after_once": userID(once, err)})
		case "guard_login_logout_invalidate":
			token := issue()
			bearer := request(token.Raw(), "logout")
			ct.Equal(t, "user before logout", userID(guard.User(bearer)), "42")
			ct.OK(t, guard.Logout(bearer, false))
			want.Match(t, ct.Fields{"user_after_logout_is_null": userID(guard.User(bearer)) == nil,
				"user_with_logged_out_token_is_null": userID(guard.User(request(token.Raw(), "me"))) == nil})
		case "guard_token_by_id_and_by_id":
			token, err := guard.TokenByID(ctx, "42")
			ct.OK(t, err)
			missing, err := guard.TokenByID(ctx, "missing")
			ct.ErrorIs(t, err, jwtauth.ErrUserNotDefined)
			id := userID(guard.ByID(ctx, "42"))
			ct.Equal(t, "issued token authenticates", userID(guard.User(request(token.Raw(), "me"))), id)
			want.Match(t, ct.Fields{"token_by_id_found": token.Raw() != "", "token_by_id_missing_is_null": missing.Raw() == "",
				"by_id_found": id != nil, "by_id_user": id})
		case "guard_subject_lock_mismatch":
			token := issue()
			other := jwt.NewGuard(jwt.WithUsers[account](store), jwt.WithSubjectModelName[account](`App\Models\Admin`))
			bearer := request(token.Raw(), "admin")
			_, err := other.Payload(bearer)
			ct.ErrorIs(t, err, jwtauth.ErrSubjectMismatch)
			want.Match(t, ct.Fields{"user_is_null_on_prv_mismatch": userID(other.User(bearer)) == nil})
		case "guard_user_or_fail_guest":
			user, err := guard.UserOrFail(guest)
			ct.ErrorIs(t, err, jwtauth.ErrUserNotDefined)
			ct.Equal(t, "guest user is absent", user == nil, true)
			want.Match(t, ct.Fields{"exception_class": "UserNotDefinedException"})
		case "middleware_authenticate", "middleware_check", "middleware_refresh", "middleware_renew":
			token := issue()
			now = now.Add(10 * time.Second)
			authed := app.WithHeader("Authorization", "Bearer "+token.Raw())
			switch tc.Kind {
			case "middleware_authenticate":
				valid := authed.Get("/authenticate")
				missing := app.Get("/authenticate")
				ct.Equal(t, "authenticated endpoint user", valid.Body, "42")
				want.Match(t, ct.Fields{"valid_status": valid.Status, "missing_status": missing.Status,
					"missing_www_authenticate": missing.Header.Get("WWW-Authenticate")})
			case "middleware_check":
				without := app.Get("/check")
				with := authed.Get("/check")
				ct.Equal(t, "guest endpoint user", without.Body, "")
				want.Match(t, ct.Fields{"guest_status": without.Status, "auth_status": with.Status,
					"authenticated_user_id": with.Body})
			case "middleware_refresh", "middleware_renew":
				path := "/refresh"
				if tc.Kind == "middleware_renew" {
					path = "/renew"
				}
				resp := authed.Get(path)
				replacement, ok := strings.CutPrefix(resp.Header.Get("Authorization"), "Bearer ")
				want.Match(t, ct.Fields{"status": resp.Status, "has_bearer_header": ok,
					"token_rotated": replacement != "" && replacement != token.Raw()})
				if tc.Kind == "middleware_renew" {
					want.Match(t, ct.Fields{"authenticated_user_id": resp.Body})
				}
				ct.Equal(t, "user with refreshed token", userID(guard.User(request(replacement, "me"))), "42")
				ct.Equal(t, "user with superseded token", userID(guard.User(request(token.Raw(), "me"))) == nil, true)
			}
		default:
			t.Fatalf("unhandled guard or middleware case %q", tc.Kind)
		}
	})
}
