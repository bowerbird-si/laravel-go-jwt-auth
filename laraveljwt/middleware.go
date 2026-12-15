package laraveljwt

import (
	"context"
	"net/http"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	"go.laravel.com/auth"
	"go.laravel.com/web"
)

func unauthorized() *web.Error {
	return &web.Error{
		Status: http.StatusUnauthorized, Message: "Unauthenticated.",
		Header: http.Header{"Www-Authenticate": {"jwt-auth"}},
	}
}

func authenticate[U auth.Authenticatable](r *web.Request, guard *Guard[U]) (*web.Request, jwtauth.Token, error) {
	if guard == nil {
		guard = NewGuard[U]()
	}
	user, payload, token, err := guard.Authenticate(r)
	if err != nil {
		return r, jwtauth.Token{}, err
	}
	ctx := auth.WithUser(r.Context(), user)
	ctx = context.WithValue(ctx, credentialsKey{}, credentials{payload: payload, token: token})
	return r.WithContext(ctx), token, nil
}

// Authenticate implements PHP's jwt.auth middleware.
type Authenticate[U auth.Authenticatable] struct {
	// Guard selects the user provider and subject lock configuration.
	Guard *Guard[U]
}

// Handle authenticates the request or returns 401, like PHP's Authenticate::handle.
func (m Authenticate[U]) Handle(r *web.Request, next web.Next) *web.Response {
	r, _, err := authenticate(r, m.Guard)
	if err != nil {
		return web.Fail(unauthorized())
	}
	return next(r)
}

// Check implements PHP's jwt.check optional authentication middleware.
type Check[U auth.Authenticatable] struct {
	// Guard selects the user provider and subject lock configuration.
	Guard *Guard[U]
}

// Handle attaches a JWT user when authentication succeeds, like PHP's Check::handle.
// Guests continue through the handler.
func (m Check[U]) Handle(r *web.Request, next web.Next) *web.Response {
	r, _, _ = authenticate(r, m.Guard)
	return next(r)
}

// RefreshToken implements PHP's jwt.refresh middleware.
type RefreshToken struct {
	// ForceForever revokes the old token immediately and permanently.
	ForceForever bool
	// ResetClaims removes claims that aren't persistent across refresh.
	ResetClaims bool
}

// Handle rotates the request token and sends the replacement in the response's
// Authorization header, like PHP's RefreshToken::handle.
func (m RefreshToken) Handle(r *web.Request, next web.Next) *web.Response {
	svc := serviceFrom(r)
	token, err := parseToken(r, svc)
	if err != nil {
		return web.Fail(unauthorized())
	}
	var opts []jwtauth.RefreshOption
	if m.ForceForever {
		opts = append(opts, jwtauth.WithForceForever())
	}
	if m.ResetClaims {
		opts = append(opts, jwtauth.WithResetClaims())
	}
	replacement, err := refresh(r, svc, token, opts...)
	if err != nil {
		return web.Fail(unauthorized())
	}
	return sendToken(next(r), replacement)
}

// AuthenticateAndRenew implements PHP's jwt.renew middleware.
type AuthenticateAndRenew[U auth.Authenticatable] struct {
	// Guard selects the user provider and subject lock configuration.
	Guard *Guard[U]
}

// Handle authenticates the user, runs the handler, and rotates the JWT, like
// PHP's AuthenticateAndRenew::handle. A refresh failure returns 401 after the
// handler has run.
func (m AuthenticateAndRenew[U]) Handle(r *web.Request, next web.Next) *web.Response {
	r, token, err := authenticate(r, m.Guard)
	if err != nil {
		return web.Fail(unauthorized())
	}
	response := next(r)
	replacement, err := refresh(r, serviceFrom(r), token)
	if err != nil {
		return web.Fail(unauthorized())
	}
	return sendToken(response, replacement)
}

func sendToken(response *web.Response, token jwtauth.Token) *web.Response {
	if response == nil {
		return nil
	}
	if response.Header == nil {
		response.Header = make(http.Header)
	}
	if response.Header.Get("Cache-Control") == "" {
		response.WithHeader("Cache-Control", "no-store")
	}
	return response.WithHeader("Authorization", "Bearer "+token.Raw())
}
