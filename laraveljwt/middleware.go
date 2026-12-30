package laraveljwt

import (
	"context"
	"errors"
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
	r, _, err := authenticate(r, m.Guard)
	switch {
	case err == nil:
		return next(r)
	case errors.Is(err, jwtauth.ErrStorage), errors.Is(err, jwtauth.ErrInvalidConfig):
		return web.Fail(err)
	case errors.Is(err, jwtauth.ErrTokenAbsent), errors.Is(err, jwtauth.ErrTokenInvalid),
		errors.Is(err, jwtauth.ErrTokenExpired), errors.Is(err, jwtauth.ErrTokenBlacklisted),
		errors.Is(err, jwtauth.ErrUserNotDefined):
		ctx := auth.WithUser[U](r.Context(), nil)
		ctx = context.WithValue(ctx, credentialsKey{}, credentials{})
		return next(r.WithContext(ctx))
	default:
		return web.Fail(err)
	}
}

// RefreshToken implements PHP's jwt.refresh middleware.
type RefreshToken struct {
	// ForceForever revokes the old token immediately and permanently.
	ForceForever bool
	// ResetClaims removes claims that aren't persistent across refresh.
	ResetClaims bool
}

// Handle rotates the request token and sends the replacement in the response's
// Authorization header, like PHP's RefreshToken::handle. Rotation runs only for
// buffered 2xx responses without a Cause (skipping deferred file, download,
// stream, and wrapped http.Handler responses whose final status is decided
// during write). Custom error renderers on renewed routes should return a
// non-2xx status to suppress rotation.
func (m RefreshToken) Handle(r *web.Request, next web.Next) *web.Response {
	svc := serviceFrom(r)
	token, err := parseToken(r, svc)
	if err != nil {
		return web.Fail(unauthorized())
	}
	if err := svc.manager.VerifyRefreshable(r, token.Raw()); err != nil {
		return web.Fail(unauthorized())
	}
	response := next(r)
	if !canRenew(response) {
		return response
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
	return sendToken(response, replacement)
}

// AuthenticateAndRenew implements PHP's jwt.renew middleware.
type AuthenticateAndRenew[U auth.Authenticatable] struct {
	// Guard selects the user provider and subject lock configuration.
	Guard *Guard[U]
}

// Handle authenticates the user, checks renewal eligibility, runs the handler, and rotates the JWT, like
// PHP's AuthenticateAndRenew::handle. Rotation runs only for buffered 2xx
// responses without a Cause (skipping deferred file, download, stream, and
// wrapped http.Handler responses). A refresh failure returns 401 after the
// handler has run.
func (m AuthenticateAndRenew[U]) Handle(r *web.Request, next web.Next) *web.Response {
	r, token, err := authenticate(r, m.Guard)
	if err != nil {
		return web.Fail(unauthorized())
	}
	svc := serviceFrom(r)
	if err := svc.manager.VerifyRefreshable(r, token.Raw()); err != nil {
		return web.Fail(unauthorized())
	}
	response := next(r)
	if !canRenew(response) {
		return response
	}

	guard := m.Guard
	if guard == nil {
		guard = NewGuard[U]()
	}
	replacement, err := guard.refreshToken(r, svc, token)
	if err != nil {
		return web.Fail(unauthorized())
	}
	return sendToken(response, replacement)
}

func canRenew(response *web.Response) bool {
	if response == nil || response.Cause() != nil {
		return false
	}
	status := response.Status
	if status == 0 {
		status = http.StatusOK
	}
	if status < 200 || status >= 300 {
		return false
	}
	// Buffered responses set Body != nil (even when empty, such as web.Text(""))
	// or use 204 No Content. Deferred file, download, stream, and wrapped
	// http.Handler responses leave Body nil and settle their status and headers
	// during write (for example 304 or 416, where http.ServeContent clears
	// Cache-Control). Do not rotate tokens for them.
	return response.Body != nil || status == http.StatusNoContent
}

func sendToken(response *web.Response, token jwtauth.Token) *web.Response {
	if response.Header == nil {
		response.Header = make(http.Header)
	}
	return response.WithHeader("Cache-Control", "no-store").WithHeader("Authorization", "Bearer "+token.Raw())
}
