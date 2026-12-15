package laraveljwt

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	"go.laravel.com/auth"
	"go.laravel.com/hash"
	"go.laravel.com/web"
)

// CustomClaims is the optional equivalent of JWTSubject::getJWTCustomClaims.
type CustomClaims interface {
	JWTCustomClaims() map[string]any
}

// SubjectModel overrides the model name hashed into jwt-auth's prv claim.
// Return the same model name for all users of the type, including its zero value.
type SubjectModel interface {
	JWTSubjectModel() string
}

// Guard is a stateless, typed equivalent of PHP's JWTGuard and JWTAuth.
// The zero value uses the default Laravel model provider.
type Guard[U auth.Authenticatable] struct {
	users            auth.Users[U]
	username         string
	model            string
	ttl              jwtauth.IssueOption
	allowLegacyModel bool
}

// GuardOption configures a JWTGuard.
type GuardOption[U auth.Authenticatable] func(*Guard[U])

// NewGuard constructs a JWTGuard for the Laravel user type U.
func NewGuard[U auth.Authenticatable](opts ...GuardOption[U]) *Guard[U] {
	g := &Guard[U]{}
	for _, opt := range opts {
		if opt != nil {
			opt(g)
		}
	}
	return g
}

// WithUsers selects JWTGuard's user provider.
func WithUsers[U auth.Authenticatable](users auth.Users[U]) GuardOption[U] {
	return func(g *Guard[U]) { g.users = users }
}

// WithUsername selects the login column for JWTGuard's default model provider.
func WithUsername[U auth.Authenticatable](field string) GuardOption[U] {
	return func(g *Guard[U]) { g.username = field }
}

// WithSubjectModelName supplies the model used by JWT::checkSubjectModel.
func WithSubjectModelName[U auth.Authenticatable](name string) GuardOption[U] {
	return func(g *Guard[U]) { g.model = name }
}

// WithTTL sets the lifetime for issuance, like JWTGuard::setTTL. Nil omits the
// generated expiration claim if the application's required claims permit it.
func WithTTL[U auth.Authenticatable](ttl *time.Duration) GuardOption[U] {
	option := jwtauth.WithIssueTTL(ttl)
	return func(g *Guard[U]) { g.ttl = option }
}

// WithStrictSubjectLock controls whether JWT::checkSubjectModel requires a prv
// claim when jwt.lock_subject is enabled. Pass false to accept legacy tokens
// without prv. A supplied prv must still match.
func WithStrictSubjectLock[U auth.Authenticatable](strict bool) GuardOption[U] {
	return func(g *Guard[U]) { g.allowLegacyModel = !strict }
}

func (g *Guard[U]) provider() auth.Users[U] {
	if g.users != nil {
		return g.users
	}
	return auth.ModelUsers[U]{Username: cmp.Or(g.username, "email")}
}

func (g *Guard[U]) modelName() string {
	if g.model != "" {
		return g.model
	}
	if model, ok := any(new(U)).(SubjectModel); ok {
		if name := model.JWTSubjectModel(); name != "" {
			return name
		}
	}
	t := reflect.TypeFor[U]()
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.PkgPath() + "." + t.Name()
}

// Attempt validates credentials and issues a JWT, like JWTGuard::attempt.
func (g *Guard[U]) Attempt(r *web.Request, login, password string, opts ...jwtauth.IssueOption) (jwtauth.Token, error) {
	user, err := g.Validate(r, login, password)
	if err != nil {
		return jwtauth.Token{}, err
	}
	if user == nil {
		return jwtauth.Token{}, auth.ErrUnauthenticated
	}
	return g.Login(r, user, opts...)
}

// Validate returns the user whose credentials match, like JWTGuard::validate.
// A credential mismatch returns nil, nil.
func (g *Guard[U]) Validate(r *web.Request, login, password string) (*U, error) {
	if svc := serviceFrom(r); svc.manager == nil {
		return nil, svc.initErr
	}
	user, err := auth.Found(g.provider().FindForLogin(r, login))
	if err != nil {
		return nil, err
	}
	var hashed string
	if user != nil {
		hashed = (*user).AuthPassword()
	}
	if !hash.From(r).CheckLogin(password, hashed) {
		return nil, nil
	}
	return user, nil
}

type subject struct {
	id, model string
	claims    map[string]any
}

func (s subject) JWTIdentifier() string           { return s.id }
func (s subject) JWTSubjectModel() string         { return s.model }
func (s subject) JWTCustomClaims() map[string]any { return s.claims }

// Login issues a token for the given user, like JWTGuard::login.
func (g *Guard[U]) Login(r *web.Request, user *U, opts ...jwtauth.IssueOption) (jwtauth.Token, error) {
	return g.FromUser(r, user, opts...)
}

// FromUser issues a token for the given user, like JWT::fromUser. HTTP
// requests supply the fallback issuer, otherwise the application URL is used.
func (g *Guard[U]) FromUser(ctx context.Context, user *U, opts ...jwtauth.IssueOption) (jwtauth.Token, error) {
	svc := serviceFrom(ctx)
	if svc.manager == nil {
		return jwtauth.Token{}, svc.initErr
	}
	if user == nil || (*user).AuthIdentifier() == "" {
		return jwtauth.Token{}, jwtauth.ErrUserNotDefined
	}
	var defaults []jwtauth.IssueOption
	if r, ok := ctx.(*web.Request); ok && svc.config.Issuer == "" {
		defaults = append(defaults, jwtauth.WithIssuer(requestIssuer(r)))
	}
	if g.ttl != nil {
		defaults = append(defaults, g.ttl)
	}
	s := subject{id: (*user).AuthIdentifier(), model: g.modelName()}
	if custom, ok := any(user).(CustomClaims); ok {
		s.claims = custom.JWTCustomClaims()
	}
	return svc.manager.Issue(ctx, s, append(defaults, opts...)...)
}

// TokenByID looks up a user and issues a JWT, like JWTGuard::tokenById.
func (g *Guard[U]) TokenByID(ctx context.Context, id string, opts ...jwtauth.IssueOption) (jwtauth.Token, error) {
	user, err := g.OnceUsingID(ctx, id)
	if err != nil {
		return jwtauth.Token{}, err
	}
	return g.FromUser(ctx, user, opts...)
}

// Authenticate verifies the request's JWT and finds its user, like JWTAuth::authenticate.
func (g *Guard[U]) Authenticate(r *web.Request) (*U, *jwtauth.Payload, jwtauth.Token, error) {
	payload, token, err := g.decode(r)
	if err != nil {
		return nil, nil, jwtauth.Token{}, err
	}
	id, err := subjectID(payload)
	if err != nil {
		return nil, nil, jwtauth.Token{}, err
	}
	user, err := g.OnceUsingID(r, id)
	if err != nil {
		return nil, nil, jwtauth.Token{}, err
	}
	if user == nil {
		return nil, nil, jwtauth.Token{}, jwtauth.ErrUserNotDefined
	}
	return user, payload, token, nil
}

func (g *Guard[U]) decode(r *web.Request) (*jwtauth.Payload, jwtauth.Token, error) {
	svc := serviceFrom(r)
	token, err := parseToken(r, svc)
	if err != nil {
		return nil, jwtauth.Token{}, err
	}
	var opts []jwtauth.DecodeOption
	if svc.config.LockSubject {
		if !g.allowLegacyModel {
			opts = append(opts, jwtauth.WithRequiredSubjectModel(g.modelName()))
		} else {
			opts = append(opts, jwtauth.WithSubjectModel(g.modelName()))
		}
	}
	payload, err := svc.manager.Decode(r, token.Raw(), opts...)
	return payload, token, err
}

// User returns the authenticated user or nil for a guest, like JWTGuard::user.
// Provider and blacklist failures are returned to the caller.
func (g *Guard[U]) User(r *web.Request) (*U, error) {
	user, _, _, err := g.Authenticate(r)
	switch {
	case errors.Is(err, jwtauth.ErrTokenAbsent), errors.Is(err, jwtauth.ErrTokenInvalid),
		errors.Is(err, jwtauth.ErrTokenExpired), errors.Is(err, jwtauth.ErrTokenBlacklisted),
		errors.Is(err, jwtauth.ErrUserNotDefined):
		return nil, nil
	default:
		return user, err
	}
}

// UserOrFail returns [jwtauth.ErrUserNotDefined] for guests, like JWTGuard::userOrFail.
func (g *Guard[U]) UserOrFail(r *web.Request) (*U, error) {
	user, err := g.User(r)
	if err == nil && user == nil {
		err = jwtauth.ErrUserNotDefined
	}
	return user, err
}

// ID returns the verified subject without loading the user, like JWTGuard::getUserId.
func (g *Guard[U]) ID(r *web.Request) (string, error) {
	payload, err := g.Payload(r)
	if err != nil {
		return "", err
	}
	return subjectID(payload)
}

func subjectID(payload *jwtauth.Payload) (string, error) {
	id, ok := payload.Subject()
	if !ok || id == "" {
		return "", jwtauth.ErrInvalidClaim
	}
	return id, nil
}

// Check reports whether the request authenticates a user, like JWTGuard::check.
func (g *Guard[U]) Check(r *web.Request) bool {
	_, _, _, err := g.Authenticate(r)
	return err == nil
}

// Payload returns the verified request payload, like JWTGuard::payload.
func (g *Guard[U]) Payload(r *web.Request) (*jwtauth.Payload, error) {
	payload, _, err := g.decode(r)
	return payload, err
}

// ParseToken extracts and checks the structure of the JWT, like JWT::parseToken.
func (g *Guard[U]) ParseToken(r *web.Request) (jwtauth.Token, error) {
	return parseToken(r, serviceFrom(r))
}

func parseToken(r *web.Request, svc *service) (jwtauth.Token, error) {
	if svc.manager == nil {
		return jwtauth.Token{}, svc.initErr
	}
	raw, err := svc.parser.Parse(r)
	if err != nil {
		return jwtauth.Token{}, err
	}
	return jwtauth.ParseTokenWithLimit(raw, svc.config.MaxTokenBytes)
}

// Refresh rotates the request's token, like JWTGuard::refresh.
func (g *Guard[U]) Refresh(r *web.Request, opts ...jwtauth.RefreshOption) (jwtauth.Token, error) {
	svc := serviceFrom(r)
	token, err := parseToken(r, svc)
	if err != nil {
		return jwtauth.Token{}, err
	}
	return g.refreshToken(r, svc, token, opts...)
}

func (g *Guard[U]) refreshToken(r *web.Request, svc *service, token jwtauth.Token, opts ...jwtauth.RefreshOption) (jwtauth.Token, error) {
	if svc.config.LockSubject {
		opts = slices.Clip(opts)
		if g.allowLegacyModel {
			opts = append(opts, jwtauth.WithRefreshSubjectModel(g.modelName()))
		} else {
			opts = append(opts, jwtauth.WithRequiredRefreshSubjectModel(g.modelName()))
		}
	}
	return refresh(r, svc, token, opts...)
}

func refresh(r *web.Request, svc *service, token jwtauth.Token, opts ...jwtauth.RefreshOption) (jwtauth.Token, error) {
	if svc.config.Issuer == "" && len(svc.config.AllowedIssuers) == 0 {
		issuer := requestIssuer(r, token.Raw())
		opts = append([]jwtauth.RefreshOption{jwtauth.WithRefreshIssuer(issuer)}, opts...)
	}
	return svc.manager.Refresh(r, token.Raw(), opts...)
}

func requestIssuer(r *web.Request, tokens ...string) string {
	// Redact JWTs embedded in URL credentials before issuing a new JWT.
	// Inspect decoded components so percent encoding cannot hide a token.
	scrub := func(value string) string {
		for _, raw := range tokens {
			value = strings.ReplaceAll(value, raw, "[redacted]")
		}
		if looksLikeJWT(value) {
			return "[redacted]"
		}
		return value
	}
	parts := strings.Split(r.URL.EscapedPath(), "/")
	for i, part := range parts {
		if decoded, err := url.PathUnescape(part); err == nil {
			if safe := scrub(decoded); safe != decoded {
				parts[i] = url.PathEscape(safe)
			}
		}
	}
	return r.Root() + strings.Join(parts, "/")
}

func isBase64URL(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func looksLikeJWT(value string) bool {
	// A Go URL can contain ordinary dotted names. Check compact 3-part
	// base64url structure and a bounded header prefix, independent of total
	// token length so tokens above the default size limit are still scrubbed.
	header, rest, ok := strings.Cut(value, ".")
	if !ok {
		return false
	}
	payload, sig, ok := strings.Cut(rest, ".")
	if !ok || !isBase64URL(header) || !isBase64URL(payload) || !isBase64URL(sig) {
		return false
	}
	prefix := header
	if len(prefix) > 4096 {
		prefix = prefix[:4096]
	}
	decoded, err := base64.RawURLEncoding.DecodeString(prefix)
	return err == nil && bytes.HasPrefix(bytes.TrimSpace(decoded), []byte("{"))
}

// Invalidate revokes the request's token, like JWTGuard::invalidate.
func (g *Guard[U]) Invalidate(r *web.Request, forceForever bool) error {
	svc := serviceFrom(r)
	token, err := parseToken(r, svc)
	if err != nil {
		return err
	}
	if svc.config.LockSubject {
		if g.allowLegacyModel {
			return svc.manager.Invalidate(r, token.Raw(), forceForever, jwtauth.WithInvalidateSubjectModel(g.modelName()))
		}
		return svc.manager.Invalidate(r, token.Raw(), forceForever, jwtauth.WithRequiredInvalidateSubjectModel(g.modelName()))
	}
	return svc.manager.Invalidate(r, token.Raw(), forceForever)
}

// Logout invalidates the request's token, like JWTGuard::logout. A missing
// token is already logged out. Failures to revoke a supplied token are returned.
func (g *Guard[U]) Logout(r *web.Request, forceForever bool) error {
	err := g.Invalidate(r, forceForever)
	if errors.Is(err, jwtauth.ErrTokenAbsent) {
		return nil
	}
	return err
}

// Once checks credentials for this request, like JWTGuard::once, and returns
// the matching user without issuing a JWT or creating a session.
func (g *Guard[U]) Once(r *web.Request, login, password string) (*U, error) {
	return g.Validate(r, login, password)
}

// OnceUsingID loads a user without issuing a JWT, like JWTGuard::onceUsingId.
func (g *Guard[U]) OnceUsingID(ctx context.Context, id string) (*U, error) {
	if svc := serviceFrom(ctx); svc.manager == nil {
		return nil, svc.initErr
	}
	return auth.Found(g.provider().Find(ctx, id))
}

// ByID is an alias for [Guard.OnceUsingID], like JWTGuard::byId.
func (g *Guard[U]) ByID(ctx context.Context, id string) (*U, error) {
	return g.OnceUsingID(ctx, id)
}

// Via installs this JWTGuard as a custom Laravel for Go request guard.
func (g *Guard[U]) Via() web.Middleware {
	return Authenticate[U]{Guard: g}
}
