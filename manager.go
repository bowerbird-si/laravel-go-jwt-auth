package jwtauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"time"
)

// Manager is the stateless, concurrency-safe equivalent of jwt-auth's Manager.
// Supply concurrency-safe Clock, JTI and Storage implementations when overriding defaults.
type Manager struct {
	config    Config
	blacklist *Blacklist
}

// NewManager constructs a jwt-auth Manager with a pinned JWT provider and optional blacklist.
func NewManager(cfg Config) (*Manager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg = cfg.clone()
	if cfg.Algorithm == "" {
		cfg.Algorithm = HS256
	}
	if cfg.RequiredClaims == nil {
		cfg.RequiredClaims = requiredClaims()
	}
	if cfg.Clock == nil {
		cfg.Clock = utcNow
	}
	if cfg.JTI == nil {
		cfg.JTI = newJTI
	}
	if cfg.MaxTokenBytes == 0 {
		cfg.MaxTokenBytes = DefaultMaxTokenBytes
	}
	manager := &Manager{config: cfg}
	if cfg.BlacklistEnabled {
		manager.blacklist = NewBlacklist(cfg.Storage,
			WithBlacklistClock(cfg.Clock), WithGracePeriod(cfg.BlacklistGracePeriod), WithBlacklistRefreshTTL(cfg.RefreshTTL))
		manager.blacklist.leeway = cfg.Leeway
		manager.config.Storage = manager.blacklist.storage
	}
	return manager, nil
}

// Config returns an independent snapshot of the manager's configuration.
func (m *Manager) Config() Config { return m.config.clone() }

// Blacklist returns Manager::getBlacklist, or nil if revocation is disabled.
func (m *Manager) Blacklist() *Blacklist { return m.blacklist }

// Keys returns the immutable keys installed in Manager::getJWTProvider.
func (m *Manager) Keys() *KeySet { return m.config.Keys }

// String returns a redacted manager summary.
func (Manager) String() string { return "jwtauth.Manager{[REDACTED]}" }

// GoString returns a redacted Go representation.
func (m Manager) GoString() string { return m.String() }

// LogValue returns a redacted manager summary.
func (m Manager) LogValue() slog.Value { return slog.StringValue(m.String()) }

// Format writes a redacted representation for fmt.
func (v Manager) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.String()) }

// MarshalText encodes the redaction marker.
func (Manager) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON encodes the redaction marker as a JSON string.
func (Manager) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

type issueConfig struct {
	claims map[string]any
	issuer string
	ttl    *time.Duration
}

// IssueOption supplies per-call settings to JWT::fromSubject.
type IssueOption func(*issueConfig)

// WithIssueClaims sets inline JWT::claims, which override the subject's custom claims.
func WithIssueClaims(claims map[string]any) IssueOption {
	return func(c *issueConfig) { maps.Copy(c.claims, claims) }
}

// WithIssuer sets the issuer used for this call to JWT::fromSubject.
func WithIssuer(issuer string) IssueOption { return func(c *issueConfig) { c.issuer = issuer } }

// WithIssueTTL sets the lifetime for this call to JWT::fromSubject.
// A nil duration omits the generated exp claim.
func WithIssueTTL(ttl *time.Duration) IssueOption {
	copied := copyDuration(ttl)
	return func(c *issueConfig) { c.ttl = copied }
}

// Issue creates a token for the subject, like JWT::fromSubject.
// For subject locking, ModelSubject supplies the model name. Other subjects
// use the concrete Go type's package path and name.
func (m *Manager) Issue(ctx context.Context, subject Subject, opts ...IssueOption) (Token, error) {
	if err := ctx.Err(); err != nil {
		return Token{}, err
	}
	if isNil(subject) {
		return Token{}, ErrUserNotDefined
	}
	c := issueConfig{claims: make(map[string]any), issuer: m.config.DefaultIssuer, ttl: m.config.TTL}
	for _, opt := range opts {
		if opt != nil {
			opt(&c)
		}
	}
	if c.ttl != nil && *c.ttl < 0 {
		return Token{}, ErrInvalidConfig
	}
	now := m.config.Clock()
	claims, err := m.defaultClaims(now, c.issuer, c.ttl)
	if err != nil {
		return Token{}, err
	}
	claims["sub"] = subject.JWTIdentifier()
	if m.config.LockSubject {
		claims["prv"] = SubjectModelHash(subjectModel(subject))
	}
	custom := subject.JWTCustomClaims()
	for _, key := range []string{"sub", "prv", "jti", "iss", "iat", "nbf", "exp"} {
		_, fromSubject := custom[key]
		_, inline := c.claims[key]
		if fromSubject || inline {
			return Token{}, failure(ErrInvalidClaim, "issue token", "reserved custom claim")
		}
	}
	maps.Copy(claims, custom)
	maps.Copy(claims, c.claims)
	return m.validateAndEncode(claims, now, subjectPolicy{})
}

func subjectModel(subject Subject) string {
	if subject, ok := subject.(ModelSubject); ok {
		return subject.JWTSubjectModel()
	}
	t := reflect.TypeOf(subject)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.PkgPath() == "" {
		return t.String()
	}
	return t.PkgPath() + "." + t.Name()
}

func (m *Manager) defaultClaims(now time.Time, issuer string, ttl *time.Duration) (map[string]any, error) {
	id, err := m.config.JTI()
	if err != nil || id == "" {
		return nil, failure(ErrInvalidConfig, "build claims", "unable to generate JWT ID")
	}
	claims := map[string]any{"iss": issuer, "iat": now.Unix(), "nbf": now.Unix(), "jti": id}
	if ttl != nil {
		claims["exp"] = now.Add(*ttl).Unix()
	}
	return claims, nil
}

func (m *Manager) validateAndEncode(claims map[string]any, now time.Time, policy subjectPolicy) (Token, error) {
	payload, err := ValidatePayload(claims, Header{}, validatorConfig(m.config), now, false)
	if err != nil {
		return Token{}, err
	}
	if err := policy.check(payload); err != nil {
		return Token{}, err
	}
	return m.Encode(payload.claims)
}

// Encode signs the supplied claims, as Manager::encode does for a PHP Payload.
func (m *Manager) Encode(claims map[string]any) (Token, error) {
	token, err := SignClaims(m.config.Keys, claims)
	if err != nil {
		return Token{}, err
	}
	if err := ValidateTokenStructure(token.raw, m.config.MaxTokenBytes); err != nil {
		return Token{}, err
	}
	return token, nil
}

type decodeConfig struct {
	skipBlacklist bool
	subjectPolicy
}

type subjectPolicy struct {
	model    *string
	required bool
}

func (p subjectPolicy) check(payload *Payload) error {
	if p.model != nil && (p.required || payload.Has("prv")) && !payload.RequireSubjectModel(*p.model) {
		return ErrSubjectMismatch
	}
	return nil
}

// DecodeOption configures a call to Manager::decode.
type DecodeOption func(*decodeConfig)

// WithSkipBlacklist disables the blacklist check for one call to Manager::decode.
func WithSkipBlacklist() DecodeOption { return func(c *decodeConfig) { c.skipBlacklist = true } }

// WithSubjectModel checks a model using JWT::checkSubjectModel semantics.
func WithSubjectModel(model string) DecodeOption {
	return func(c *decodeConfig) { c.subjectPolicy = subjectPolicy{model: &model} }
}

// WithRequiredSubjectModel requires a matching prv claim when decoding.
func WithRequiredSubjectModel(model string) DecodeOption {
	return func(c *decodeConfig) { c.subjectPolicy = subjectPolicy{model: &model, required: true} }
}

// Decode verifies and validates a token, like Manager::decode.
func (m *Manager) Decode(ctx context.Context, rawToken string, opts ...DecodeOption) (*Payload, error) {
	var c decodeConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&c)
		}
	}
	now := m.config.Clock()
	payload, err := m.decode(ctx, rawToken, now, false)
	if err != nil {
		return nil, err
	}
	if err := c.subjectPolicy.check(payload); err != nil {
		return nil, err
	}
	if !c.skipBlacklist && m.blacklist != nil {
		if err := m.checkBlacklist(ctx, payload, now); err != nil {
			return nil, err
		}
	}
	return payload, nil
}

func (m *Manager) decode(ctx context.Context, raw string, now time.Time, refresh bool) (*Payload, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, ErrTokenAbsent
	}
	header, claims, err := VerifyAndDecode(m.config.Keys, raw, m.config.MaxTokenBytes)
	if err != nil {
		return nil, err
	}
	return ValidatePayload(claims, header, validatorConfig(m.config), now, refresh)
}

func (m *Manager) checkBlacklist(ctx context.Context, payload *Payload, now time.Time) error {
	blocked, err := m.blacklist.has(ctx, payload, now)
	if err != nil {
		return err
	}
	if blocked {
		return ErrTokenBlacklisted
	}
	return nil
}

// Check reports the payload and whether JWT::check would succeed.
func (m *Manager) Check(ctx context.Context, rawToken string) (*Payload, bool) {
	payload, err := m.Decode(ctx, rawToken)
	return payload, err == nil
}

type refreshConfig struct {
	claims       map[string]any
	forceForever bool
	resetClaims  bool
	issuer       *string
	subjectPolicy
}

// RefreshOption supplies per-call settings to Manager::refresh.
type RefreshOption func(*refreshConfig)

// WithRefreshClaims sets the inline claims used by Manager::refresh.
func WithRefreshClaims(claims map[string]any) RefreshOption {
	return func(c *refreshConfig) { maps.Copy(c.claims, claims) }
}

// WithForceForever permanently revokes the old token, like Manager::refresh's forceForever argument.
func WithForceForever() RefreshOption { return func(c *refreshConfig) { c.forceForever = true } }

// WithResetClaims drops non-persistent custom claims from the old token, like
// Manager::refresh's resetClaims argument.
func WithResetClaims() RefreshOption { return func(c *refreshConfig) { c.resetClaims = true } }

// WithRefreshIssuer sets the issuer claim on the refreshed token.
func WithRefreshIssuer(issuer string) RefreshOption {
	return func(c *refreshConfig) { c.issuer = &issuer }
}

// WithRefreshSubjectModel applies JWT::checkSubjectModel when rotating a token.
func WithRefreshSubjectModel(model string) RefreshOption {
	return func(c *refreshConfig) { c.subjectPolicy = subjectPolicy{model: &model} }
}

// WithRequiredRefreshSubjectModel requires a matching prv claim when rotating a token.
func WithRequiredRefreshSubjectModel(model string) RefreshOption {
	return func(c *refreshConfig) { c.subjectPolicy = subjectPolicy{model: &model, required: true} }
}

// VerifyRefreshable performs Manager::refresh's verification without consuming the token.
func (m *Manager) VerifyRefreshable(ctx context.Context, rawToken string) error {
	_, err := m.verifyRefreshable(ctx, rawToken, m.config.Clock(), subjectPolicy{})
	return err
}

func (m *Manager) verifyRefreshable(ctx context.Context, rawToken string, now time.Time, policy subjectPolicy) (*Payload, error) {
	payload, err := m.decode(ctx, rawToken, now, true)
	if err != nil {
		return nil, err
	}
	if err := policy.check(payload); err != nil {
		return nil, err
	}
	if m.blacklist != nil {
		if err := m.checkBlacklist(ctx, payload, now); err != nil {
			return nil, err
		}
	}
	return payload, nil
}

// Refresh replaces a token as Manager::refresh does. The blacklist atomically
// claims the old token before returning a replacement.
func (m *Manager) Refresh(ctx context.Context, rawToken string, opts ...RefreshOption) (Token, error) {
	c := refreshConfig{claims: make(map[string]any)}
	for _, opt := range opts {
		if opt != nil {
			opt(&c)
		}
	}
	now := m.config.Clock()
	payload, err := m.verifyRefreshable(ctx, rawToken, now, c.subjectPolicy)
	if err != nil {
		return Token{}, err
	}
	issuer := m.config.DefaultIssuer
	if c.issuer != nil {
		issuer = *c.issuer
	} else if issuer == "" || (len(m.config.AllowedIssuers) != 0 && !slices.Contains(m.config.AllowedIssuers, issuer)) {
		if oldIss, ok := payload.Issuer(); ok {
			issuer = oldIss
		}
	}
	defaults, err := m.defaultClaims(now, issuer, m.config.TTL)
	if err != nil {
		return Token{}, err
	}
	claims := make(map[string]any, len(defaults)+len(c.claims)+len(m.config.PersistentClaims)+2)
	if !c.resetClaims {
		maps.Copy(claims, payload.claims)
		if m.config.TTL == nil {
			delete(claims, "exp")
		}
	}
	maps.Copy(claims, defaults)
	id := defaults["jti"]
	maps.Copy(claims, c.claims)
	for _, name := range m.config.PersistentClaims {
		if value, ok := payload.claims[name]; ok {
			claims[name] = value
		}
	}
	if value, ok := payload.claims["aud"]; ok {
		claims["aud"] = value
	}
	if value, ok := c.claims["aud"]; ok {
		claims["aud"] = value
	}
	if value, ok := payload.claims["sub"]; ok {
		claims["sub"] = value
	} else {
		delete(claims, "sub")
	}
	if value, ok := payload.claims["prv"]; ok && (m.config.LockSubject || !c.resetClaims) {
		claims["prv"] = value
	} else if !c.resetClaims {
		delete(claims, "prv")
	}
	claims["jti"] = id
	if oldID, _ := scalarString(payload.claims["jti"]); m.blacklist != nil && id == oldID {
		return Token{}, failure(ErrInvalidConfig, "refresh token", "JWT ID generator repeated the original ID")
	}
	if m.config.RefreshIAT {
		claims["iat"] = now.Unix()
	} else if iat, ok := payload.claims["iat"]; ok {
		claims["iat"] = iat
	}
	replacement, err := m.validateAndEncode(claims, now, c.subjectPolicy)
	if err != nil {
		return Token{}, err
	}
	if m.blacklist == nil {
		return replacement, nil
	}

	// Re-read the clock at the storage decision, after signing the replacement.
	now = m.config.Clock()
	added, prior, err := m.blacklist.add(ctx, payload, now, c.forceForever)
	if err != nil {
		return Token{}, err
	}
	if !added {
		if prior.blocks(now) || m.blacklist.grace == 0 || c.forceForever {
			return Token{}, ErrTokenBlacklisted
		}
	}
	return replacement, nil
}

// InvalidateOption configures subject checks for Manager::invalidate.
type InvalidateOption func(*subjectPolicy)

// WithInvalidateSubjectModel applies JWT::checkSubjectModel before revocation.
func WithInvalidateSubjectModel(model string) InvalidateOption {
	return func(p *subjectPolicy) { *p = subjectPolicy{model: &model} }
}

// WithRequiredInvalidateSubjectModel requires a matching prv claim before revocation.
func WithRequiredInvalidateSubjectModel(model string) InvalidateOption {
	return func(p *subjectPolicy) { *p = subjectPolicy{model: &model, required: true} }
}

// Invalidate revokes a token, like Manager::invalidate. ForceForever upgrades
// any existing entry to an immediate permanent revocation.
func (m *Manager) Invalidate(ctx context.Context, rawToken string, forceForever bool, opts ...InvalidateOption) error {
	if m.blacklist == nil {
		return ErrBlacklistDisabled
	}
	now := m.config.Clock()
	payload, err := m.decode(ctx, rawToken, now, false)
	if errors.Is(err, ErrTokenExpired) {
		payload, err = m.decode(ctx, rawToken, now, true)
	}
	if err != nil {
		return err
	}
	var policy subjectPolicy
	for _, opt := range opts {
		if opt != nil {
			opt(&policy)
		}
	}
	if err := policy.check(payload); err != nil {
		return err
	}
	if forceForever {
		return m.blacklist.AddForever(ctx, payload)
	}
	_, _, err = m.blacklist.add(ctx, payload, now, false)
	return err
}
