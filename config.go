package jwtauth

import (
	"fmt"
	"io"
	"log/slog"
	"slices"
	"time"
)

// Config holds jwt-auth's configuration and Go-specific provider overrides.
// Start with DefaultConfig to apply PHP defaults, then supply Keys. Nil TTL
// and RefreshTTL explicitly select no expiration and an unlimited refresh window.
type Config struct {
	// Algorithm is jwt.php's algo setting.
	Algorithm Algorithm
	// Keys are the configured JWT provider's key material.
	Keys *KeySet
	// TTL is jwt.php's ttl setting. When nil, remove exp from RequiredClaims
	// unless the application supplies it explicitly.
	TTL *time.Duration
	// RefreshTTL is jwt.php's refresh_ttl setting.
	RefreshTTL *time.Duration
	// RefreshIAT is jwt.php's refresh_iat setting.
	RefreshIAT bool
	// Leeway is jwt.php's leeway setting.
	Leeway time.Duration
	// RequiredClaims is jwt.php's required_claims setting.
	RequiredClaims []string
	// PersistentClaims is jwt.php's persistent_claims setting.
	PersistentClaims []string
	// LockSubject is jwt.php's lock_subject setting.
	LockSubject bool
	// BlacklistEnabled is jwt.php's blacklist_enabled setting.
	BlacklistEnabled bool
	// BlacklistGracePeriod is jwt.php's blacklist_grace_period setting.
	BlacklistGracePeriod time.Duration
	// DefaultIssuer supplies the issuer otherwise taken from the PHP request URL.
	DefaultIssuer string
	// AllowedIssuers and AllowedAudiences constrain JWT iss and aud when nonempty.
	AllowedIssuers   []string
	AllowedAudiences []string
	// MaxTokenBytes limits the compact JWS size. Zero selects DefaultMaxTokenBytes.
	MaxTokenBytes int
	// Clock supplies the time otherwise obtained through PHP Utils::now.
	Clock Clock
	// Storage supplies the configured equivalent of jwt-auth's storage provider.
	Storage Storage
	// JTI generates the ID created by jwt-auth's claim factory.
	JTI func() (string, error)
}

// DefaultConfig returns the defaults from jwt-auth's jwt.php configuration.
func DefaultConfig() Config {
	return Config{
		Algorithm:        HS256,
		TTL:              Minutes(60),
		RefreshTTL:       Minutes(20160),
		RequiredClaims:   requiredClaims(),
		PersistentClaims: []string{},
		LockSubject:      true,
		BlacklistEnabled: true,
		MaxTokenBytes:    DefaultMaxTokenBytes,
		Clock:            utcNow,
		JTI:              newJTI,
	}
}

func newJTI() (string, error) { return randomAlphanumeric(16) }

// Validate checks JWT configuration and consistency with the configured provider keys.
func (c Config) Validate() error {
	if err := c.ValidateSettings(); err != nil {
		return err
	}
	if c.Keys == nil || c.Keys.Algorithm() != c.effectiveAlgorithm() || c.Keys.verification == nil {
		return failure(ErrInvalidConfig, "config", "keys must match the configured algorithm")
	}
	return nil
}

func (c Config) effectiveAlgorithm() Algorithm {
	if c.Algorithm == "" {
		return HS256
	}
	return c.Algorithm
}

// ValidateSettings checks jwt.php settings independently of key material. For
// example, the Laravel adapter uses it before running a key generation command.
func (c Config) ValidateSettings() error {
	switch {
	case !c.effectiveAlgorithm().IsValid():
		return failure(ErrInvalidAlgorithm, "config", "unsupported configured algorithm")
	case c.Storage != nil && isNil(c.Storage):
		return failure(ErrInvalidConfig, "config", "storage override is nil")
	case c.TTL != nil && *c.TTL < 0, c.RefreshTTL != nil && *c.RefreshTTL < 0,
		c.Leeway < 0, c.BlacklistGracePeriod < 0, c.MaxTokenBytes < 0:
		return failure(ErrInvalidConfig, "config", "negative duration or token size limit")
	}
	for _, names := range [][]string{c.RequiredClaims, c.PersistentClaims} {
		for _, name := range names {
			if name == "" {
				return failure(ErrInvalidConfig, "config", "empty claim name")
			}
		}
	}
	for _, values := range [][]string{c.AllowedIssuers, c.AllowedAudiences} {
		if slices.Contains(values, "") {
			return failure(ErrInvalidConfig, "config", "empty allowed issuer or audience")
		}
	}
	return nil
}

func (c Config) clone() Config {
	c.TTL = copyDuration(c.TTL)
	c.RefreshTTL = copyDuration(c.RefreshTTL)
	c.RequiredClaims = slices.Clone(c.RequiredClaims)
	c.PersistentClaims = slices.Clone(c.PersistentClaims)
	c.AllowedIssuers = slices.Clone(c.AllowedIssuers)
	c.AllowedAudiences = slices.Clone(c.AllowedAudiences)
	return c
}

// String returns a redacted configuration summary.
func (Config) String() string { return "jwtauth.Config{[REDACTED]}" }

// GoString returns a redacted Go representation.
func (c Config) GoString() string { return c.String() }

// LogValue returns a redacted configuration summary.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Format writes a redacted representation for fmt.
func (v Config) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.String()) }

// MarshalText encodes the redaction marker.
func (Config) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON encodes the redaction marker as a JSON string.
func (Config) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }
