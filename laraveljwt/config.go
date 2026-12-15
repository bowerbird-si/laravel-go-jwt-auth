package laraveljwt

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	"go.laravel.com/config"
)

// Config mirrors jwt-auth's config/jwt.php and adds Go provider overrides.
// Start with [DefaultConfig] and supply the signing key for the pinned algorithm.
type Config struct {
	// Secret is jwt.secret (JWT_SECRET).
	Secret jwtauth.Secret
	// PublicKey is jwt.keys.public (JWT_PUBLIC_KEY), inline PEM or file://.
	PublicKey string
	// PrivateKey is jwt.keys.private (JWT_PRIVATE_KEY), inline PEM or file://.
	PrivateKey string
	// Passphrase is jwt.keys.passphrase (JWT_PASSPHRASE).
	Passphrase jwtauth.Secret
	// TTL is jwt.ttl (JWT_TTL). Nil omits expiration. Set JWT_TTL=none
	// to select nil through Laravel's environment API.
	TTL *time.Duration
	// RefreshTTL is jwt.refresh_ttl (JWT_REFRESH_TTL). Nil permits unlimited refresh.
	// Set JWT_REFRESH_TTL=none to select nil through Laravel's environment API.
	RefreshTTL *time.Duration
	// RefreshIAT is jwt.refresh_iat (JWT_REFRESH_IAT).
	RefreshIAT bool
	// Algorithm is jwt.algo (JWT_ALGO).
	Algorithm jwtauth.Algorithm
	// RequiredClaims is jwt.required_claims (JWT_REQUIRED_CLAIMS).
	RequiredClaims []string
	// PersistentClaims is jwt.persistent_claims (JWT_PERSISTENT_CLAIMS).
	PersistentClaims []string
	// LockSubject is jwt.lock_subject (JWT_LOCK_SUBJECT).
	LockSubject bool
	// Leeway is jwt.leeway (JWT_LEEWAY).
	Leeway time.Duration
	// BlacklistEnabled is jwt.blacklist_enabled (JWT_BLACKLIST_ENABLED).
	BlacklistEnabled bool
	// BlacklistGracePeriod is jwt.blacklist_grace_period (JWT_BLACKLIST_GRACE_PERIOD).
	BlacklistGracePeriod time.Duration
	// DecryptCookies is jwt.decrypt_cookies (JWT_DECRYPT_COOKIES).
	DecryptCookies bool
	// CookieKeyName is jwt.cookie_key_name (JWT_COOKIE_KEY_NAME).
	CookieKeyName string
	// Issuer (JWT_ISSUER) overrides jwt-auth's request-derived issuer.
	Issuer string
	// KeyID (JWT_KEY_ID) identifies the signing key in the protected header.
	KeyID string
	// RequireKeyID (JWT_REQUIRE_KEY_ID) pins the header kid in single-key mode.
	RequireKeyID string
	// VerificationKeyring specifies trusted verification keys by kid.
	VerificationKeyring map[string]any
	// VerificationKeyringPEM specifies trusted asymmetric PEM keys by kid.
	VerificationKeyringPEM map[string][]byte
	// CacheStore (JWT_BLACKLIST_CACHE_STORE) selects a named Laravel cache store.
	CacheStore string
	// CachePrefix (JWT_BLACKLIST_CACHE_PREFIX) namespaces cached blacklist entries.
	CachePrefix string
	// Storage replaces jwt.providers.storage. Nil uses Laravel's cache.
	Storage jwtauth.Storage
	// Parsers replaces LaravelServiceProvider's parser chain. Nil uses [DefaultParsers].
	Parsers []RequestParser
	// Clock replaces the timestamp source used by jwt-auth's Utils::now.
	Clock jwtauth.Clock
	// JTI replaces the ID generator used by jwt-auth's claim factory.
	JTI func() (string, error)
	// MaxTokenBytes (JWT_MAX_TOKEN_BYTES) bounds the size of a compact JWT.
	MaxTokenBytes int
}

const defaultCachePrefix = "jwt:blacklist:"

// DefaultConfig returns jwt.php defaults with the Laravel cache and parser chain.
func DefaultConfig() Config {
	core := jwtauth.DefaultConfig()
	return Config{
		TTL: core.TTL, RefreshTTL: core.RefreshTTL, Algorithm: core.Algorithm,
		RequiredClaims: core.RequiredClaims, PersistentClaims: core.PersistentClaims,
		LockSubject: core.LockSubject, BlacklistEnabled: core.BlacklistEnabled,
		CookieKeyName: "token", CachePrefix: defaultCachePrefix,
		Clock: core.Clock, JTI: core.JTI, MaxTokenBytes: core.MaxTokenBytes,
	}
}

// Validate checks jwt.php settings and loads and validates the configured keys.
func (c Config) Validate() error {
	_, err := c.coreConfig()
	return err
}

func (c Config) coreConfig() (jwtauth.Config, error) {
	keys, err := c.keys()
	if err != nil {
		return jwtauth.Config{}, err
	}
	required := c.RequiredClaims
	if required == nil {
		required = jwtauth.DefaultConfig().RequiredClaims
	}
	if c.TTL == nil {
		required = slices.DeleteFunc(slices.Clone(required), func(name string) bool { return name == "exp" })
	}

	cfg := jwtauth.Config{
		Algorithm: keys.Algorithm(), Keys: keys, TTL: c.TTL, RefreshTTL: c.RefreshTTL,
		RefreshIAT: c.RefreshIAT, Leeway: c.Leeway, RequiredClaims: required,
		PersistentClaims: c.PersistentClaims, LockSubject: c.LockSubject,
		BlacklistEnabled: c.BlacklistEnabled, BlacklistGracePeriod: c.BlacklistGracePeriod,
		DefaultIssuer: c.Issuer, MaxTokenBytes: c.MaxTokenBytes,
		Clock: c.Clock, Storage: c.Storage, JTI: c.JTI,
	}
	return cfg, cfg.Validate()
}

func (c Config) keys() (*jwtauth.KeySet, error) {
	algo := c.Algorithm
	if algo == "" {
		algo = jwtauth.HS256
	}
	if !algo.IsValid() {
		return nil, jwtauth.ErrInvalidAlgorithm
	}
	if c.VerificationKeyring != nil && c.VerificationKeyringPEM != nil {
		return nil, configError("configure a single verification keyring")
	}
	var opts []jwtauth.KeySetOption
	if c.KeyID != "" {
		opts = append(opts, jwtauth.WithSigningKeyID(c.KeyID))
	}
	if c.RequireKeyID != "" {
		opts = append(opts, jwtauth.WithRequireKeyID(c.RequireKeyID))
	}
	if c.VerificationKeyring != nil {
		opts = append(opts, jwtauth.WithVerificationKeyring(c.VerificationKeyring))
	}
	if c.VerificationKeyringPEM != nil {
		opts = append(opts, jwtauth.WithVerificationKeyringPEM(c.VerificationKeyringPEM))
	}
	if algo.IsSymmetric() {
		return jwtauth.NewSymmetricKeySet(algo, c.Secret.Bytes(), opts...)
	}
	private, err := loadPEM(c.PrivateKey)
	if err != nil {
		return nil, err
	}
	public, err := loadPEM(c.PublicKey)
	if err != nil {
		return nil, err
	}
	return jwtauth.NewAsymmetricKeySetFromPEM(algo, private, public, string(c.Passphrase.Bytes()), opts...)
}

// String returns a redacted summary of the jwt.php settings.
func (Config) String() string { return "laraveljwt.Config{[REDACTED]}" }

// GoString returns a redacted Go representation of the jwt.php settings.
func (c Config) GoString() string { return c.String() }

// LogValue returns a redacted log value for the jwt.php settings.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

func (c Config) clone() Config {
	if c.TTL != nil {
		c.TTL = jwtauth.DurationPtr(*c.TTL)
	}
	if c.RefreshTTL != nil {
		c.RefreshTTL = jwtauth.DurationPtr(*c.RefreshTTL)
	}
	c.RequiredClaims = slices.Clone(c.RequiredClaims)
	c.PersistentClaims = slices.Clone(c.PersistentClaims)
	c.Parsers = slices.Clone(c.Parsers)
	c.VerificationKeyring = maps.Clone(c.VerificationKeyring)
	for id, key := range c.VerificationKeyring {
		// The core validates key types and coordinates before we snapshot them.
		switch key := key.(type) {
		case []byte:
			c.VerificationKeyring[id] = bytes.Clone(key)
		case ed25519.PublicKey:
			c.VerificationKeyring[id] = slices.Clone(key)
		case *rsa.PublicKey:
			c.VerificationKeyring[id] = &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}
		case *ecdsa.PublicKey:
			if raw, err := key.Bytes(); err == nil {
				if copied, err := ecdsa.ParseUncompressedPublicKey(key.Curve, raw); err == nil {
					c.VerificationKeyring[id] = copied
				}
			}
		}
	}
	c.VerificationKeyringPEM = maps.Clone(c.VerificationKeyringPEM)
	for id, pem := range c.VerificationKeyringPEM {
		c.VerificationKeyringPEM[id] = bytes.Clone(pem)
	}
	return c
}

func (c *Config) readFrom(env *config.Env) error {
	c.Secret = jwtauth.NewSecret([]byte(env.String("JWT_SECRET", "")))
	c.Passphrase = jwtauth.NewSecret([]byte(env.String("JWT_PASSPHRASE", "")))
	c.PublicKey = env.String("JWT_PUBLIC_KEY", c.PublicKey)
	c.PrivateKey = env.String("JWT_PRIVATE_KEY", c.PrivateKey)
	c.CookieKeyName = env.String("JWT_COOKIE_KEY_NAME", c.CookieKeyName)
	c.Issuer = env.String("JWT_ISSUER", c.Issuer)
	c.KeyID = env.String("JWT_KEY_ID", c.KeyID)
	c.RequireKeyID = env.String("JWT_REQUIRE_KEY_ID", c.RequireKeyID)
	c.CacheStore = env.String("JWT_BLACKLIST_CACHE_STORE", c.CacheStore)
	c.CachePrefix = env.String("JWT_BLACKLIST_CACHE_PREFIX", c.CachePrefix)
	c.Algorithm = jwtauth.Algorithm(env.String("JWT_ALGO", string(c.Algorithm)))
	if !c.Algorithm.IsValid() {
		return fmt.Errorf("JWT_ALGO: %w", jwtauth.ErrInvalidAlgorithm)
	}
	if _, ok := env.Lookup("JWT_REQUIRED_CLAIMS"); ok {
		c.RequiredClaims = env.List("JWT_REQUIRED_CLAIMS")
	}
	if _, ok := env.Lookup("JWT_PERSISTENT_CLAIMS"); ok {
		c.PersistentClaims = env.List("JWT_PERSISTENT_CLAIMS")
	}
	for _, setting := range []struct {
		name string
		dest *bool
	}{
		{"JWT_REFRESH_IAT", &c.RefreshIAT}, {"JWT_LOCK_SUBJECT", &c.LockSubject},
		{"JWT_BLACKLIST_ENABLED", &c.BlacklistEnabled}, {"JWT_DECRYPT_COOKIES", &c.DecryptCookies},
	} {
		raw, ok := env.Lookup(setting.name)
		if !ok {
			continue
		}
		switch strings.ToLower(raw) {
		case "true", "1", "on", "yes", "(true)":
			*setting.dest = true
		case "false", "0", "off", "no", "(false)":
			*setting.dest = false
		default:
			return configError(setting.name + " requires a boolean")
		}
	}

	for _, setting := range []struct {
		name string
		dest **time.Duration
	}{
		{"JWT_TTL", &c.TTL}, {"JWT_REFRESH_TTL", &c.RefreshTTL},
	} {
		if raw, ok := env.Lookup(setting.name); ok {
			if strings.EqualFold(raw, "none") {
				*setting.dest = nil
				continue
			}
			value, err := parseDuration(raw, time.Minute)
			if err != nil {
				return configError(setting.name + " requires a nonnegative duration or none")
			}
			*setting.dest = &value
		}
	}

	for _, setting := range []struct {
		name string
		dest *time.Duration
	}{
		{"JWT_LEEWAY", &c.Leeway}, {"JWT_BLACKLIST_GRACE_PERIOD", &c.BlacklistGracePeriod},
	} {
		if raw, ok := env.Lookup(setting.name); ok {
			value, err := parseDuration(raw, time.Second)
			if err != nil {
				return configError(setting.name + " requires a nonnegative duration")
			}
			*setting.dest = value
		}
	}

	if raw, ok := env.Lookup("JWT_MAX_TOKEN_BYTES"); ok {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return configError("JWT_MAX_TOKEN_BYTES requires a nonnegative integer")
		}
		c.MaxTokenBytes = n
	}
	return nil
}

func parseDuration(raw string, unit time.Duration) (time.Duration, error) {
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n >= 0 && n <= math.MaxInt64/int64(unit) {
			return time.Duration(n) * unit, nil
		}
		return 0, jwtauth.ErrInvalidConfig
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration < 0 {
		return 0, jwtauth.ErrInvalidConfig
	}
	return duration, nil
}

func configError(message string) error {
	return &jwtauth.Error{Kind: jwtauth.ErrInvalidConfig, Op: "laraveljwt", Message: message}
}

const maxPEMBytes = 64 << 10

func loadPEM(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	switch {
	case value == "":
		return nil, nil
	case strings.HasPrefix(value, "-----BEGIN ") && len(value) <= maxPEMBytes:
		return []byte(value), nil
	case strings.HasPrefix(value, "file://"):
		return readPEM(strings.TrimPrefix(value, "file://"))
	default:
		return nil, configError("key must be bounded inline PEM or a file:// path")
	}
}

func readPEM(path string) ([]byte, error) {
	invalid := configError("key file must be a readable regular file of at most 64 KiB")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPEMBytes {
		return nil, invalid
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPEMBytes {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPEMBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxPEMBytes {
		return nil, invalid
	}
	return data, nil
}

var errEnvironment = errors.New("laraveljwt: application environment is invalid")
