package jwtauth

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
	"slices"
	"strconv"
	"time"
)

// Clock supplies the time used by jwt-auth's Utils::now equivalent.
type Clock func() time.Time

func utcNow() time.Time { return time.Now().UTC() }

// Subject is the equivalent of jwt-auth's JWTSubject contract.
type Subject interface {
	// JWTIdentifier returns the value of JWTSubject::getJWTIdentifier.
	JWTIdentifier() string
	// JWTCustomClaims returns the value of JWTSubject::getJWTCustomClaims.
	JWTCustomClaims() map[string]any
}

// ModelSubject supplies the PHP class name equivalent for subject locking.
type ModelSubject interface {
	Subject
	// JWTSubjectModel returns the model name used by JWT::hashSubjectModel.
	JWTSubjectModel() string
}

// SubjectModelHash matches the lowercase SHA-1 string from JWT::hashSubjectModel.
func SubjectModelHash(model string) string {
	sum := sha1.Sum([]byte(model))
	return hex.EncodeToString(sum[:])
}

// ValidatorConfig holds settings for the equivalent of jwt-auth's PayloadValidator.
// A nil RequiredClaims selects the PHP defaults, while a nil RefreshTTL allows
// an unlimited refresh window. DefaultConfig supplies the 14-day refresh TTL.
type ValidatorConfig struct {
	// RequiredClaims is the PayloadValidator required_claims setting.
	RequiredClaims []string
	// RefreshTTL is the PayloadValidator refresh_ttl setting.
	RefreshTTL *time.Duration
	// Leeway is the NumericDate leeway setting.
	Leeway time.Duration
	// AllowedIssuers and AllowedAudiences constrain JWT iss and aud when nonempty.
	AllowedIssuers   []string
	AllowedAudiences []string
}

func requiredClaims() []string { return []string{"iss", "iat", "exp", "nbf", "sub", "jti"} }

func validatorConfig(c Config) ValidatorConfig {
	return ValidatorConfig{
		RequiredClaims: c.RequiredClaims, RefreshTTL: c.RefreshTTL, Leeway: c.Leeway,
		AllowedIssuers: c.AllowedIssuers, AllowedAudiences: c.AllowedAudiences,
	}
}

// ValidatePayload applies jwt-auth's PayloadValidator normal or refresh rules
// and takes an independent snapshot of the claims and protected header.
func ValidatePayload(claims map[string]any, header Header, cfg ValidatorConfig, now time.Time, refreshFlow bool) (*Payload, error) {
	if cfg.Leeway < 0 || (cfg.RefreshTTL != nil && *cfg.RefreshTTL < 0) {
		return nil, ErrInvalidConfig
	}
	required := cfg.RequiredClaims
	if required == nil {
		required = requiredClaims()
	}
	for _, name := range required {
		if isNil(claims[name]) {
			return nil, failure(ErrTokenInvalid, "validate payload", "required claim is missing")
		}
	}

	if len(cfg.AllowedIssuers) != 0 {
		issuer, ok := claims["iss"].(string)
		if !ok || !slices.Contains(cfg.AllowedIssuers, issuer) {
			return nil, failure(ErrTokenInvalid, "validate payload", "issuer is missing or not allowed")
		}
	}
	if len(cfg.AllowedAudiences) != 0 {
		aud, ok := audience(claims["aud"])
		if !ok || !slices.ContainsFunc(aud, func(value string) bool { return slices.Contains(cfg.AllowedAudiences, value) }) {
			return nil, failure(ErrTokenInvalid, "validate payload", "audience is missing or not allowed")
		}
	}

	var iat, nbf, exp *big.Rat
	for _, item := range []struct {
		name string
		date **big.Rat
	}{{"iat", &iat}, {"nbf", &nbf}, {"exp", &exp}} {
		if v, present := claims[item.name]; present {
			*item.date = number(v)
			if *item.date == nil {
				return nil, failure(ErrInvalidClaim, "validate payload", "invalid numeric timestamp")
			}
		}
	}
	nowSec := now.UTC().Unix()
	leeway := int64(cfg.Leeway / time.Second)
	latest := secondThreshold(nowSec, leeway)
	// PHP constructs IssuedAt before applying the configured leeway.
	if iat != nil && iat.Cmp(secondThreshold(nowSec, 0)) > 0 {
		return nil, ErrTokenIssuedInFuture
	}
	if nbf != nil && nbf.Cmp(latest) > 0 {
		return nil, ErrTokenNotYetValid
	}
	if refreshFlow {
		if cfg.RefreshTTL != nil {
			if iat == nil {
				return nil, failure(ErrTokenInvalid, "validate payload", "refresh requires an issue time")
			}
			if iat.Cmp(secondThreshold(nowSec, -int64(*cfg.RefreshTTL/time.Second)-leeway)) < 0 {
				return nil, ErrTokenRefreshExpired
			}
		}
	} else if exp != nil && exp.Cmp(secondThreshold(nowSec, -leeway)) < 0 {
		return nil, ErrTokenExpired
	}
	copiedClaims, ok := snapshotMap(claims, 0)
	if !ok {
		return nil, failure(ErrInvalidClaim, "validate payload", "claims must be JSON values")
	}
	copiedHeader, ok := snapshotHeader(header)
	if !ok {
		return nil, failure(ErrTokenInvalid, "validate payload", "header must contain JSON values")
	}
	return &Payload{claims: copiedClaims, header: copiedHeader}, nil
}

func secondThreshold(sec, delta int64) *big.Rat {
	return new(big.Rat).SetInt(new(big.Int).Add(big.NewInt(sec), big.NewInt(delta)))
}

func integer(value any) (int64, bool) {
	switch n := value.(type) {
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		return int64(n), uint64(n) <= math.MaxInt64
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		return int64(n), n <= math.MaxInt64
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}

func number(value any) *big.Rat {
	if i, ok := integer(value); ok {
		return new(big.Rat).SetInt64(i)
	}
	switch n := value.(type) {
	case float32:
		return new(big.Rat).SetFloat64(float64(n))
	case float64:
		return new(big.Rat).SetFloat64(n)
	case json.Number:
		if !json.Valid([]byte(n)) {
			return nil
		}
		f, err := n.Float64()
		if err == nil {
			return new(big.Rat).SetFloat64(f)
		}
	}
	return nil
}

func scalarString(value any) (string, bool) {
	if s, ok := value.(string); ok {
		return s, true
	}
	if n, ok := integer(value); ok {
		return strconv.FormatInt(n, 10), true
	}
	return "", false
}

// Snapshots keep ordinary Go JSON values in their native forms. Other
// JSON-encodable types are converted to JSON data without retaining references.
func snapshotMap(values map[string]any, depth int) (map[string]any, bool) {
	if values == nil {
		return nil, true
	}
	if depth > maxJSONDepth {
		return nil, false
	}
	out := make(map[string]any, len(values))
	for k, value := range values {
		copied, ok := snapshotValue(value, depth+1)
		if !ok {
			return nil, false
		}
		out[k] = copied
	}
	return out, true
}

func snapshotValue(value any, depth int) (any, bool) {
	if depth > maxJSONDepth {
		return nil, false
	}
	switch v := value.(type) {
	case nil, string, bool, int64, float64:
		f, isFloat := v.(float64)
		return value, !isFloat || (!math.IsNaN(f) && !math.IsInf(f, 0))
	case float32:
		return snapshotValue(float64(v), depth)
	case map[string]any:
		return snapshotMap(v, depth)
	case []any:
		if v == nil {
			return nil, true
		}
		list := make([]any, len(v))
		for i, item := range v {
			copied, ok := snapshotValue(item, depth+1)
			if !ok {
				return nil, false
			}
			list[i] = copied
		}
		return list, true
	case []string:
		return append(v[:0:0], v...), true
	default:
		if i, ok := integer(value); ok {
			return i, true
		}
		data, err := encodeJSON(value)
		if err != nil {
			return nil, false
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		copied, ok := decodeValue(decoder, depth)
		_, err = decoder.Token()
		return copied, ok && errors.Is(err, io.EOF)
	}
}
