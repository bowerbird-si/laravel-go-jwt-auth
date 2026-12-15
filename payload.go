package jwtauth

import (
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// Payload is the immutable equivalent of jwt-auth's validated Payload.
type Payload struct {
	claims map[string]any
	header Header
}

// Claims returns an independent copy of the claims, like Payload::toArray.
func (p *Payload) Claims() map[string]any {
	copy, _ := snapshotMap(p.claims, 0)
	return copy
}

// Get returns an independent copy of the named claim, like Payload::get.
func (p *Payload) Get(key string) (any, bool) {
	value, ok := p.claims[key]
	if !ok {
		return nil, false
	}
	copied, _ := snapshotValue(value, 0)
	return copied, true
}

// GetString returns the named claim when it is a string.
func (p *Payload) GetString(key string) (string, bool) {
	s, ok := p.claims[key].(string)
	return s, ok
}

// GetInt64 returns the named claim when it is an integer representable as int64.
func (p *Payload) GetInt64(key string) (int64, bool) { return integer(p.claims[key]) }

// Has reports whether the key exists, like Payload::hasKey.
func (p *Payload) Has(key string) bool {
	_, ok := p.claims[key]
	return ok
}

// Count returns the number of claims, like Payload::count.
func (p *Payload) Count() int { return len(p.claims) }

// Subject returns PHP Payload::getSubject as a string, including integer IDs.
func (p *Payload) Subject() (string, bool) { return scalarString(p.claims["sub"]) }

// Issuer returns the string claim from Payload::getIssuer.
func (p *Payload) Issuer() (string, bool) { return p.GetString("iss") }

// JWTID returns the string claim from Payload::getJwtId.
func (p *Payload) JWTID() (string, bool) { return p.GetString("jti") }

// IssuedAt returns an integer iat claim, like Payload::getIssuedAt.
func (p *Payload) IssuedAt() (int64, bool) { return p.GetInt64("iat") }

// ExpiresAt returns an integer exp claim, like Payload::getExpiration.
func (p *Payload) ExpiresAt() (int64, bool) { return p.GetInt64("exp") }

// NotBefore returns an integer nbf claim, like Payload::getNotBefore.
func (p *Payload) NotBefore() (int64, bool) { return p.GetInt64("nbf") }

// Audience returns the audience strings from Payload::getAudience.
func (p *Payload) Audience() ([]string, bool) {
	return audience(p.claims["aud"])
}

func audience(value any) ([]string, bool) {
	switch aud := value.(type) {
	case string:
		return []string{aud}, true
	case []string:
		return slices.Clone(aud), true
	case []any:
		out := make([]string, len(aud))
		for i, v := range aud {
			var ok bool
			out[i], ok = v.(string)
			if !ok {
				return nil, false
			}
		}
		return out, true
	}
	return nil, false
}

// SubjectHash returns the prv claim used by JWT::checkSubjectModel.
func (p *Payload) SubjectHash() (string, bool) { return p.GetString("prv") }

// Matches reports whether a nonempty set of claims matches using PHP Payload::matches.
func (p *Payload) Matches(expected map[string]any) bool { return p.matches(expected, false) }

// MatchesStrict reports whether a nonempty set of claims matches using PHP Payload::matchesStrict.
func (p *Payload) MatchesStrict(expected map[string]any) bool { return p.matches(expected, true) }

func (p *Payload) matches(expected map[string]any, strict bool) bool {
	if len(expected) == 0 {
		return false
	}
	for key, want := range expected {
		value, ok := p.claims[key]
		if !ok {
			return false
		}
		want, ok = snapshotValue(want, 0)
		if !ok || !matchClaim(value, want, strict) {
			return false
		}
	}
	return true
}

func matchClaim(a, b any, strict bool) bool {
	if av, ok := a.([]string); ok {
		a = audienceList(av)
	}
	if bv, ok := b.([]string); ok {
		b = audienceList(bv)
	}
	if !strict {
		_, aBool := a.(bool)
		_, bBool := b.(bool)
		if aBool || bBool {
			return phpTruthy(a) == phpTruthy(b)
		}
		if a == nil || b == nil {
			if a == nil {
				a, b = b, a
			}
			if s, ok := a.(string); ok {
				return s == ""
			}
			return !phpTruthy(a)
		}
		na, nb := looseNumber(a), looseNumber(b)
		if na != nil && nb != nil {
			return na.Cmp(nb) == 0
		}
	}
	switch av := a.(type) {
	case []any:
		bv, ok := b.([]any)
		return ok && slices.EqualFunc(av, bv, func(x, y any) bool { return matchClaim(x, y, strict) })
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for key, value := range av {
			other, exists := bv[key]
			if !exists || !matchClaim(value, other, strict) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(a, b)
	}
}

func audienceList(values []string) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

func phpTruthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case string:
		return v != "" && v != "0"
	case bool:
		return v
	case []any:
		return len(v) != 0
	case map[string]any:
		return len(v) != 0
	}
	n := number(value)
	return n == nil || n.Sign() != 0
}

func looseNumber(value any) *big.Rat {
	if s, ok := value.(string); ok {
		s = strings.TrimSpace(s)
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return number(i)
		}
		if strings.ContainsAny(s, "_xXpP") {
			return nil
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return number(f)
		}
		return nil
	}
	return number(value)
}

// CheckSubjectModel matches JWT::checkSubjectModel, allowing a missing prv claim.
func (p *Payload) CheckSubjectModel(model string) bool {
	return !p.Has("prv") || p.RequireSubjectModel(model)
}

// RequireSubjectModel performs JWT::checkSubjectModel with a mandatory prv claim.
func (p *Payload) RequireSubjectModel(model string) bool {
	hash, ok := p.SubjectHash()
	return ok && subtle.ConstantTimeCompare([]byte(hash), []byte(SubjectModelHash(model))) == 1
}

// Header returns an independent copy of the protected JWS header.
func (p *Payload) Header() Header {
	copy, _ := snapshotHeader(p.header)
	return copy
}

func snapshotHeader(h Header) (Header, bool) {
	h.Crit = slices.Clone(h.Crit)
	extra, ok := snapshotMap(h.Extra, 0)
	h.Extra = extra
	return h, ok
}

// String summarizes a payload without exposing any claim values.
func (p Payload) String() string {
	return fmt.Sprintf("jwtauth.Payload{claims:%d}", p.Count())
}

// GoString summarizes a payload without exposing any claim values.
func (p Payload) GoString() string { return p.String() }

// LogValue summarizes a payload without exposing any claim values.
func (p Payload) LogValue() slog.Value { return slog.StringValue(p.String()) }

// Format writes a redacted representation for fmt.
func (v Payload) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.String()) }

// MarshalText encodes the redaction marker.
func (Payload) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON encodes the redaction marker as a JSON string.
func (Payload) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }
