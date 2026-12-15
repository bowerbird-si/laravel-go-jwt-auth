package jwtauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256" // Registers SHA-256 for Algorithm.digest.
	_ "crypto/sha512" // Registers SHA-384 and SHA-512 for Algorithm.digest.
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"strings"
	"unicode/utf8"
)

// DefaultMaxTokenBytes is the default compact JWT size limit.
const DefaultMaxTokenBytes = 16 * 1024

var strictBase64URL = base64.RawURLEncoding.Strict()

// Token is the redacting equivalent of jwt-auth's Token wrapper.
type Token struct{ raw string }

// ParseToken wraps a compact JWT after validating its structure, as jwt-auth's Token does.
// Signature and claim validation are performed by Manager.Decode.
func ParseToken(raw string) (Token, error) {
	return ParseTokenWithLimit(raw, DefaultMaxTokenBytes)
}

// ParseTokenWithLimit wraps a compact JWT with a caller-provided size limit.
// A nonpositive limit uses DefaultMaxTokenBytes.
func ParseTokenWithLimit(raw string, maxBytes int) (Token, error) {
	if err := ValidateTokenStructure(raw, maxBytes); err != nil {
		return Token{}, err
	}
	return Token{raw: raw}, nil
}

// ValidateTokenStructure checks size, separators and the unpadded base64url alphabet.
// An optional positive limit replaces DefaultMaxTokenBytes.
func ValidateTokenStructure(raw string, maxBytes ...int) error {
	limit := DefaultMaxTokenBytes
	if len(maxBytes) > 0 && maxBytes[0] > 0 {
		limit = maxBytes[0]
	}
	if len(raw) > limit {
		return failure(ErrTokenInvalid, "parse token", "token exceeds size limit")
	}
	dots, width := 0, 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			width++
		case c == '.' && width > 0:
			dots++
			width = 0
		default:
			return ErrTokenInvalid
		}
	}
	if dots != 2 || width == 0 {
		return ErrTokenInvalid
	}
	return nil
}

// Raw returns the compact JWT, like jwt-auth's Token::get.
func (t Token) Raw() string { return t.raw }

// String returns a redacted string.
func (Token) String() string { return redacted }

// GoString returns a redacted Go representation.
func (Token) GoString() string { return redacted }

// LogValue returns a redacted log value.
func (Token) LogValue() slog.Value { return slog.StringValue(redacted) }

// Format writes a redacted representation for fmt.
func (v Token) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.String()) }

// MarshalText encodes the redaction marker.
func (Token) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON encodes the redaction marker as a JSON string.
func (Token) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

// Header holds the protected JWS headers exposed by the JWT provider.
type Header struct {
	// Alg identifies the signing algorithm.
	Alg string
	// Typ is the optional token type.
	Typ string
	// Kid is the optional signing key identifier.
	Kid string
	// Crit contains declared critical extensions. Verification rejects this header.
	Crit []string
	// Extra contains other protected header members.
	Extra map[string]any
}

// SignClaims signs a compact JWT as jwt-auth's JWT provider encode method does.
func SignClaims(keys *KeySet, claims map[string]any) (Token, error) {
	if keys == nil || keys.signing == nil {
		return Token{}, failure(ErrInvalidConfig, "sign token", "signing key is required")
	}
	header := struct {
		Typ string    `json:"typ"`
		Alg Algorithm `json:"alg"`
		Kid string    `json:"kid,omitempty"`
	}{Typ: "JWT", Alg: keys.algorithm, Kid: keys.signingID}
	headerJSON, err := encodeJSON(header)
	if err != nil {
		return Token{}, ErrInvalidConfig
	}
	if claims == nil {
		claims = map[string]any{}
	}
	payloadJSON, err := encodeJSON(claims)
	if err != nil {
		return Token{}, failure(ErrInvalidClaim, "sign token", "claims cannot be encoded as JSON")
	}
	input := strictBase64URL.EncodeToString(headerJSON) + "." + strictBase64URL.EncodeToString(payloadJSON)
	signature, err := sign(keys, []byte(input))
	if err != nil {
		return Token{}, failure(ErrInvalidConfig, "sign token", "signing failed")
	}
	return Token{raw: input + "." + strictBase64URL.EncodeToString(signature)}, nil
}

func encodeJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

func sign(keys *KeySet, input []byte) ([]byte, error) {
	digest := keys.algorithm.digest()
	switch key := keys.signing.(type) {
	case []byte:
		mac := hmac.New(digest.New, key)
		mac.Write(input)
		return mac.Sum(nil), nil
	case ed25519.PrivateKey:
		return ed25519.Sign(key, input), nil
	case *rsa.PrivateKey:
		hash := digest.New()
		hash.Write(input)
		return rsa.SignPKCS1v15(rand.Reader, key, digest, hash.Sum(nil))
	case *ecdsa.PrivateKey:
		hash := digest.New()
		hash.Write(input)
		r, s, err := ecdsa.Sign(rand.Reader, key, hash.Sum(nil))
		if err != nil {
			return nil, err
		}
		width := (key.Params().BitSize + 7) / 8
		out := make([]byte, 2*width)
		r.FillBytes(out[:width])
		s.FillBytes(out[width:])
		return out, nil
	}
	return nil, ErrInvalidConfig
}

// VerifyAndDecode verifies a compact JWT as jwt-auth's JWT provider decode method does.
// The payload is parsed only after signature verification succeeds.
func VerifyAndDecode(keys *KeySet, raw string, maxBytes int) (Header, map[string]any, error) {
	if err := ValidateTokenStructure(raw, maxBytes); err != nil {
		return Header{}, nil, err
	}
	if keys == nil || !keys.algorithm.IsValid() {
		return Header{}, nil, ErrInvalidConfig
	}
	protected, rest, _ := strings.Cut(raw, ".")
	payload, signature, _ := strings.Cut(rest, ".")
	headerJSON, err := strictBase64URL.DecodeString(protected)
	if err != nil {
		return Header{}, nil, ErrTokenInvalid
	}
	header, ok := readHeader(headerJSON, keys.algorithm)
	if !ok {
		return Header{}, nil, ErrTokenInvalid
	}
	key, ok := keys.verificationKey(header.Kid)
	if !ok {
		return Header{}, nil, ErrTokenInvalid
	}
	sig, err := strictBase64URL.DecodeString(signature)
	if err != nil || !verify(keys.algorithm, key, []byte(raw[:len(protected)+1+len(payload)]), sig) {
		return Header{}, nil, ErrTokenInvalid
	}
	payloadJSON, err := strictBase64URL.DecodeString(payload)
	if err != nil {
		return Header{}, nil, ErrTokenInvalid
	}
	claims, ok := decodeObject(payloadJSON)
	if !ok {
		return Header{}, nil, ErrTokenInvalid
	}
	return header, claims, nil
}

func readHeader(data []byte, algorithm Algorithm) (Header, bool) {
	object, ok := decodeObject(data)
	if !ok {
		return Header{}, false
	}
	alg, ok := object["alg"].(string)
	if !ok || strings.EqualFold(alg, "none") || alg != string(algorithm) {
		return Header{}, false
	}
	if _, present := object["crit"]; present {
		return Header{}, false
	}
	header := Header{Alg: alg}
	if value, present := object["kid"]; present {
		header.Kid, ok = value.(string)
		if !ok || !validKeyID(header.Kid) {
			return Header{}, false
		}
	}
	if value, present := object["typ"]; present {
		header.Typ, ok = value.(string)
		if !ok {
			return Header{}, false
		}
	}
	delete(object, "alg")
	delete(object, "kid")
	delete(object, "typ")
	if len(object) != 0 {
		header.Extra = object
	}
	return header, true
}

func verify(algorithm Algorithm, key any, input, signature []byte) bool {
	digest := algorithm.digest()
	switch key := key.(type) {
	case []byte:
		mac := hmac.New(digest.New, key)
		mac.Write(input)
		return hmac.Equal(signature, mac.Sum(nil))
	case ed25519.PublicKey:
		return len(signature) == ed25519.SignatureSize && ed25519.Verify(key, input, signature)
	case *rsa.PublicKey:
		if len(signature) != key.Size() {
			return false
		}
		hash := digest.New()
		hash.Write(input)
		return rsa.VerifyPKCS1v15(key, digest, hash.Sum(nil), signature) == nil
	case *ecdsa.PublicKey:
		width := (key.Params().BitSize + 7) / 8
		if len(signature) != 2*width {
			return false
		}
		r := new(big.Int).SetBytes(signature[:width])
		s := new(big.Int).SetBytes(signature[width:])
		n := key.Params().N
		if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
			return false
		}
		hash := digest.New()
		hash.Write(input)
		return ecdsa.Verify(key, hash.Sum(nil), r, s)
	}
	return false
}

func decodeObject(data []byte) (map[string]any, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, ok := decodeValue(decoder, 0)
	object, isObject := value.(map[string]any)
	if !ok || !isObject {
		return nil, false
	}
	_, err := decoder.Token()
	return object, errors.Is(err, io.EOF)
}

// Limit recursion even when callers raise the compact token size limit.
const maxJSONDepth = 256

func decodeValue(decoder *json.Decoder, depth int) (any, bool) {
	if depth > maxJSONDepth {
		return nil, false
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, false
	}
	switch token {
	case json.Delim('{'):
		object := make(map[string]any)
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, false
			}
			if _, duplicate := object[name]; duplicate {
				return nil, false
			}
			value, ok := decodeValue(decoder, depth+1)
			if !ok {
				return nil, false
			}
			object[name] = value
		}
		end, err := decoder.Token()
		return object, err == nil && end == json.Delim('}')
	case json.Delim('['):
		list := make([]any, 0)
		for decoder.More() {
			value, ok := decodeValue(decoder, depth+1)
			if !ok {
				return nil, false
			}
			list = append(list, value)
		}
		end, err := decoder.Token()
		return list, err == nil && end == json.Delim(']')
	}
	if number, ok := token.(json.Number); ok {
		if n, err := number.Int64(); err == nil {
			return n, true
		}
		if !strings.ContainsAny(string(number), ".eE") {
			return nil, false
		}
		f, err := number.Float64()
		return f, err == nil && !math.IsInf(f, 0)
	}
	return token, true
}
