package jwtauth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"unicode"
	"unicode/utf8"
)

// Secret holds a jwt-auth signing secret and redacts its bytes when formatted.
type Secret struct{ data []byte }

// NewSecret copies the bytes of a jwt-auth signing secret.
func NewSecret(b []byte) Secret { return Secret{data: bytes.Clone(b)} }

// Bytes returns an independent copy of the secret.
func (s Secret) Bytes() []byte { return bytes.Clone(s.data) }

// Len returns the number of bytes in the secret.
func (s Secret) Len() int { return len(s.data) }

// IsZero reports whether the secret is empty.
func (s Secret) IsZero() bool { return len(s.data) == 0 }

// String returns a redacted string.
func (Secret) String() string { return redacted }

// GoString returns a redacted Go representation.
func (Secret) GoString() string { return redacted }

// LogValue returns a redacted log value.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// Format writes a redacted representation for fmt.
func (v Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.String()) }

// MarshalText encodes the redaction marker.
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON encodes the redaction marker as a JSON string.
func (Secret) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

// KeySet holds the pinned algorithm and immutable JWT provider keys.
type KeySet struct {
	algorithm    Algorithm
	signing      any
	verification any
	signingID    string
	requiredID   string
	keyring      map[string]any
}

// Algorithm returns the pinned jwt-auth algo setting.
func (k *KeySet) Algorithm() Algorithm { return k.algorithm }

// String returns a redacted string.
func (KeySet) String() string { return redacted }

// GoString returns a redacted Go representation.
func (KeySet) GoString() string { return redacted }

// LogValue returns a redacted log value.
func (KeySet) LogValue() slog.Value { return slog.StringValue(redacted) }

// Format writes a redacted representation for fmt.
func (v KeySet) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.String()) }

// MarshalText encodes the redaction marker.
func (KeySet) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON encodes the redaction marker as a JSON string.
func (KeySet) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

// KeySetOption configures signing or verification key IDs.
type KeySetOption func(*KeySet) error

// WithSigningKeyID sets the kid header for issued tokens.
func WithSigningKeyID(kid string) KeySetOption {
	return func(k *KeySet) error {
		if !validKeyID(kid) {
			return keyError("invalid signing key ID")
		}
		k.signingID = kid
		return nil
	}
}

// WithRequireKeyID requires a matching kid in single-key verification mode.
func WithRequireKeyID(kid string) KeySetOption {
	return func(k *KeySet) error {
		if !validKeyID(kid) {
			return keyError("invalid required key ID")
		}
		k.requiredID = kid
		return nil
	}
}

// WithVerificationKeyring selects verification keys exclusively from a static kid map.
func WithVerificationKeyring(keys map[string]any) KeySetOption {
	return func(k *KeySet) error {
		if len(keys) == 0 {
			return keyError("verification keyring is empty")
		}
		ring := make(map[string]any, len(keys))
		for kid, key := range keys {
			if !validKeyID(kid) {
				return keyError("invalid verification key ID")
			}
			var safeKey any
			if k.algorithm.IsSymmetric() {
				b, ok := key.([]byte)
				if ok && len(b) >= k.algorithm.MinSecretBytes() {
					safeKey = bytes.Clone(b)
				}
			} else {
				safeKey = clonePublicKey(k.algorithm, key)
			}
			if safeKey == nil {
				return keyError("invalid verification keyring key")
			}
			ring[kid] = safeKey
		}
		k.keyring = ring
		return nil
	}
}

// WithVerificationKeyringPEM loads a static kid map from PEM public keys or certificates.
func WithVerificationKeyringPEM(keys map[string][]byte) KeySetOption {
	return func(k *KeySet) error {
		if !k.algorithm.IsAsymmetric() {
			return ErrInvalidAlgorithm
		}
		ring := make(map[string]any, len(keys))
		for kid, data := range keys {
			key, err := parsePublicPEM(data)
			if err != nil {
				return err
			}
			ring[kid] = key
		}
		return WithVerificationKeyring(ring)(k)
	}
}

// NewSymmetricKeySet configures jwt-auth's shared secret for signing and verification.
func NewSymmetricKeySet(algo Algorithm, secret []byte, opts ...KeySetOption) (*KeySet, error) {
	if !algo.IsSymmetric() {
		return nil, ErrInvalidAlgorithm
	}
	if len(secret) < algo.MinSecretBytes() {
		return nil, keyError("signing secret is too short")
	}
	copied := bytes.Clone(secret)
	k := &KeySet{algorithm: algo, signing: copied, verification: copied}
	return k.withOptions(opts)
}

// NewAsymmetricKeySet configures jwt-auth's key pair or a verification-only public key.
func NewAsymmetricKeySet(algo Algorithm, priv crypto.PrivateKey, pub crypto.PublicKey, opts ...KeySetOption) (*KeySet, error) {
	if !algo.IsAsymmetric() {
		return nil, ErrInvalidAlgorithm
	}
	k := &KeySet{algorithm: algo}
	if priv != nil {
		private, public := clonePrivateKey(algo, priv)
		if private == nil {
			return nil, keyError("invalid private key for configured algorithm")
		}
		k.signing, k.verification = private, public
	}
	if pub != nil {
		public := clonePublicKey(algo, pub)
		if public == nil {
			return nil, keyError("invalid public key for configured algorithm")
		}
		if k.verification != nil && !samePublicKey(k.verification, public) {
			return nil, keyError("public and private keys do not match")
		}
		k.verification = public
	}
	if k.verification == nil {
		return nil, keyError("a private or public key is required")
	}
	return k.withOptions(opts)
}

func (k *KeySet) withOptions(opts []KeySetOption) (*KeySet, error) {
	for _, opt := range opts {
		if opt != nil {
			if err := opt(k); err != nil {
				return nil, err
			}
		}
	}
	if k.requiredID != "" && k.keyring != nil {
		return nil, keyError("required key ID is available only in single-key mode")
	}
	return k, nil
}

func (k *KeySet) verificationKey(kid string) (any, bool) {
	if k.keyring != nil {
		key, ok := k.keyring[kid]
		return key, ok
	}
	if k.requiredID != "" && subtle.ConstantTimeCompare([]byte(k.requiredID), []byte(kid)) != 1 {
		return nil, false
	}
	return k.verification, k.verification != nil
}

func validKeyID(kid string) bool {
	if kid == "" || len(kid) > 256 || !utf8.ValidString(kid) {
		return false
	}
	for _, r := range kid {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func keyError(message string) error { return failure(ErrInvalidConfig, "keys", message) }

func curveFor(algo Algorithm) elliptic.Curve {
	switch algo {
	case ES256:
		return elliptic.P256()
	case ES384:
		return elliptic.P384()
	case ES512:
		return elliptic.P521()
	}
	return nil
}

func isRSA(algo Algorithm) bool { return algo == RS256 || algo == RS384 || algo == RS512 }

func clonePublicKey(algo Algorithm, pub crypto.PublicKey) crypto.PublicKey {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if isRSA(algo) && key != nil && key.N != nil && key.N.Sign() > 0 &&
			key.N.BitLen() >= MinRSABits && key.N.Bit(0) == 1 && key.E >= 3 && key.E <= 1<<31-1 && key.E%2 == 1 {
			return &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}
		}
	case *ecdsa.PublicKey:
		curve := curveFor(algo)
		if curve == nil || key == nil || key.Curve != curve {
			return nil
		}
		raw, err := key.Bytes()
		if err != nil {
			return nil
		}
		copied, err := ecdsa.ParseUncompressedPublicKey(curve, raw)
		if err == nil {
			return copied
		}
	case ed25519.PublicKey:
		if algo == EdDSA && len(key) == ed25519.PublicKeySize {
			return ed25519.PublicKey(bytes.Clone(key))
		}
	}
	return nil
}

func clonePrivateKey(algo Algorithm, priv crypto.PrivateKey) (crypto.PrivateKey, crypto.PublicKey) {
	switch key := priv.(type) {
	case *rsa.PrivateKey:
		if key == nil {
			break
		}
		pub, ok := clonePublicKey(algo, &key.PublicKey).(*rsa.PublicKey)
		if !ok || key.D == nil || key.D.Sign() <= 0 || len(key.Primes) < 2 {
			break
		}
		copied := &rsa.PrivateKey{PublicKey: *pub, D: new(big.Int).Set(key.D)}
		for _, prime := range key.Primes {
			if prime == nil || prime.Cmp(big.NewInt(2)) <= 0 {
				return nil, nil
			}
			copied.Primes = append(copied.Primes, new(big.Int).Set(prime))
		}
		if copied.Validate() == nil {
			copied.Precompute()
			return copied, pub
		}
	case *ecdsa.PrivateKey:
		curve := curveFor(algo)
		if curve == nil || key == nil || key.Curve != curve {
			break
		}
		raw, err := key.Bytes()
		if err != nil {
			break
		}
		defer clear(raw)
		copied, err := ecdsa.ParseRawPrivateKey(curve, raw)
		if err != nil {
			break
		}
		pub, ok := clonePublicKey(algo, &key.PublicKey).(*ecdsa.PublicKey)
		if !ok || !copied.PublicKey.Equal(pub) {
			break
		}
		return copied, pub
	case ed25519.PrivateKey:
		if algo == EdDSA && len(key) == ed25519.PrivateKeySize {
			copied := ed25519.NewKeyFromSeed(key.Seed())
			if copied.Equal(key) {
				return copied, copied.Public()
			}
		}
	}
	return nil, nil
}

func samePublicKey(a, b crypto.PublicKey) bool {
	switch key := a.(type) {
	case *rsa.PublicKey:
		return key.Equal(b)
	case *ecdsa.PublicKey:
		return key.Equal(b)
	case ed25519.PublicKey:
		return key.Equal(b)
	}
	return false
}

// NewAsymmetricKeySetFromPEM loads jwt-auth's private and public PEM keys.
// Supply an empty private PEM for a verification-only key set.
func NewAsymmetricKeySetFromPEM(algo Algorithm, privatePEM, publicPEM []byte, passphrase string, opts ...KeySetOption) (*KeySet, error) {
	if !algo.IsAsymmetric() {
		return nil, ErrInvalidAlgorithm
	}
	var private crypto.PrivateKey
	var public crypto.PublicKey
	var err error
	if len(privatePEM) != 0 {
		private, err = parsePrivatePEM(privatePEM, passphrase)
		if err != nil {
			return nil, err
		}
	}
	if len(publicPEM) != 0 {
		public, err = parsePublicPEM(publicPEM)
		if err != nil {
			return nil, err
		}
	}
	return NewAsymmetricKeySet(algo, private, public, opts...)
}

func singlePEM(data []byte) *pem.Block {
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		return nil
	}
	block, rest := pem.Decode(data)
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil
	}
	return block
}

func parsePrivatePEM(data []byte, passphrase string) (crypto.PrivateKey, error) {
	block := singlePEM(data)
	if block == nil {
		return nil, keyError("invalid private PEM")
	}
	var key crypto.PrivateKey
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "ENCRYPTED PRIVATE KEY":
		der, ok := decryptPKCS8(block.Bytes, passphrase)
		if !ok {
			return nil, keyError("unable to decrypt private PEM")
		}
		defer clear(der)
		key, err = x509.ParsePKCS8PrivateKey(der)
	default:
		return nil, keyError("unsupported private PEM type")
	}
	if err != nil {
		return nil, keyError("invalid private PEM")
	}
	return key, nil
}

func parsePublicPEM(data []byte) (crypto.PublicKey, error) {
	block := singlePEM(data)
	if block == nil {
		return nil, keyError("invalid public PEM")
	}
	var key crypto.PublicKey
	var err error
	switch block.Type {
	case "PUBLIC KEY":
		key, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		key, err = x509.ParsePKCS1PublicKey(block.Bytes)
	case "CERTIFICATE":
		var cert *x509.Certificate
		cert, err = x509.ParseCertificate(block.Bytes)
		if err == nil {
			key = cert.PublicKey
		}
	default:
		return nil, keyError("unsupported public PEM type")
	}
	if err != nil {
		return nil, keyError("invalid public PEM")
	}
	return key, nil
}

// GenerateSecret is the equivalent of jwt:secret. Zero selects 64 characters.
func GenerateSecret(length int) (string, error) {
	if length == 0 {
		length = 64
	}
	if length < 32 {
		return "", keyError("secret length must be at least 32")
	}
	secret, err := randomAlphanumeric(length)
	if err != nil {
		return "", keyError("unable to generate secret")
	}
	return secret, nil
}

type keyGenConfig struct {
	rsaBits    int
	passphrase string
}

// KeyGenOption configures GenerateKeyPair.
type KeyGenOption func(*keyGenConfig)

// WithRSABits chooses the RSA key size, in bits, from 2048, 3072 and 4096.
func WithRSABits(bits int) KeyGenOption { return func(c *keyGenConfig) { c.rsaBits = bits } }

// WithPassphrase encrypts the generated private PEM using PKCS#8 PBES2.
func WithPassphrase(passphrase string) KeyGenOption {
	return func(c *keyGenConfig) { c.passphrase = passphrase }
}

// GenerateKeyPair generates jwt-auth's private and public keys in PEM format.
func GenerateKeyPair(algo Algorithm, opts ...KeyGenOption) (privatePEM, publicPEM []byte, err error) {
	cfg := keyGenConfig{rsaBits: MinRSABits}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.rsaBits != 2048 && cfg.rsaBits != 3072 && cfg.rsaBits != 4096 {
		return nil, nil, keyError("invalid RSA key size")
	}
	var key crypto.Signer
	switch {
	case isRSA(algo):
		key, err = rsa.GenerateKey(rand.Reader, cfg.rsaBits)
	case curveFor(algo) != nil:
		key, err = ecdsa.GenerateKey(curveFor(algo), rand.Reader)
	case algo == EdDSA:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		return nil, nil, ErrInvalidAlgorithm
	}
	if err != nil {
		return nil, nil, keyError("unable to generate key pair")
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, keyError("unable to encode private key")
	}
	defer clear(privateDER)
	publicDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, nil, keyError("unable to encode public key")
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}
	if cfg.passphrase != "" {
		encrypted, err := encryptPKCS8(privateDER, cfg.passphrase)
		if err != nil {
			return nil, nil, keyError("unable to encrypt private key")
		}
		block = &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: encrypted}
	}
	return pem.EncodeToMemory(block), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), nil
}
