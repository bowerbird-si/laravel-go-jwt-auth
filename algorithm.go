package jwtauth

import "crypto"

// Algorithm is the JWS signing algorithm selected by jwt-auth's algo setting.
type Algorithm string

const (
	// HS256 is the lcobucci HMAC SHA-256 signer.
	HS256 Algorithm = "HS256"
	// HS384 is the lcobucci HMAC SHA-384 signer.
	HS384 Algorithm = "HS384"
	// HS512 is the lcobucci HMAC SHA-512 signer.
	HS512 Algorithm = "HS512"
	// RS256 is the lcobucci RSA SHA-256 signer.
	RS256 Algorithm = "RS256"
	// RS384 is the lcobucci RSA SHA-384 signer.
	RS384 Algorithm = "RS384"
	// RS512 is the lcobucci RSA SHA-512 signer.
	RS512 Algorithm = "RS512"
	// ES256 is the lcobucci ECDSA SHA-256 signer.
	ES256 Algorithm = "ES256"
	// ES384 is the lcobucci ECDSA SHA-384 signer.
	ES384 Algorithm = "ES384"
	// ES512 is the lcobucci ECDSA SHA-512 signer.
	ES512 Algorithm = "ES512"
	// EdDSA is the lcobucci Ed25519 signer.
	EdDSA Algorithm = "EdDSA"
)

// MinRSABits is the minimum RSA signing and verification key size.
const MinRSABits = 2048

// ParseAlgorithm resolves an exact algorithm name as jwt-auth's JWT provider does.
func ParseAlgorithm(raw string) (Algorithm, error) {
	algorithm := Algorithm(raw)
	if !algorithm.IsValid() {
		return "", ErrInvalidAlgorithm
	}
	return algorithm, nil
}

// String returns the JWS algorithm name.
func (a Algorithm) String() string { return string(a) }

// IsValid reports whether a corresponding jwt-auth signer is supported.
func (a Algorithm) IsValid() bool { return a.IsSymmetric() || a.IsAsymmetric() }

// IsSymmetric reports whether the algorithm uses a shared JWT secret.
func (a Algorithm) IsSymmetric() bool { return a.MinSecretBytes() != 0 }

// IsAsymmetric reports whether the algorithm uses a JWT key pair.
func (a Algorithm) IsAsymmetric() bool {
	switch a {
	case RS256, RS384, RS512, ES256, ES384, ES512, EdDSA:
		return true
	}
	return false
}

// MinSecretBytes returns the lcobucci HMAC signer's minimum key length, or zero.
func (a Algorithm) MinSecretBytes() int {
	if a == HS256 || a == HS384 || a == HS512 {
		return a.digest().Size()
	}
	return 0
}

func (a Algorithm) digest() crypto.Hash {
	switch a {
	case HS256, RS256, ES256:
		return crypto.SHA256
	case HS384, RS384, ES384:
		return crypto.SHA384
	case HS512, RS512, ES512:
		return crypto.SHA512
	}
	return 0
}
