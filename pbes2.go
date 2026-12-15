package jwtauth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"hash"
)

var (
	oidPBES2        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA1     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA256   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA384   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACSHA512   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidTripleDESCBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidAES128CBC    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

type encryptedPrivateKey struct {
	Encryption pkix.AlgorithmIdentifier
	Data       []byte
}

type pbes2Parameters struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}

type pbkdf2Parameters struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

const (
	pbes2Iterations    = 600_000
	maxPBES2Iterations = 10_000_000
)

// Read the sequence fields individually. asn1.Unmarshal into a struct permits
// unknown trailing fields inside a sequence.
func derSequence(der []byte) ([]byte, bool) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(der, &raw)
	return raw.Bytes, err == nil && len(rest) == 0 && raw.Class == asn1.ClassUniversal &&
		raw.Tag == asn1.TagSequence && raw.IsCompound
}

func derFields(der []byte, fields ...any) bool {
	contents, ok := derSequence(der)
	if !ok {
		return false
	}
	for _, field := range fields {
		var err error
		contents, err = asn1.Unmarshal(contents, field)
		if err != nil {
			return false
		}
	}
	return len(contents) == 0
}

func parseIdentifier(raw asn1.RawValue, id *pkix.AlgorithmIdentifier) bool {
	contents, ok := derSequence(raw.FullBytes)
	if !ok {
		return false
	}
	rest, err := asn1.Unmarshal(contents, &id.Algorithm)
	if err != nil {
		return false
	}
	if len(rest) > 0 {
		rest, err = asn1.Unmarshal(rest, &id.Parameters)
	}
	return err == nil && len(rest) == 0
}

func parseKDF(der []byte) (pbkdf2Parameters, bool) {
	var params pbkdf2Parameters
	contents, ok := derSequence(der)
	if !ok {
		return params, false
	}
	rest, err := asn1.Unmarshal(contents, &params.Salt)
	if err != nil {
		return params, false
	}
	rest, err = asn1.Unmarshal(rest, &params.Iterations)
	if err != nil {
		return params, false
	}
	if len(rest) > 0 && rest[0] == asn1.TagInteger {
		rest, err = asn1.Unmarshal(rest, &params.KeyLength)
		if err != nil || params.KeyLength <= 0 {
			return params, false
		}
	}
	if len(rest) > 0 {
		var prf asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &prf)
		if err != nil || !parseIdentifier(prf, &params.PRF) {
			return params, false
		}
	}
	return params, len(rest) == 0
}

func decryptPKCS8(der []byte, passphrase string) ([]byte, bool) {
	var encryptionRaw, kdfRaw, cipherRaw asn1.RawValue
	var data, iv []byte
	var encryption, kdf, scheme pkix.AlgorithmIdentifier
	if !derFields(der, &encryptionRaw, &data) || !parseIdentifier(encryptionRaw, &encryption) ||
		!encryption.Algorithm.Equal(oidPBES2) || !derFields(encryption.Parameters.FullBytes, &kdfRaw, &cipherRaw) ||
		!parseIdentifier(kdfRaw, &kdf) || !kdf.Algorithm.Equal(oidPBKDF2) || !parseIdentifier(cipherRaw, &scheme) {
		return nil, false
	}
	// Triple DES is supported only for importing existing PKCS#8 keys.
	// All new encrypted keys use AES-256-CBC.
	newCipher, blockSize := aes.NewCipher, aes.BlockSize
	keyLen := aesKeyLength(scheme.Algorithm)
	if scheme.Algorithm.Equal(oidTripleDESCBC) {
		newCipher, blockSize, keyLen = des.NewTripleDESCipher, des.BlockSize, 24
	}
	rest, err := asn1.Unmarshal(scheme.Parameters.FullBytes, &iv)
	if err != nil || len(rest) != 0 || len(iv) != blockSize || len(data) == 0 || len(data)%blockSize != 0 {
		return nil, false
	}
	p, ok := parseKDF(kdf.Parameters.FullBytes)
	if !ok || keyLen == 0 || (p.KeyLength != 0 && p.KeyLength != keyLen) ||
		len(p.Salt) == 0 || p.Iterations < 1 || p.Iterations > maxPBES2Iterations {
		return nil, false
	}
	hashNew := pbkdf2Hash(p.PRF)
	if hashNew == nil {
		return nil, false
	}
	key, err := pbkdf2.Key(hashNew, passphrase, p.Salt, p.Iterations, keyLen)
	if err != nil {
		return nil, false
	}
	defer clear(key)
	block, err := newCipher(key)
	if err != nil {
		return nil, false
	}
	plain := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data)
	padding := int(plain[len(plain)-1])
	valid := subtle.ConstantTimeLessOrEq(1, padding) & subtle.ConstantTimeLessOrEq(padding, blockSize)
	for i := 1; i <= blockSize; i++ {
		required := subtle.ConstantTimeLessOrEq(i, padding)
		matches := subtle.ConstantTimeByteEq(plain[len(plain)-i], byte(padding))
		valid &= (1 - required) | matches
	}
	if valid != 1 {
		clear(plain)
		return nil, false
	}
	clear(plain[len(plain)-padding:])
	return plain[:len(plain)-padding], true
}

func aesKeyLength(oid asn1.ObjectIdentifier) int {
	switch {
	case oid.Equal(oidAES128CBC):
		return 16
	case oid.Equal(oidAES192CBC):
		return 24
	case oid.Equal(oidAES256CBC):
		return 32
	}
	return 0
}

func pbkdf2Hash(prf pkix.AlgorithmIdentifier) func() hash.Hash {
	if len(prf.Parameters.FullBytes) > 0 &&
		(prf.Parameters.Class != asn1.ClassUniversal || prf.Parameters.Tag != asn1.TagNull ||
			prf.Parameters.IsCompound || len(prf.Parameters.Bytes) != 0) {
		return nil
	}
	switch {
	case len(prf.Algorithm) == 0, prf.Algorithm.Equal(oidHMACSHA1):
		return sha1.New
	case prf.Algorithm.Equal(oidHMACSHA256):
		return sha256.New
	case prf.Algorithm.Equal(oidHMACSHA384):
		return sha512.New384
	case prf.Algorithm.Equal(oidHMACSHA512):
		return sha512.New
	}
	return nil
}

func encryptPKCS8(der []byte, passphrase string) ([]byte, error) {
	salt := make([]byte, 16)
	iv := make([]byte, aes.BlockSize)
	for _, b := range [][]byte{salt, iv} {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
	}
	padding := aes.BlockSize - len(der)%aes.BlockSize
	plain := make([]byte, len(der)+padding)
	copy(plain, der)
	copy(plain[len(der):], bytes.Repeat([]byte{byte(padding)}, padding))
	defer clear(plain)
	return encodePBES2(plain, passphrase, salt, iv, pbes2Iterations, oidHMACSHA256, oidAES256CBC)
}

func encodePBES2(padded []byte, passphrase string, salt, iv []byte, iterations int, prf, scheme asn1.ObjectIdentifier) ([]byte, error) {
	prfID := pkix.AlgorithmIdentifier{Algorithm: prf}
	if len(prf) != 0 {
		prfID.Parameters = asn1.NullRawValue
	}
	key, err := pbkdf2.Key(pbkdf2Hash(prfID), passphrase, salt, iterations, aesKeyLength(scheme))
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	data := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, padded)
	kdf, err := asn1.Marshal(pbkdf2Parameters{Salt: salt, Iterations: iterations, PRF: prfID})
	if err != nil {
		return nil, err
	}
	cipherParams, err := asn1.Marshal(iv)
	if err != nil {
		return nil, err
	}
	params, err := asn1.Marshal(pbes2Parameters{
		KDF:    pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdf}},
		Cipher: pkix.AlgorithmIdentifier{Algorithm: scheme, Parameters: asn1.RawValue{FullBytes: cipherParams}},
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(encryptedPrivateKey{
		Encryption: pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: params}},
		Data:       data,
	})
}
