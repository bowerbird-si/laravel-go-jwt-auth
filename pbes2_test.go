package jwtauth

import (
	"bytes"
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestEncryptedPEM(t *testing.T) {
	passphrase, err := GenerateSecret(32)
	if err != nil {
		t.Fatal(err)
	}
	private, public, err := GenerateKeyPair(EdDSA, WithPassphrase(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	if block, _ := pem.Decode(private); block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatal("missing encrypted PKCS#8 PEM header")
	}
	key, err := NewAsymmetricKeySetFromPEM(EdDSA, private, public, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewAsymmetricKeySetFromPEM(EdDSA, nil, public, "", WithVerificationKeyringPEM(map[string][]byte{"active": public}))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewAsymmetricKeySetFromPEM(EdDSA, private, nil, passphrase, WithSigningKeyID("active"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := SignClaims(signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, keys := range []*KeySet{key, verifier} {
		if _, _, err := VerifyAndDecode(keys, token.Raw(), 0); err != nil {
			t.Fatal(err)
		}
	}
	wrong, err := GenerateSecret(32)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAsymmetricKeySetFromPEM(EdDSA, private, public, wrong); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("wrong passphrase accepted")
	}
}

func TestPBES2VariantsAndStrictPadding(t *testing.T) {
	private, public, err := GenerateKeyPair(EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(private)
	salt := testSecret(t, 16)
	iv := testSecret(t, aes.BlockSize)
	passphrase, err := GenerateSecret(32)
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(block.Bytes)%aes.BlockSize
	plain := append(bytes.Clone(block.Bytes), bytes.Repeat([]byte{byte(pad)}, pad)...)
	for _, prf := range []asn1.ObjectIdentifier{nil, oidHMACSHA1, oidHMACSHA256, oidHMACSHA384, oidHMACSHA512} {
		for _, aesOID := range []asn1.ObjectIdentifier{oidAES128CBC, oidAES192CBC, oidAES256CBC} {
			der, err := encodePBES2(plain, passphrase, salt, iv, 1024, prf, aesOID)
			if err != nil {
				t.Fatal(err)
			}
			encrypted := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
			if _, err := NewAsymmetricKeySetFromPEM(EdDSA, encrypted, public, passphrase); err != nil {
				t.Fatalf("PRF %v cipher %v: %v", prf, aesOID, err)
			}
		}
	}
	for _, bad := range [][]byte{
		bytes.Clone(plain),
		append(bytes.Clone(plain[:len(plain)-1]), 0),
		append(bytes.Clone(plain[:len(plain)-1]), aes.BlockSize+1),
	} {
		if bytes.Equal(bad, plain) {
			bad[len(bad)-2] ^= 1
		}
		der, err := encodePBES2(bad, passphrase, salt, iv, 1024, oidHMACSHA256, oidAES256CBC)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := decryptPKCS8(der, passphrase); ok {
			t.Fatal("accepted invalid PKCS#7 padding")
		}
	}
}

func TestPEMKeyFormats(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPrivate := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	rsaPublic := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)})
	if _, err := NewAsymmetricKeySetFromPEM(RS256, rsaPrivate, rsaPublic, ""); err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	ecPrivate := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	if _, err := NewAsymmetricKeySetFromPEM(ES256, ecPrivate, nil, ""); err != nil {
		t.Fatal(err)
	}
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(1, 0), NotAfter: time.Unix(10, 0)}
	certDER, err := x509.CreateCertificate(rand.Reader, cert, cert, edPublic, edPrivate)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if _, err := NewAsymmetricKeySetFromPEM(EdDSA, nil, certPEM, ""); err != nil {
		t.Fatal(err)
	}
	rsaPublic = append(rsaPublic, certPEM...)
	if _, err := NewAsymmetricKeySetFromPEM(RS256, nil, rsaPublic, ""); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("accepted multiple PEM blocks as a single key")
	}
}
