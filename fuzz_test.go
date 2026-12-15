package jwtauth

import (
	"crypto/aes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

func FuzzTokenStructure(f *testing.F) {
	f.Add("a.b.c")
	f.Add(" a.b.c")
	f.Add("a..c")
	f.Fuzz(func(t *testing.T, raw string) {
		token, err := ParseToken(raw)
		if err == nil && token.Raw() != raw {
			t.Fatal("parse changed the compact token")
		}
	})
}

func FuzzVerifyAndDecode(f *testing.F) {
	keys := testKeys(f)
	for _, payload := range []string{"{}", `{"duplicate":1,"duplicate":2}`, "null"} {
		f.Add(testSigned(f, keys, `{"alg":"HS256"}`, payload))
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, claims, err := VerifyAndDecode(keys, raw, 0)
		if err == nil && claims == nil {
			t.Fatal("verified payload is not a JSON object")
		}
	})
}

func FuzzSignedPayload(f *testing.F) {
	keys := testKeys(f)
	f.Add(`{"alg":"HS256"}`, "{}")
	f.Add(`{"alg":"HS256","crit":[]}`, `{"sub":42}`)
	f.Fuzz(func(t *testing.T, header, claims string) {
		if len(header) > 1024 || len(claims) > 4096 {
			return
		}
		raw := testSigned(t, keys, header, claims)
		_, _, _ = VerifyAndDecode(keys, raw, 0)
	})
}

func FuzzAuthHeaders(f *testing.F) {
	f.Add("Bearer a.b.c")
	f.Add("Basic fixture, Bearer a.b.c")
	f.Add("Bearer")
	f.Fuzz(func(t *testing.T, raw string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", raw)
		_, _ = (AuthHeaders{}).Parse(r)
	})
}

func FuzzEncryptedPEM(f *testing.F) {
	passphrase, err := GenerateSecret(32)
	if err != nil {
		f.Fatal(err)
	}
	der, err := encodePBES2(testSecret(f, aes.BlockSize), passphrase, testSecret(f, 16), testSecret(f, aes.BlockSize), 10, oidHMACSHA256, oidAES256CBC)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(der)
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 4096 {
			return
		}
		body := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
		_, _ = NewAsymmetricKeySetFromPEM(EdDSA, body, nil, passphrase)
	})
}
