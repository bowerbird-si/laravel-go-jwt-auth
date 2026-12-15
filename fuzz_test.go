package jwtauth

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

const (
	fuzzHMACSecret    = "synthetic-fuzz-only-hmac-key-0001"
	fuzzPEMPassphrase = "synthetic-fuzz-only-pkcs8-passphrase"
)

func FuzzTokenStructure(f *testing.F) {
	f.Fuzz(func(t *testing.T, raw string) {
		token, err := ParseToken(raw)
		if err == nil && token.Raw() != raw {
			t.Fatal("parse changed the compact token")
		}
	})
}

func FuzzVerifyAndDecode(f *testing.F) {
	keys, err := NewSymmetricKeySet(HS256, []byte(fuzzHMACSecret))
	if err != nil {
		f.Fatal(err)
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
	f.Fuzz(func(t *testing.T, header, claims string) {
		if len(header) > 1024 || len(claims) > 4096 {
			return
		}
		raw := testSigned(t, keys, header, claims)
		_, _, _ = VerifyAndDecode(keys, raw, 0)
	})
}

func FuzzAuthHeaders(f *testing.F) {
	f.Fuzz(func(t *testing.T, raw string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", raw)
		_, _ = (AuthHeaders{}).Parse(r)
	})
}

func FuzzEncryptedPEM(f *testing.F) {
	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 4096 {
			return
		}
		body := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
		_, _ = NewAsymmetricKeySetFromPEM(EdDSA, body, nil, fuzzPEMPassphrase)
	})
}

// FuzzRequestSources exercises the HTTP parsers that accept URL, form,
// JSON, multipart and cookie input.
func FuzzRequestSources(f *testing.F) {
	f.Fuzz(func(t *testing.T, mediaType string, raw []byte) {
		if len(raw) > 4096 || len(mediaType) > 256 {
			return
		}
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
		r.Header.Set("Content-Type", mediaType)
		r.Header.Set("Cookie", string(raw))
		r.URL.RawQuery = string(raw)
		for _, parser := range []RequestParser{
			QueryString{}, InputSource{MaxBodyBytes: 4096}, Cookies{},
		} {
			token, err := parser.Parse(r)
			if err == nil && token == "" {
				t.Fatalf("%T returned an empty token without an error", parser)
			}
		}
	})
}
