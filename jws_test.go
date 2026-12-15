package jwtauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func testSecret(t testing.TB, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	return data
}

func testKeys(t testing.TB, opts ...KeySetOption) *KeySet {
	t.Helper()
	keys, err := NewSymmetricKeySet(HS256, testSecret(t, 32), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func testSigned(t testing.TB, keys *KeySet, header, payload string) string {
	t.Helper()
	input := strictBase64URL.EncodeToString([]byte(header)) + "." + strictBase64URL.EncodeToString([]byte(payload))
	return testCompact(t, keys, input)
}

func testCompact(t testing.TB, keys *KeySet, input string) string {
	t.Helper()
	sig, err := sign(keys, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + strictBase64URL.EncodeToString(sig)
}

func TestAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []Algorithm{HS256, HS384, HS512, RS256, RS384, RS512, ES256, ES384, ES512, EdDSA} {
		t.Run(string(algorithm), func(t *testing.T) {
			got, err := ParseAlgorithm(algorithm.String())
			if err != nil || got != algorithm {
				t.Fatalf("parse algorithm: %v", err)
			}
			var signer, verifier *KeySet
			var width int
			switch {
			case algorithm.IsSymmetric():
				width = algorithm.MinSecretBytes()
				signer, err = NewSymmetricKeySet(algorithm, testSecret(t, width))
				verifier = signer
			case isRSA(algorithm):
				width = rsaKey.Size()
				signer, err = NewAsymmetricKeySet(algorithm, rsaKey, nil)
				if err != nil {
					t.Fatal(err)
				}
				verifier, err = NewAsymmetricKeySet(algorithm, nil, &rsaKey.PublicKey)
			default:
				switch algorithm {
				case ES256:
					width = 64
				case ES384:
					width = 96
				case ES512:
					width = 132
				case EdDSA:
					width = 64
				}
				private, public, genErr := GenerateKeyPair(algorithm)
				if genErr != nil {
					t.Fatal(genErr)
				}
				signer, err = NewAsymmetricKeySetFromPEM(algorithm, private, public, "")
				if err != nil {
					t.Fatal(err)
				}
				verifier, err = NewAsymmetricKeySetFromPEM(algorithm, nil, public, "")
			}
			if err != nil {
				t.Fatal(err)
			}
			token, err := SignClaims(signer, map[string]any{"sub": int64(9007199254740993), "score": 1.25, "url": "https://example.invalid/<value>"})
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(token.Raw(), ".")
			sig, err := strictBase64URL.DecodeString(parts[2])
			if err != nil || len(sig) != width {
				t.Fatal("wrong wire signature width")
			}
			header, claims, err := VerifyAndDecode(verifier, token.Raw(), 0)
			if err != nil || header.Alg != string(algorithm) || header.Typ != "JWT" ||
				claims["sub"] != int64(9007199254740993) || claims["score"] != 1.25 {
				t.Fatalf("round trip: %v", err)
			}
			payload, _ := strictBase64URL.DecodeString(parts[1])
			if !bytes.Contains(payload, []byte("https://example.invalid/<value>")) {
				t.Fatal("unexpected escaping on the wire")
			}
			sig[len(sig)-1] ^= 1
			bad := strings.Join(parts[:2], ".") + "." + strictBase64URL.EncodeToString(sig)
			if _, _, err := VerifyAndDecode(verifier, bad, 0); !errors.Is(err, ErrTokenInvalid) {
				t.Fatalf("tampered signature: %v", err)
			}
			if verifier != signer {
				if _, err := SignClaims(verifier, nil); !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("verify-only sign: %v", err)
				}
			}
		})
	}
}

func TestKeyValidation(t *testing.T) {
	for _, raw := range []string{"none", "NoNe", "hs256", "PS256", "HS256 ", ""} {
		if _, err := ParseAlgorithm(raw); !errors.Is(err, ErrInvalidAlgorithm) {
			t.Fatalf("accepted algorithm %q", raw)
		}
	}
	for _, algo := range []Algorithm{HS256, HS384, HS512} {
		if _, err := NewSymmetricKeySet(algo, testSecret(t, algo.MinSecretBytes()-1)); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("accepted a weak %s secret", algo)
		}
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAsymmetricKeySet(RS256, weak, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("accepted weak RSA key")
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAsymmetricKeySet(ES256, ec, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("accepted a cross-curve key")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAsymmetricKeySet(EdDSA, nil, pub[:31]); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("accepted a short Ed25519 public key")
	}
	pub[0] ^= 1
	if _, err := NewAsymmetricKeySet(EdDSA, priv, pub); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("accepted a mismatched Ed25519 pair")
	}
	if _, _, err := GenerateKeyPair(RS256, WithRSABits(1024)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("accepted weak generated key size")
	}
	if _, err := GenerateSecret(31); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("accepted short generated secret")
	}
}

func TestKeyIDSelection(t *testing.T) {
	active, retired := testSecret(t, 32), testSecret(t, 32)
	input := map[string]any{"active": active, "retired": retired}
	ring, err := NewSymmetricKeySet(HS256, active, WithSigningKeyID("active"), WithVerificationKeyring(input))
	if err != nil {
		t.Fatal(err)
	}
	old, err := NewSymmetricKeySet(HS256, retired, WithSigningKeyID("retired"))
	if err != nil {
		t.Fatal(err)
	}
	delete(input, "retired")
	clear(active)
	clear(retired)
	for _, issuer := range []*KeySet{ring, old} {
		token, err := SignClaims(issuer, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := VerifyAndDecode(ring, token.Raw(), 0); err != nil {
			t.Fatalf("trusted key failed: %v", err)
		}
	}
	for _, header := range []string{
		`{"alg":"HS256","kid":"../../outside"}`, `{"alg":"HS256"}`,
		`{"alg":"HS256","kid":"active\n"}`, `{"alg":"HS256","kid":null}`, `{"alg":"HS256","kid":42}`,
		`{"alg":"HS256","kid":"retired"}`,
	} {
		raw := testSigned(t, ring, header, "{}")
		if _, _, err := VerifyAndDecode(ring, raw, 0); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("keyring accepted invalid key selection for header %s", header)
		}
	}
	single := testKeys(t, WithRequireKeyID("configured"))
	for _, test := range []struct {
		header string
		valid  bool
	}{
		{`{"alg":"HS256","kid":"configured"}`, true}, {`{"alg":"HS256"}`, false},
		{`{"alg":"HS256","kid":"different"}`, false},
	} {
		raw := testSigned(t, single, test.header, "{}")
		_, _, err := VerifyAndDecode(single, raw, 0)
		if (err == nil) != test.valid {
			t.Fatalf("required kid verification returned %v", err)
		}
	}
	for _, id := range []string{"", "\x00", strings.Repeat("a", 257), "\xff"} {
		if _, err := NewSymmetricKeySet(HS256, testSecret(t, 32), WithSigningKeyID(id)); !errors.Is(err, ErrInvalidConfig) {
			t.Fatal("accepted invalid signing ID")
		}
	}
	if _, err := NewSymmetricKeySet(HS256, testSecret(t, 32), WithVerificationKeyring(map[string]any{"weak": testSecret(t, 31)})); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("accepted a weak keyring secret")
	}
}

func TestStrictJWS(t *testing.T) {
	keys := testKeys(t)
	const header = `{"alg":"HS256"}`
	for _, input := range []struct {
		name, header, payload string
	}{
		{"none", `{"alg":"NoNe"}`, "{}"},
		{"algorithm confusion", `{"alg":"RS256"}`, "{}"},
		{"algorithm type", `{"alg":256}`, "{}"},
		{"critical extension", `{"alg":"HS256","crit":["other"],"other":true}`, "{}"},
		{"empty critical", `{"alg":"HS256","crit":[]}`, "{}"},
		{"critical type", `{"alg":"HS256","crit":null}`, "{}"},
		{"header duplicate", `{"alg":"HS256","\u0061lg":"HS256"}`, "{}"},
		{"header trailing", header + "{}", "{}"},
		{"header array", "[]", "{}"},
		{"payload duplicate", header, `{"sub":"a","sub":"b"}`},
		{"nested duplicate", header, `{"items":[{"x":1,"x":2}]}`},
		{"payload trailing", header, "{} {}"},
		{"payload array", header, "[]"},
		{"payload null", header, "null"},
		{"payload nonfinite", header, `{"iat":1e999}`},
		{"payload invalid UTF-8", header, "{\"x\":\"\xff\"}"},
	} {
		t.Run(input.name, func(t *testing.T) {
			raw := testSigned(t, keys, input.header, input.payload)
			if _, _, err := VerifyAndDecode(keys, raw, 0); !errors.Is(err, ErrTokenInvalid) {
				t.Fatalf("strict JWS check returned %v", err)
			}
		})
	}
	raw := testSigned(t, keys, header, "{}")
	for _, value := range []string{" " + raw, raw + "\n", raw + "=", "a..b", "a.b.c.d", "a.b.+", "a.b./", "a.b."} {
		if _, err := ParseToken(value); !errors.Is(err, ErrTokenInvalid) {
			t.Fatal("malformed compact structure accepted")
		}
	}
	if _, _, err := VerifyAndDecode(keys, raw, len(raw)-1); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("size cap ignored")
	}
	if _, _, err := VerifyAndDecode(keys, raw, len(raw)); err != nil {
		t.Fatal(err)
	}
	oversized := strings.Repeat("a", DefaultMaxTokenBytes) + ".b.c"
	if _, err := ParseToken(oversized); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("default size cap ignored")
	}
	protected := strictBase64URL.EncodeToString([]byte(header))
	noncanonical := testCompact(t, keys, protected+".e31")
	if _, _, err := VerifyAndDecode(keys, noncanonical, 0); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("accepted noncanonical payload padding bits")
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, raw[len(raw)-1])
	noncanonical = raw[:len(raw)-1] + string(alphabet[last|1])
	if _, _, err := VerifyAndDecode(keys, noncanonical, 0); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("accepted noncanonical signature padding bits")
	}
}

func TestRedaction(t *testing.T) {
	secretText, err := GenerateSecret(0)
	if err != nil {
		t.Fatal(err)
	}
	input := []byte(secretText)
	secret := NewSecret(input)
	keys, err := NewSymmetricKeySet(HS256, input)
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	copied := secret.Bytes()
	clear(copied)
	if string(secret.Bytes()) != secretText {
		t.Fatal("secret bytes were aliased")
	}
	token, err := SignClaims(keys, map[string]any{"claim": secretText})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := ValidatePayload(map[string]any{"claim": secretText}, Header{}, ValidatorConfig{RequiredClaims: []string{}}, utcNow(), false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Keys = keys
	cfg.DefaultIssuer = secretText
	manager, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{secret, &secret, keys, *keys, token, &token, payload, *payload, cfg, manager, *manager} {
		var log bytes.Buffer
		slog.New(slog.NewJSONHandler(&log, nil)).Info("format JWT values", "value", v)
		for _, rendered := range []string{fmt.Sprint(v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), log.String()} {
			if strings.Contains(rendered, token.Raw()) || strings.Contains(rendered, secretText) ||
				!strings.Contains(rendered, "REDACTED") && !strings.Contains(rendered, "jwtauth.Payload{claims:1}") {
				t.Fatalf("unsafe formatting for %T", v)
			}
		}
	}
	value, err := json.Marshal(secret)
	if err != nil || string(value) != `"[REDACTED]"` {
		t.Fatal("secret JSON must redact")
	}
}

func TestRSAHMACConfusion(t *testing.T) {
	_, public, err := GenerateKeyPair(RS256)
	if err != nil {
		t.Fatal(err)
	}
	rsaVerifier, err := NewAsymmetricKeySetFromPEM(RS256, nil, public, "")
	if err != nil {
		t.Fatal(err)
	}
	confusedSigner, err := NewSymmetricKeySet(HS256, public)
	if err != nil {
		t.Fatal(err)
	}
	// A signature made with the public key as an HMAC secret must fail
	// regardless of which algorithm the caller declares in the header.
	for _, header := range []string{`{"alg":"HS256"}`, `{"alg":"RS256"}`} {
		raw := testSigned(t, confusedSigner, header, "{}")
		if _, _, err := VerifyAndDecode(rsaVerifier, raw, 0); !errors.Is(err, ErrTokenInvalid) {
			t.Fatal("RSA verifier accepted an HMAC signature")
		}
	}
}

func TestECDSASignatureBounds(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := NewAsymmetricKeySet(ES256, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := SignClaims(keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	end := strings.LastIndexByte(token.Raw(), '.')
	valid, err := strictBase64URL.DecodeString(token.Raw()[end+1:])
	if err != nil {
		t.Fatal(err)
	}
	zeroR, rangeS := bytes.Clone(valid), bytes.Clone(valid)
	clear(zeroR[:32])
	key.Params().N.FillBytes(rangeS[32:])
	for _, signature := range [][]byte{valid[1:], zeroR, rangeS} {
		raw := token.Raw()[:end+1] + strictBase64URL.EncodeToString(signature)
		if _, _, err := VerifyAndDecode(keys, raw, 0); !errors.Is(err, ErrTokenInvalid) {
			t.Fatal("accepted out-of-range or wrong-width ECDSA signature")
		}
	}
}
