package jwtauth

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	ct "github.com/bowerbird-si/laravel-go-jwt-auth/internal/conformtest"
)

const conformanceData = "testdata"

func TestConformanceConfigDefaults(t *testing.T) {
	cfg := DefaultConfig()
	defaults := ct.Fields{
		"secret": nil, "keys": ct.Fields{"public": nil, "private": nil, "passphrase": nil},
		"ttl": *cfg.TTL / time.Minute, "refresh_ttl": *cfg.RefreshTTL / time.Minute,
		"refresh_iat": cfg.RefreshIAT, "algo": cfg.Algorithm, "required_claims": cfg.RequiredClaims,
		"persistent_claims": cfg.PersistentClaims, "lock_subject": cfg.LockSubject,
		"leeway": cfg.Leeway / time.Second, "blacklist_enabled": cfg.BlacklistEnabled,
		"blacklist_grace_period": cfg.BlacklistGracePeriod / time.Second,
		"decrypt_cookies":        (Cookies{}).Decrypt != nil, "cookie_key_name": parserKey((Cookies{}).Key),
	}
	ct.Run(t, conformanceData, "config-defaults.json", func(t *testing.T, tc ct.Case, _ time.Time, _ ct.Fields) {
		key := tc.In.Text("key")
		tc.Want.Match(t, ct.Fields{"key": key})
		switch key {
		case "secret", "keys":
			// Core receives a single constructed KeySet. The adapter exposes the
			// individual secret and PEM settings.
			ct.Equal(t, "default KeySet is absent", cfg.Keys == nil, true)
		case "show_black_list_exception":
			// Go always rejects blacklisted tokens when revocation is enabled.
			manager := conformanceManager(t, cfg, time.Unix(1, 0), nil)
			ctx := t.Context()
			token, err := manager.Issue(ctx, testSubject("42"), WithIssuer("fixture"))
			ct.OK(t, err)
			ct.OK(t, manager.Invalidate(ctx, token.Raw(), false))
			_, err = manager.Decode(ctx, token.Raw())
			ct.ErrorIs(t, err, ErrTokenBlacklisted)
			tc.Want.Match(t, ct.Fields{"default": true})
			return
		case "providers":
			// Go uses typed keys and storage. PHP class names are oracle metadata.
			ct.Equal(t, "default storage override is absent", cfg.Storage == nil, true)
			tc.Want.Match(t, ct.Fields{"default": ct.Fields{
				"jwt":     `PHPOpenSourceSaver\JWTAuth\Providers\JWT\Lcobucci`,
				"auth":    `PHPOpenSourceSaver\JWTAuth\Providers\Auth\Illuminate`,
				"storage": `PHPOpenSourceSaver\JWTAuth\Providers\Storage\Illuminate`,
			}})
			return
		}
		value, ok := defaults[key]
		if !ok {
			t.Fatalf("unhandled config key %q", key)
		}
		tc.Want.Match(t, ct.Fields{"default": value})
	})
}

func conformanceKeys(t *testing.T, keys ct.Fields, algo Algorithm, ref string, verifyOnly bool) (*KeySet, error) {
	t.Helper()
	if algo.IsSymmetric() {
		secret := keys.Object("hmac").Text(ref)
		if secret == "" {
			t.Fatalf("missing fixture HMAC key %q", ref)
		}
		return NewSymmetricKeySet(algo, []byte(secret))
	}
	material := keys.Object(ref)
	if ref == "ed25519_alt" {
		material = ct.Fields{"public_pem": keys.Object("ed25519").Text("alt_public_pem")}
	}
	if material == nil {
		t.Fatalf("missing fixture PEM key %q", ref)
	}
	private := material.Text("private_pem")
	if verifyOnly {
		private = ""
	}
	return NewAsymmetricKeySetFromPEM(algo, []byte(private), []byte(material.Text("public_pem")), material.Text("passphrase"))
}

func TestConformanceSigning(t *testing.T) {
	var keys ct.Fields
	ct.Load(t, conformanceData+"/cases/keys.json", &keys)
	ct.Run(t, conformanceData, "signing.json", func(t *testing.T, tc ct.Case, now time.Time, base ct.Fields) {
		in, want := tc.In, tc.Want
		algo, ref := Algorithm(in.Text("algo")), in.Text("key_ref")
		claims := maps.Clone(base)
		maps.Copy(claims, in.Object("extra_claims"))
		switch tc.Kind {
		case "encode_decode", "encode_decode_ecdsa", "encode_decode_eddsa", "encode_decode_custom":
			signing, err := conformanceKeys(t, keys, algo, ref, false)
			ct.OK(t, err)
			verification, err := conformanceKeys(t, keys, algo, ref, true)
			ct.OK(t, err)
			cfg := DefaultConfig()
			cfg.Algorithm, cfg.Keys, cfg.Clock = algo, verification, func() time.Time { return now }
			manager, err := NewManager(cfg)
			ct.OK(t, err)
			check := func(label, raw string) *Payload {
				t.Helper()
				payload, err := manager.Decode(t.Context(), raw)
				ct.OK(t, err)
				ct.Equal(t, label+" claims", payload.Claims(), want["decoded_claims"])
				header := want.Object("header")
				if header == nil {
					header = ct.Fields{"typ": "JWT", "alg": algo}
				}
				h := payload.Header()
				ct.Equal(t, label+" header", ct.Fields{"typ": h.Typ, "alg": h.Alg}, header)
				if _, ok := want["signature_bytes"]; ok {
					parts := strings.Split(raw, ".")
					sig, err := base64.RawURLEncoding.DecodeString(parts[2])
					ct.OK(t, err)
					ct.Equal(t, label+" signature width", len(sig), want["signature_bytes"])
				}
				return payload
			}
			reference := want.Text("token")
			if tc.Kind == "encode_decode_ecdsa" {
				reference = keys.Object("reference_ecdsa_tokens").Text(string(algo))
				want.Match(t, ct.Fields{"reference_token_verified": true, "fresh_roundtrip_verified": true,
					"expected_sig_bytes": in["expected_sig_bytes"]})
			}
			check("PHP reference", reference)
			cfg.Keys = signing
			issuer, err := NewManager(cfg)
			ct.OK(t, err)
			fresh, err := issuer.Encode(claims)
			ct.OK(t, err)
			payload := check("Go round trip", fresh.Raw())
			if in.Bool("deterministic_sig") {
				// Compact tokens may use different JSON member order in PHP and Go.
				repeated, err := issuer.Encode(claims)
				ct.OK(t, err)
				if repeated.Raw() != fresh.Raw() {
					t.Fatal("signing the same Go claims twice produced different tokens")
				}
			}
			if tc.Kind == "encode_decode_custom" {
				audience, ok := payload.Audience()
				ct.Equal(t, "has audience", ok, true)
				ct.Equal(t, "audience accessor", audience, want.Object("decoded_claims")["aud"])
			}
		case "decode_mismatch", "tampered_payload", "alg_none", "alg_confusion_hs_with_rsa_pub":
			raw := want.Text("token")
			verifyAlgo, verifyRef := Algorithm(in.Text("verify_algo")), in.Text("verify_key_ref")
			if tc.Kind == "tampered_payload" {
				verifyAlgo, verifyRef = algo, ref
			}
			signAlgo, signRef := Algorithm(in.Text("sign_algo")), in.Text("sign_key_ref")
			if tc.Kind == "decode_mismatch" {
				signing, err := conformanceKeys(t, keys, signAlgo, signRef, false)
				ct.OK(t, err)
				token, err := SignClaims(signing, base)
				ct.OK(t, err)
				raw = token.Raw()
			}
			verification, err := conformanceKeys(t, keys, verifyAlgo, verifyRef, true)
			ct.OK(t, err)
			_, decoded, err := VerifyAndDecode(verification, raw, 0)
			want.Match(t, ct.Fields{"verified": err == nil})
			ct.ErrorIs(t, err, ErrTokenInvalid)
			ct.Equal(t, "PHP error category", want["exception_class"], "TokenInvalidException")
			ct.Equal(t, "claims returned for rejected token", decoded == nil, true)
		case "weak_key", "secret_missing", "unknown_algo":
			var err error
			category := "JWTException"
			expected := ErrInvalidConfig
			switch tc.Kind {
			case "weak_key":
				_, err = conformanceKeys(t, keys, algo, ref, false)
			case "secret_missing":
				_, err = SignClaims(nil, base)
				category = "SecretMissingException"
			case "unknown_algo":
				_, err = NewSymmetricKeySet(algo, nil)
				expected = ErrInvalidAlgorithm
			}
			want.Match(t, ct.Fields{"accepted": err == nil, "exception_class": category})
			ct.ErrorIs(t, err, expected)
		default:
			t.Fatalf("unhandled signing case %q", tc.Kind)
		}
	})
}

func conformanceManager(t *testing.T, cfg Config, now time.Time, clock Clock) *Manager {
	t.Helper()
	if cfg.Keys == nil {
		cfg.Keys = testKeys(t)
	}
	if clock == nil {
		clock = func() time.Time { return now }
	}
	cfg.Clock = clock
	manager, err := NewManager(cfg)
	ct.OK(t, err)
	return manager
}

type conformanceSubject struct {
	model  string
	claims ct.Fields
}

func (s conformanceSubject) JWTIdentifier() string           { return "42" }
func (s conformanceSubject) JWTSubjectModel() string         { return s.model }
func (s conformanceSubject) JWTCustomClaims() map[string]any { return s.claims }

func TestConformanceClaimsAndValidation(t *testing.T) {
	ct.Run(t, conformanceData, "claims-and-validation.json", func(t *testing.T, tc ct.Case, now time.Time, _ ct.Fields) {
		in, want := tc.In, tc.Want
		switch tc.Kind {
		case "token_structure":
			token, err := ParseToken(in.Text("token"))
			want.Match(t, ct.Fields{"valid": err == nil})
			if want.Bool("valid") {
				ct.OK(t, err)
				want.Match(t, ct.Fields{"token": token.Raw(), "exception_class": nil})
			} else {
				ct.ErrorIs(t, err, ErrTokenInvalid)
				want.Match(t, ct.Fields{"exception_class": "TokenInvalidException"})
			}
		case "factory_defaults", "factory_custom_override":
			cfg := DefaultConfig()
			cfg.TTL = in.Duration("ttl", time.Minute)
			if cfg.TTL == nil {
				// The PHP oracle removes exp from required_claims for this case.
				cfg.RequiredClaims = slices.DeleteFunc(cfg.RequiredClaims, func(name string) bool { return name == "exp" })
			}
			m := conformanceManager(t, cfg, now, nil)
			ctx := t.Context()
			issue := func() *Payload {
				t.Helper()
				token, err := m.Issue(ctx, conformanceSubject{"TestUser", in.Object("subject_claims")},
					WithIssuer(in.Text("request_url")), WithIssueClaims(in.Object("inline_claims")))
				ct.OK(t, err)
				p, err := m.Decode(ctx, token.Raw())
				ct.OK(t, err)
				return p
			}
			payload := issue()
			claims := payload.Claims()
			if tc.Kind == "factory_custom_override" {
				want.Match(t, ct.Fields{"role": claims["role"], "tenant": claims["tenant"], "sub": claims["sub"],
					"prv": claims["prv"], "expected_prv": SubjectModelHash("TestUser")})
				return
			}
			id, ok := payload.JWTID()
			ct.Equal(t, "has jti", ok, true)
			another, _ := issue().JWTID()
			want.Match(t, ct.Fields{
				"iss": claims["iss"], "iat": claims["iat"], "nbf": claims["nbf"],
				"exp": claims["exp"], "has_exp": payload.Has("exp"), "sub": claims["sub"],
				"jti_length": len(id), "jti_alphanumeric": regexp.MustCompile(`^[a-zA-Z0-9]+$`).MatchString(id),
				"jti_unique": id != another,
			})
		case "payload_validate":
			cfg := ValidatorConfig{
				RequiredClaims: in.Strings("required_claims"), Leeway: time.Duration(in.Int("leeway")) * time.Second,
				RefreshTTL: in.Duration("refresh_ttl", time.Minute),
			}
			refresh := in.Bool("refresh_flow")
			payload, err := ValidatePayload(in.Object("claims"), Header{}, cfg, time.Unix(in.Int("now"), 0), refresh)
			want.Match(t, ct.Fields{"valid": err == nil, "refresh_flow": refresh})
			if want.Bool("valid") {
				ct.OK(t, err)
				ct.Equal(t, "validated claims", payload.Claims(), in["claims"])
				want.Match(t, ct.Fields{"exception_class": nil})
				return
			}
			expected := map[string]error{
				"Invalid value provided for claim [iat]":             ErrTokenIssuedInFuture,
				"Not Before (nbf) timestamp cannot be in the future": ErrTokenNotYetValid,
				"Token has expired":                                  ErrTokenExpired,
				"Token has expired and can no longer be refreshed":   ErrTokenRefreshExpired,
				"JWT payload does not contain the required claims":   ErrTokenInvalid,
			}[want.Text("exception_message")]
			if expected == nil {
				t.Fatalf("unhandled validation error %q", want.Text("exception_message"))
			}
			ct.ErrorIs(t, err, expected)
			ct.Equal(t, "no rejected payload", payload == nil, true)
		case "subject_lock":
			modelA, modelB := in.Text("model_a"), in.Text("model_b")
			hash := SubjectModelHash(modelA)
			cfg := ValidatorConfig{RequiredClaims: []string{}}
			locked, err := ValidatePayload(ct.Fields{"prv": hash}, Header{}, cfg, now, false)
			ct.OK(t, err)
			unlocked, err := ValidatePayload(nil, Header{}, cfg, now, false)
			ct.OK(t, err)
			want.Match(t, ct.Fields{"model_a_sha1": hash, "model_b_sha1": SubjectModelHash(modelB),
				"match_same_model": locked.CheckSubjectModel(modelA), "match_other_model": locked.CheckSubjectModel(modelB),
				"match_when_prv_absent": unlocked.CheckSubjectModel(modelB)})
		case "payload_matches":
			// This fixture compares a numeric subject after decoding a signed payload.
			issued := in.Int("now")
			claims := ct.Fields{"sub": int64(42), "jti": "jti-m1", "role": "admin", "iss": "https://api.example.test", "iat": issued, "nbf": issued, "exp": issued + 60}
			m := conformanceManager(t, DefaultConfig(), time.Unix(issued, 0), nil)
			token, err := m.Encode(claims)
			ct.OK(t, err)
			payload, err := m.Decode(t.Context(), token.Raw())
			ct.OK(t, err)
			loose := ct.Fields{"sub": "42"}
			want.Match(t, ct.Fields{
				"has_sub": payload.Has("sub"), "has_missing": payload.Has("nope"),
				"matches_loose_int_str": payload.Matches(loose), "matches_strict_int_str": payload.MatchesStrict(loose),
				"matches_strict_exact": payload.MatchesStrict(ct.Fields{"sub": json.Number("42"), "role": "admin"}),
				"matches_empty":        payload.Matches(nil), "immutable_exception": "PayloadException",
			})
			// PHP raises on mutation. Go's Claims method returns an independent snapshot.
			payload.Claims()["sub"] = "99"
			sub, ok := payload.GetInt64("sub")
			ct.Equal(t, "immutable subject present", ok, true)
			ct.Equal(t, "immutable subject", sub, claims["sub"])
		default:
			t.Fatalf("unhandled claims case %q", tc.Kind)
		}
	})
}

func TestConformanceManagerAndBlacklist(t *testing.T) {
	ct.Run(t, conformanceData, "manager-and-blacklist.json", func(t *testing.T, tc ct.Case, now time.Time, _ ct.Fields) {
		in, want := tc.In, tc.Want
		clock := func() time.Time { return now }
		store := NewMemoryStorage(clock)
		cfg := DefaultConfig()
		cfg.Storage = store
		cfg.DefaultIssuer = "https://api.example.test"
		cfg.BlacklistEnabled = tc.Kind != "invalidate_disabled"
		cfg.BlacklistGracePeriod = time.Duration(in.Int("grace_period")) * time.Second
		cfg.RefreshIAT, cfg.PersistentClaims = in.Bool("refresh_iat"), in.Strings("persistent_claims")
		switch tc.Kind {
		case "no_exp_forever":
			cfg.TTL = nil
			cfg.RequiredClaims = slices.DeleteFunc(cfg.RequiredClaims, func(name string) bool { return name == "exp" })
		case "ttl_calculation":
			cfg.TTL = in.Duration("ttl_minutes", time.Minute)
			cfg.RefreshTTL = in.Duration("refresh_ttl_minutes", time.Minute)
		case "refresh_expired_window":
			cfg.RefreshTTL = Minutes(120)
		}
		manager := conformanceManager(t, cfg, now, clock)
		ctx := t.Context()
		token, err := manager.Issue(ctx, conformanceSubject{"TestUser", ct.Fields{"tenant": "acme", "ephemeral": "drop-me"}})
		ct.OK(t, err)
		payload, err := manager.Decode(ctx, token.Raw())
		ct.OK(t, err)
		blacklist := manager.Blacklist()
		jti, ok := payload.JWTID()
		ct.Equal(t, "has jti", ok, true)
		has := func(p *Payload) bool {
			t.Helper()
			yes, err := blacklist.Has(ctx, p)
			ct.OK(t, err)
			return yes
		}
		entry := func() BlacklistEntry {
			t.Helper()
			e, ok, err := store.Get(ctx, jti)
			ct.OK(t, err)
			if !ok {
				t.Fatal("blacklist entry not stored")
			}
			return e
		}
		value := func(e BlacklistEntry) any {
			if e.Forever {
				return "forever"
			}
			return ct.Fields{"valid_until": e.ValidUntil}
		}

		switch tc.Kind {
		case "invalidate":
			ct.OK(t, manager.Invalidate(ctx, token.Raw(), in.Bool("force_forever")))
			now = now.Add(time.Duration(in.Int("check_offset_secs")) * time.Second)
			_, err := manager.Decode(ctx, token.Raw())
			ct.ErrorIs(t, err, ErrTokenBlacklisted)
			want.Match(t, ct.Fields{"decoded_after_invalidate": err == nil,
				"exception_class": "TokenBlacklistedException", "stored_value": value(entry())})
		case "invalidate_disabled":
			ct.ErrorIs(t, manager.Invalidate(ctx, token.Raw(), false), ErrBlacklistDisabled)
			want.Match(t, ct.Fields{"exception_class": "JWTException"})
			_, err := manager.Decode(ctx, token.Raw())
			ct.OK(t, err)
		case "show_blacklist_exception_false":
			// PHP can return the revoked subject. Go rejects it by default.
			ct.OK(t, manager.Invalidate(ctx, token.Raw(), false))
			decoded, err := manager.Decode(ctx, token.Raw())
			ct.ErrorIs(t, err, ErrTokenBlacklisted)
			ct.Equal(t, "revoked payload not returned", decoded == nil, true)
			// Exercise Manager::decode(token, checkBlacklist) using Go's explicit
			// per-call option to establish that revocation caused the rejection.
			decoded, err = manager.Decode(ctx, token.Raw(), WithSkipBlacklist())
			ct.OK(t, err)
			sub, _ := decoded.Subject()
			want.Match(t, ct.Fields{"decoded_sub": sub})
		case "grace_period":
			ct.OK(t, manager.Invalidate(ctx, token.Raw(), false))
			now = now.Add(time.Duration(in.Int("check_offset_secs")) * time.Second)
			_, err := manager.Decode(ctx, token.Raw())
			var category any
			if want.Bool("blacklisted") {
				ct.ErrorIs(t, err, ErrTokenBlacklisted)
				category = "TokenBlacklistedException"
			} else {
				ct.OK(t, err)
			}
			want.Match(t, ct.Fields{"blacklisted": has(payload), "decode_ok": err == nil, "exception_class": category})
		case "grace_idempotent":
			start := now
			ct.OK(t, manager.Invalidate(ctx, token.Raw(), false))
			first := entry()
			now = start.Add(time.Duration(in.Int("second_add_offset_secs")) * time.Second)
			ct.OK(t, manager.Invalidate(ctx, token.Raw(), false))
			second := entry()
			now = start.Add(time.Duration(in.Int("check_offset_secs")) * time.Second)
			want.Match(t, ct.Fields{"first_valid_until": first.ValidUntil, "second_valid_until": second.ValidUntil,
				"extended": second.ValidUntil > first.ValidUntil, "blacklisted_at_original_deadline": has(payload)})
		case "no_exp_forever", "ttl_calculation":
			added, _, err := blacklist.Add(ctx, payload)
			ct.OK(t, err)
			ct.Equal(t, "new revocation", added, true)
			e := entry()
			stored := store.entries[jti]
			var minutes any
			if !stored.expiry.IsZero() {
				minutes = stored.expiry.Sub(now) / time.Minute
			}
			want.Match(t, ct.Fields{"stored_minutes": minutes})
			if tc.Kind == "no_exp_forever" {
				want.Match(t, ct.Fields{"stored_value": value(e), "blacklisted_immediately": has(payload)})
			}
		case "remove_and_clear":
			otherToken, err := manager.Issue(ctx, testSubject("43"))
			ct.OK(t, err)
			other, err := manager.Decode(ctx, otherToken.Raw())
			ct.OK(t, err)
			for _, p := range []*Payload{payload, other} {
				_, _, err := blacklist.Add(ctx, p)
				ct.OK(t, err)
			}
			state := func() []bool { return []bool{has(payload), has(other)} }
			want.Match(t, ct.Fields{"has_before": state()})
			removed, err := blacklist.Remove(ctx, payload)
			ct.OK(t, err)
			want.Match(t, ct.Fields{"removed_p1": removed, "has_after_remove": state()})
			ct.OK(t, blacklist.Clear(ctx))
			want.Match(t, ct.Fields{"has_after_clear": state()})
		case "refresh":
			now = now.Add(time.Duration(in.Int("refresh_offset_secs")) * time.Second)
			options := []RefreshOption{WithRefreshClaims(in.Object("extra_claims"))}
			if in.Bool("reset_claims") {
				options = append(options, WithResetClaims())
			}
			replacement, err := manager.Refresh(ctx, token.Raw(), options...)
			ct.OK(t, err)
			p, err := manager.Decode(ctx, replacement.Raw())
			ct.OK(t, err)
			newClaims := p.Claims()
			oldIAT, _ := payload.IssuedAt()
			newJTI, _ := p.JWTID()
			want.Match(t, ct.Fields{
				"orig_iat": oldIAT, "refresh_time": now.Unix(), "new_sub": newClaims["sub"],
				"new_iat": newClaims["iat"], "new_nbf": newClaims["nbf"], "new_exp": newClaims["exp"],
				"new_jti_differs": newJTI != "" && newJTI != jti, "persisted_tenant": newClaims["tenant"],
				"dropped_ephemeral": !p.Has("ephemeral"), "extra_role": newClaims["role"],
				"old_token_blacklisted": has(payload), "old_token_decode_exception": "TokenExpiredException",
			})
			_, err = manager.Decode(ctx, token.Raw())
			ct.ErrorIs(t, err, ErrTokenExpired)
		case "refresh_blacklisted":
			ct.OK(t, manager.Invalidate(ctx, token.Raw(), false))
			replacement, err := manager.Refresh(ctx, token.Raw())
			ct.ErrorIs(t, err, ErrTokenBlacklisted)
			ct.Equal(t, "replacement absent", replacement.Raw() == "", true)
			want.Match(t, ct.Fields{"exception_class": "TokenBlacklistedException"})
		case "refresh_expired_window":
			now = now.Add(*cfg.RefreshTTL + time.Second)
			replacement, err := manager.Refresh(ctx, token.Raw())
			ct.ErrorIs(t, err, ErrTokenRefreshExpired)
			ct.Equal(t, "replacement absent", replacement.Raw() == "", true)
			want.Match(t, ct.Fields{"exception_class": "TokenExpiredException"})
		default:
			t.Fatalf("unhandled manager case %q", tc.Kind)
		}
	})
}

func TestConformanceHTTPParsers(t *testing.T) {
	ct.Run(t, conformanceData, "http-parsers.json", func(t *testing.T, tc ct.Case, _ time.Time, _ ct.Fields) {
		in, want := tc.In, tc.Want
		r := in.Request()
		key := in.Text("key")
		chain := Chain{AuthHeaders{}, QueryString{}, InputSource{}, Cookies{}}
		var parser RequestParser
		switch tc.Kind {
		case "auth_headers":
			parser = AuthHeaders{Header: in.Text("header_name"), Prefix: in.Text("prefix")}
		case "query_string":
			parser = QueryString{Key: key}
		case "input_source":
			parser = InputSource{Key: key}
		case "cookies":
			ct.Equal(t, "plain cookie case", in.Bool("decrypt"), false)
			parser = Cookies{Key: key}
		case "route_params":
			// The core chain leaves routing to the Laravel adapter.
			raw, err := chain.Parse(r)
			ct.ErrorIs(t, err, ErrTokenAbsent)
			ct.Equal(t, "token absent from core sources", raw == "", true)
			return
		case "chain":
			want.Match(t, ct.Fields{"has_token": chain.HasToken(r)})
			parser = chain
		default:
			t.Fatalf("unhandled HTTP parser case %q", tc.Kind)
		}
		raw, err := parser.Parse(r)
		if want["parsed"] == nil {
			ct.ErrorIs(t, err, ErrTokenAbsent)
			ct.Equal(t, "absent token is empty", raw == "", true)
		} else {
			ct.OK(t, err)
			want.Match(t, ct.Fields{"parsed": raw})
		}
	})
}
