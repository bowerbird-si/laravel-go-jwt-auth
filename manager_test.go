package jwtauth

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testSubject string

func (s testSubject) JWTIdentifier() string { return string(s) }
func (testSubject) JWTCustomClaims() map[string]any {
	return map[string]any{"role": "reader"}
}
func (testSubject) JWTSubjectModel() string { return "App\\Models\\Account" }

func TestClaimBoundaries(t *testing.T) {
	cfg := ValidatorConfig{RequiredClaims: []string{}, RefreshTTL: DurationPtr(10 * time.Second), Leeway: 2 * time.Second}
	now := time.Unix(100, 999)
	for _, test := range []struct {
		name    string
		claims  map[string]any
		refresh bool
		want    error
	}{
		{"normal boundaries inclusive", map[string]any{"iat": 100, "nbf": 102, "exp": 98}, false, nil},
		{"future iat within leeway", map[string]any{"iat": 101}, false, ErrTokenIssuedInFuture},
		{"nbf outside leeway", map[string]any{"nbf": 103}, false, ErrTokenNotYetValid},
		{"exp outside leeway", map[string]any{"exp": 97}, false, ErrTokenExpired},
		{"fractional expiration", map[string]any{"exp": 97.999}, false, ErrTokenExpired},
		{"fractional issue time", map[string]any{"iat": 100.001}, false, ErrTokenIssuedInFuture},
		{"refresh ignores expiry", map[string]any{"iat": 88, "exp": 0, "nbf": 102}, true, nil},
		{"refresh rejects future nbf", map[string]any{"iat": 88, "exp": 0, "nbf": 103}, true, ErrTokenNotYetValid},
		{"refresh past deadline", map[string]any{"iat": 87}, true, ErrTokenRefreshExpired},
		{"refresh missing iat", map[string]any{}, true, ErrTokenInvalid},
		{"refresh future iat", map[string]any{"iat": 103}, true, ErrTokenIssuedInFuture},
		{"string timestamp", map[string]any{"iat": "100"}, false, ErrInvalidClaim},
		{"bool timestamp", map[string]any{"iat": false}, false, ErrInvalidClaim},
		{"nil timestamp", map[string]any{"iat": nil}, false, ErrInvalidClaim},
		{"nan timestamp", map[string]any{"exp": math.NaN()}, false, ErrInvalidClaim},
		{"infinite timestamp", map[string]any{"nbf": math.Inf(1)}, true, ErrInvalidClaim},
		{"large expiration", map[string]any{"exp": int64(math.MaxInt64)}, false, nil},
		{"extreme past iat", map[string]any{"iat": int64(math.MinInt64)}, true, ErrTokenRefreshExpired},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := ValidatePayload(test.claims, Header{}, cfg, now, test.refresh)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
	cfg.RefreshTTL = nil
	if _, err := ValidatePayload(map[string]any{}, Header{}, cfg, now, true); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidatePayload(map[string]any{"iat": 100}, Header{}, ValidatorConfig{}, now, false); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("missing default required claims accepted")
	}
	for _, pair := range [][2]error{
		{ErrTokenRefreshExpired, ErrTokenExpired},
		{ErrTokenNotYetValid, ErrTokenInvalid},
		{ErrTokenIssuedInFuture, ErrTokenInvalid},
		{ErrInvalidClaim, ErrTokenInvalid},
		{ErrSubjectMismatch, ErrTokenInvalid},
	} {
		if !errors.Is(&Error{Kind: pair[0]}, pair[0]) || !errors.Is(&Error{Kind: pair[0]}, pair[1]) {
			t.Fatalf("error hierarchy fails for %v", pair[0])
		}
	}
}

func TestPayloadSnapshotAndMatches(t *testing.T) {
	claims := map[string]any{"sub": int64(42), "aud": []string{"first", "second"},
		"prv": SubjectModelHash("account"), "nested": map[string]any{"count": 2, "enabled": true}, "decimal": 2.0}
	header := Header{Extra: map[string]any{"x": []any{"original"}}}
	payload, err := ValidatePayload(claims, header, ValidatorConfig{RequiredClaims: []string{}}, time.Unix(100, 0), false)
	if err != nil {
		t.Fatal(err)
	}
	claims["aud"].([]string)[0] = "changed"
	claims["nested"].(map[string]any)["count"] = 3
	header.Extra["x"].([]any)[0] = "changed"
	payload.Claims()["nested"].(map[string]any)["count"] = 4
	nested, _ := payload.Get("nested")
	nested.(map[string]any)["count"] = 5
	payload.Header().Extra["x"].([]any)[0] = "changed again"
	if sub, ok := payload.Subject(); !ok || sub != "42" {
		t.Fatal("integer subject did not round trip")
	}
	aud, ok := payload.Audience()
	if !ok || len(aud) != 2 || aud[0] != "first" {
		t.Fatal("audience snapshot was mutated")
	}
	if payload.Header().Extra["x"].([]any)[0] != "original" {
		t.Fatal("header snapshot was mutated")
	}
	if !payload.Matches(map[string]any{"sub": "42", "nested": map[string]any{"count": "2.0", "enabled": 1}}) ||
		payload.MatchesStrict(map[string]any{"sub": "42"}) ||
		payload.MatchesStrict(map[string]any{"decimal": 2}) ||
		!payload.MatchesStrict(map[string]any{"sub": 42, "aud": []any{"first", "second"}}) ||
		payload.Matches(nil) || payload.MatchesStrict(nil) {
		t.Fatal("PHP claim comparison failed")
	}
	if !payload.RequireSubjectModel("account") || payload.CheckSubjectModel("other") {
		t.Fatal("subject model comparison failed")
	}
	legacy, err := ValidatePayload(nil, Header{}, ValidatorConfig{RequiredClaims: []string{}}, time.Unix(100, 0), false)
	if err != nil || !legacy.CheckSubjectModel("account") || legacy.RequireSubjectModel("account") {
		t.Fatal("missing subject model semantics failed")
	}
}

func TestManagerRefreshAndSubjectLock(t *testing.T) {
	ctx := context.Background()
	var seconds atomic.Int64
	seconds.Store(1000)
	cfg := DefaultConfig()
	cfg.Keys = testKeys(t)
	cfg.Clock = func() time.Time { return time.Unix(seconds.Load(), 0) }
	cfg.TTL = DurationPtr(10 * time.Second)
	cfg.RefreshTTL = DurationPtr(time.Minute)
	cfg.PersistentClaims = []string{"role", "jti"}
	manager, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Caller mutations cannot change the active manager configuration.
	*cfg.TTL = time.Hour
	cfg.PersistentClaims[0] = "temporary"
	snapshot := manager.Config()
	*snapshot.RefreshTTL = 0
	snapshot.RequiredClaims[0] = "extraneous"
	token, err := manager.Issue(ctx, testSubject("1"), WithIssuer("issuer"), WithIssueClaims(map[string]any{"role": "writer", "temporary": true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Decode(ctx, token.Raw(), WithRequiredSubjectModel("Other")); !errors.Is(err, ErrSubjectMismatch) {
		t.Fatal("wrong subject model accepted")
	}
	old, err := manager.Decode(ctx, token.Raw(), WithRequiredSubjectModel(testSubject("").JWTSubjectModel()))
	if err != nil {
		t.Fatal(err)
	}
	seconds.Add(11)
	if _, err := manager.Decode(ctx, token.Raw()); !errors.Is(err, ErrTokenExpired) {
		t.Fatal("expired token accepted")
	}
	replacement, err := manager.Refresh(ctx, token.Raw(), WithResetClaims(), WithRefreshClaims(map[string]any{"role": "guest", "sub": "other", "prv": "other"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Refresh(ctx, token.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
		t.Fatal("refreshed token was reusable")
	}
	payload, err := manager.Decode(ctx, replacement.Raw(), WithRequiredSubjectModel(testSubject("").JWTSubjectModel()))
	if err != nil {
		t.Fatal(err)
	}
	if !payload.MatchesStrict(map[string]any{"sub": "1", "role": "writer", "iat": 1000, "nbf": 1011, "exp": 1021}) ||
		payload.Has("temporary") || payload.claims["jti"] == old.claims["jti"] {
		t.Fatal("unexpected refreshed claims")
	}

	// Without WithResetClaims, prior custom claims are preserved (matching PHP resetClaims=false).
	token2, err := manager.Issue(ctx, testSubject("1"), WithIssuer("issuer"), WithIssueClaims(map[string]any{"role": "writer", "temporary": true}))
	if err != nil {
		t.Fatal(err)
	}
	kept, err := manager.Refresh(ctx, token2.Raw(), WithRefreshIssuer("https://example.test/refresh"))
	if err != nil {
		t.Fatal(err)
	}
	keptPayload, err := manager.Decode(ctx, kept.Raw(), WithRequiredSubjectModel(testSubject("").JWTSubjectModel()))
	if err != nil {
		t.Fatal(err)
	}
	if !keptPayload.MatchesStrict(map[string]any{"sub": "1", "role": "writer", "temporary": true, "iss": "https://example.test/refresh"}) {
		t.Fatal("refresh without WithResetClaims did not preserve custom claims or issuer override")
	}
	if err := manager.Invalidate(ctx, replacement.Raw(), true); err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.Check(ctx, replacement.Raw()); ok {
		t.Fatal("invalidated replacement passed Check")
	}
	if _, err := manager.Decode(ctx, replacement.Raw(), WithSkipBlacklist()); err != nil {
		t.Fatal(err)
	}
}

func TestManagerConcurrentRefresh(t *testing.T) {
	ctx := context.Background()
	const workers = 24
	for _, permanent := range []bool{false, true} {
		t.Run(fmt.Sprintf("permanent=%t", permanent), func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Keys = testKeys(t)
			cfg.Clock = func() time.Time { return time.Unix(1000, 0) }
			var counter atomic.Int64
			signed := make(chan struct{})
			cfg.JTI = func() (string, error) {
				n := counter.Add(1)
				if n == workers+1 {
					close(signed)
				}
				if n > 1 {
					<-signed
				}
				return fmt.Sprint(n), nil
			}
			if permanent {
				cfg.RefreshTTL = nil
			}
			manager, err := NewManager(cfg)
			if err != nil {
				t.Fatal(err)
			}
			token, err := manager.Issue(ctx, testSubject("1"))
			if err != nil {
				t.Fatal(err)
			}
			results := make(chan error, workers)
			var wg sync.WaitGroup
			for range workers {
				wg.Go(func() {
					_, err := manager.Refresh(ctx, token.Raw())
					results <- err
				})
			}
			wg.Wait()
			close(results)
			successes := 0
			for err := range results {
				if err == nil {
					successes++
				} else if !errors.Is(err, ErrTokenBlacklisted) {
					t.Errorf("refresh failed unexpectedly: %v", err)
				}
			}
			if successes != 1 {
				t.Fatalf("expected one replacement, got %d", successes)
			}
		})
	}
}

func TestBlacklistGraceAndRetention(t *testing.T) {
	ctx := context.Background()
	var seconds atomic.Int64
	seconds.Store(1000)
	clock := func() time.Time { return time.Unix(seconds.Load(), 0) }
	storage := NewMemoryStorage(clock)
	cfg := DefaultConfig()
	cfg.Keys = testKeys(t)
	cfg.Clock, cfg.Storage = clock, storage
	cfg.TTL, cfg.RefreshTTL = DurationPtr(20*time.Second), DurationPtr(10*time.Second)
	cfg.BlacklistGracePeriod = 5 * time.Second
	manager, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	token, err := manager.Issue(ctx, testSubject("1"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := manager.Decode(ctx, token.Raw())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := p.JWTID()
	if _, err := manager.Refresh(ctx, token.Raw()); err != nil {
		t.Fatal(err)
	}
	seconds.Add(4)
	if _, err := manager.Refresh(ctx, token.Raw()); err != nil {
		t.Fatalf("refresh within grace: %v", err)
	}
	entry, found, err := storage.Get(ctx, id)
	if err != nil || !found || entry.ValidUntil != 1005 || entry.Forever {
		t.Fatal("grace deadline was extended")
	}
	seconds.Add(1)
	if _, err := manager.Refresh(ctx, token.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
		t.Fatal("refresh allowed at grace deadline")
	}
	if _, err := manager.Decode(ctx, token.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
		t.Fatal("decode allowed at grace deadline")
	}
	seconds.Store(1079)
	if _, found, _ := storage.Get(ctx, id); !found {
		t.Fatal("entry removed before expiration plus one minute")
	}
	seconds.Store(1080)
	if _, found, _ := storage.Get(ctx, id); found {
		t.Fatal("expired entry still present")
	}
}

func TestBlacklistNoExpiryAndForceForever(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1000, 0)
	cfg := DefaultConfig()
	cfg.Keys = testKeys(t)
	cfg.Clock = func() time.Time { return now }
	cfg.TTL = nil
	cfg.RequiredClaims = []string{"iat", "sub", "jti"}
	manager, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	token, err := manager.Issue(ctx, testSubject("1"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := manager.Decode(ctx, token.Raw())
	if err != nil || p.Has("exp") {
		t.Fatal("nil TTL did not omit exp")
	}
	added, _, err := manager.Blacklist().Add(ctx, p)
	if err != nil || !added {
		t.Fatalf("permanent add: %v", err)
	}
	added, prior, err := manager.Blacklist().Add(ctx, p)
	if err != nil || added || !prior.Forever {
		t.Fatal("permanent entry was overwritten")
	}
	if removed, err := manager.Blacklist().Remove(ctx, p); err != nil || !removed {
		t.Fatal("could not remove entry")
	}

	cfg.TTL = Minutes(1)
	cfg.BlacklistGracePeriod = time.Minute
	manager, err = NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	token, err = manager.Issue(ctx, testSubject("1"))
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Invalidate(ctx, token.Raw(), false); err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.Check(ctx, token.Raw()); !ok {
		t.Fatal("grace was ignored before force revocation")
	}
	if err = manager.Invalidate(ctx, token.Raw(), true); err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.Check(ctx, token.Raw()); ok {
		t.Fatal("forced revocation did not upgrade grace entry")
	}
	if err := manager.Blacklist().Clear(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.Check(ctx, token.Raw()); !ok {
		t.Fatal("clear left token revoked")
	}
}

type failingStorage struct {
	Storage
	err        error
	failWrites bool
}

func (s failingStorage) Get(ctx context.Context, key string) (BlacklistEntry, bool, error) {
	if s.failWrites {
		return s.Storage.Get(ctx, key)
	}
	return BlacklistEntry{}, false, s.err
}

func (s failingStorage) AddIfAbsent(context.Context, string, BlacklistEntry, time.Duration) (bool, BlacklistEntry, error) {
	return false, BlacklistEntry{}, s.err
}

func TestStorageFailuresFailClosed(t *testing.T) {
	ctx := context.Background()
	cfg := DefaultConfig()
	cfg.Keys = testKeys(t)
	sensitive, err := GenerateSecret(32)
	if err != nil {
		t.Fatal(err)
	}
	for _, failWrites := range []bool{false, true} {
		cfg.Storage = failingStorage{Storage: NewMemoryStorage(), err: fmt.Errorf("storage detail %s", sensitive), failWrites: failWrites}
		manager, err := NewManager(cfg)
		if err != nil {
			t.Fatal(err)
		}
		token, err := manager.Issue(ctx, testSubject("1"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = manager.Refresh(ctx, token.Raw()); !errors.Is(err, ErrStorage) || strings.Contains(fmt.Sprint(err), sensitive) {
			t.Fatal("refresh backend failure did not fail closed with a safe error")
		}
		if !failWrites {
			payload, err := manager.Decode(ctx, token.Raw(), WithSkipBlacklist())
			if err != nil {
				t.Fatal(err)
			}
			blocked, err := manager.Blacklist().Has(ctx, payload)
			if !blocked || !errors.Is(err, ErrStorage) {
				t.Fatal("blacklist read failure did not fail closed")
			}
		}
	}
}

func TestRefreshIATAndDisabledBlacklist(t *testing.T) {
	ctx := context.Background()
	var seconds atomic.Int64
	seconds.Store(1000)
	cfg := DefaultConfig()
	cfg.Keys = testKeys(t)
	cfg.Clock = func() time.Time { return time.Unix(seconds.Load(), 0) }
	cfg.TTL = DurationPtr(3 * time.Second)
	cfg.RefreshTTL = DurationPtr(10 * time.Second)
	cfg.RefreshIAT = true
	cfg.BlacklistEnabled = false
	manager, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	token, err := manager.Issue(ctx, testSubject("1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Invalidate(ctx, token.Raw(), false); !errors.Is(err, ErrBlacklistDisabled) {
		t.Fatal("disabled blacklist allowed invalidation")
	}
	seconds.Add(9)
	newToken, err := manager.Refresh(ctx, token.Raw())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := manager.Decode(ctx, newToken.Raw())
	if err != nil || !payload.MatchesStrict(map[string]any{"iat": 1009, "exp": 1012}) {
		t.Fatalf("refreshed iat claims: %v", err)
	}
	seconds.Add(2)
	if _, err := manager.Refresh(ctx, token.Raw()); !errors.Is(err, ErrTokenRefreshExpired) {
		t.Fatal("original refresh deadline was extended")
	}
	if _, err := manager.Refresh(ctx, newToken.Raw()); err != nil {
		t.Fatal("replacement has no rolling refresh window")
	}
}

func TestRefreshRejectsFutureNotBefore(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1000, 0)
	cfg := DefaultConfig()
	cfg.Clock = func() time.Time { return now }
	cfg.Keys = testKeys(t)
	manager, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := manager.Issue(ctx, testSubject("1"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := manager.Decode(ctx, signed.Raw())
	if err != nil {
		t.Fatal(err)
	}
	claims := payload.Claims()
	claims["nbf"] = now.Add(time.Second).Unix()
	future, err := manager.Encode(claims)
	if err != nil {
		t.Fatal(err)
	}

	if replacement, err := manager.Refresh(ctx, future.Raw()); !errors.Is(err, ErrTokenNotYetValid) || replacement.Raw() != "" {
		t.Fatalf("premature refresh returned a replacement or wrong error: %v", err)
	}
	now = now.Add(time.Second)
	if _, err := manager.Refresh(ctx, future.Raw()); err != nil {
		t.Fatalf("premature refresh consumed the original token: %v", err)
	}
}

func TestIssuerAndAudiencePolicy(t *testing.T) {
	now := time.Unix(1000, 0)
	cfg := ValidatorConfig{
		RequiredClaims: []string{}, AllowedIssuers: []string{"trusted"},
		AllowedAudiences: []string{"api", "reports"},
	}
	for _, tc := range []struct {
		name     string
		iss, aud any
		accepted bool
	}{
		{"string", "trusted", "api", true},
		{"typed array", "trusted", []string{"other", "reports"}, true},
		{"JSON array", "trusted", []any{"other", "api"}, true},
		{"wrong issuer", "untrusted", "api", false},
		{"non-string issuer", []string{"trusted"}, "api", false},
		{"missing issuer", nil, "api", false},
		{"wrong audience", "trusted", "other", false},
		{"wrong audience array", "trusted", []string{"other", "unlisted"}, false},
		{"malformed audience array", "trusted", []any{"api", 1}, false},
		{"missing audience", "trusted", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{}
			if tc.iss != nil {
				claims["iss"] = tc.iss
			}
			if tc.aud != nil {
				claims["aud"] = tc.aud
			}
			for _, refresh := range []bool{false, true} {
				_, err := ValidatePayload(claims, Header{}, cfg, now, refresh)
				if (tc.accepted && err != nil) || (!tc.accepted && !errors.Is(err, ErrTokenInvalid)) {
					t.Fatalf("refresh=%t accepted=%t: %v", refresh, tc.accepted, err)
				}
			}
		})
	}
}

func TestRefreshPreservesAudienceWithResetClaims(t *testing.T) {
	ctx := t.Context()
	cfg := DefaultConfig()
	cfg.Keys = testKeys(t)
	cfg.DefaultIssuer = "unlisted"
	cfg.AllowedIssuers = []string{"issuer"}
	cfg.AllowedAudiences = []string{"api", "reports"}
	manager, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AllowedIssuers[0], cfg.AllowedAudiences[0] = "changed", "changed"
	for _, tc := range []struct {
		name string
		opts []RefreshOption
		want any
	}{
		{"preserve", nil, []any{"api", "existing"}},
		{"override", []RefreshOption{WithRefreshClaims(map[string]any{"aud": "reports"})}, "reports"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issued, err := manager.Issue(ctx, testSubject("1"),
				WithIssuer("issuer"), WithIssueClaims(map[string]any{"aud": []string{"api", "existing"}}))
			if err != nil {
				t.Fatal(err)
			}
			for _, invalid := range []struct {
				option RefreshOption
				want   error
			}{
				{WithRefreshClaims(map[string]any{"aud": "other"}), ErrTokenInvalid},
				{WithRefreshIssuer("other"), ErrTokenInvalid},
				{WithRefreshClaims(map[string]any{"exp": 0}), ErrTokenExpired},
			} {
				if replacement, err := manager.Refresh(ctx, issued.Raw(), invalid.option); !errors.Is(err, invalid.want) || replacement.Raw() != "" {
					t.Fatalf("refresh accepted an unusable replacement: %v", err)
				}
			}
			replacement, err := manager.Refresh(ctx, issued.Raw(), append([]RefreshOption{WithResetClaims()}, tc.opts...)...)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := manager.Decode(ctx, replacement.Raw())
			if err != nil {
				t.Fatal(err)
			}
			if !payload.MatchesStrict(map[string]any{"iss": "issuer", "aud": tc.want}) {
				t.Fatal("refresh did not preserve the issuer and expected audience")
			}
		})
	}
}

func TestRefreshForceForeverOverridesGrace(t *testing.T) {
	ctx := t.Context()
	cfg := DefaultConfig()
	cfg.Keys = testKeys(t)
	cfg.Clock = func() time.Time { return time.Unix(1000, 0) }
	cfg.BlacklistGracePeriod = 30 * time.Second
	manager, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// On an unrevoked token, WithForceForever stores an immediate permanent
	// revocation atomically and bypasses the 30s grace period.
	fresh, err := manager.Issue(ctx, testSubject("1"))
	if err != nil {
		t.Fatal(err)
	}
	const workers = 8
	var wins atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			if _, err := manager.Refresh(ctx, fresh.Raw(), WithForceForever()); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("concurrent forced refresh produced %d replacements, want 1", wins.Load())
	}
	if _, err := manager.Decode(ctx, fresh.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
		t.Fatalf("forced refresh did not bypass grace immediately: %v", err)
	}

	// Against an existing grace entry, forced refresh fails closed without issuing
	// another replacement; Invalidate(true) upgrades the grace entry permanently.
	issued, err := manager.Issue(ctx, testSubject("1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Refresh(ctx, issued.Raw()); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Decode(ctx, issued.Raw()); err != nil {
		t.Fatalf("ordinary refresh did not permit grace: %v", err)
	}
	if _, err := manager.Refresh(ctx, issued.Raw(), WithForceForever()); !errors.Is(err, ErrTokenBlacklisted) {
		t.Fatalf("forced refresh on an existing grace entry returned %v, want ErrTokenBlacklisted", err)
	}
	if err := manager.Invalidate(ctx, issued.Raw(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Decode(ctx, issued.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
		t.Fatalf("Invalidate(true) did not end grace immediately: %v", err)
	}
}

func TestInvalidateDeadlinesBothOrderings(t *testing.T) {
	ctx := t.Context()

	t.Run("valid access token after refresh window closes", func(t *testing.T) {
		now := time.Unix(1000, 0)
		cfg := DefaultConfig()
		cfg.Keys = testKeys(t)
		cfg.TTL = DurationPtr(2 * time.Hour)
		cfg.RefreshTTL = DurationPtr(10 * time.Minute)
		cfg.Clock = func() time.Time { return now }
		manager, err := NewManager(cfg)
		if err != nil {
			t.Fatal(err)
		}
		tok1, err := manager.Issue(ctx, testSubject("1"))
		if err != nil {
			t.Fatal(err)
		}
		tok2, err := manager.Issue(ctx, testSubject("2"))
		if err != nil {
			t.Fatal(err)
		}
		// Advance past refresh_ttl (10m) while still inside access ttl (2h).
		now = now.Add(30 * time.Minute)
		if _, err := manager.Decode(ctx, tok1.Raw()); err != nil {
			t.Fatalf("access token should still be valid: %v", err)
		}
		if _, err := manager.Refresh(ctx, tok1.Raw()); !errors.Is(err, ErrTokenRefreshExpired) {
			t.Fatalf("refresh should have expired, got %v", err)
		}
		if err := manager.Invalidate(ctx, tok1.Raw(), false); err != nil {
			t.Fatalf("Invalidate failed on valid access token after refresh expiry: %v", err)
		}
		if _, err := manager.Decode(ctx, tok1.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
			t.Fatalf("Decode after Invalidate returned %v, want ErrTokenBlacklisted", err)
		}
		if err := manager.Invalidate(ctx, tok2.Raw(), true); err != nil {
			t.Fatalf("Invalidate(true) failed on valid access token after refresh expiry: %v", err)
		}
		if _, err := manager.Decode(ctx, tok2.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
			t.Fatalf("Decode after Invalidate(true) returned %v, want ErrTokenBlacklisted", err)
		}
	})

	t.Run("no-exp token after refresh window closes", func(t *testing.T) {
		now := time.Unix(1000, 0)
		cfg := DefaultConfig()
		cfg.Keys = testKeys(t)
		cfg.TTL = nil
		cfg.RefreshTTL = DurationPtr(5 * time.Minute)
		cfg.RequiredClaims = []string{"iss", "iat", "nbf", "sub", "jti"}
		cfg.Clock = func() time.Time { return now }
		manager, err := NewManager(cfg)
		if err != nil {
			t.Fatal(err)
		}
		tok, err := manager.Issue(ctx, testSubject("1"))
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Hour)
		if _, err := manager.Decode(ctx, tok.Raw()); err != nil {
			t.Fatalf("no-exp token should remain decodable: %v", err)
		}
		if err := manager.Invalidate(ctx, tok.Raw(), false); err != nil {
			t.Fatalf("Invalidate failed on no-exp token after refresh window: %v", err)
		}
		if _, err := manager.Decode(ctx, tok.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
			t.Fatalf("Decode after Invalidate returned %v, want ErrTokenBlacklisted", err)
		}
	})

	t.Run("expired access token inside and past refresh window", func(t *testing.T) {
		now := time.Unix(1000, 0)
		cfg := DefaultConfig()
		cfg.Keys = testKeys(t)
		cfg.TTL = DurationPtr(5 * time.Minute)
		cfg.RefreshTTL = DurationPtr(time.Hour)
		cfg.Clock = func() time.Time { return now }
		manager, err := NewManager(cfg)
		if err != nil {
			t.Fatal(err)
		}
		tok1, err := manager.Issue(ctx, testSubject("1"))
		if err != nil {
			t.Fatal(err)
		}
		tok2, err := manager.Issue(ctx, testSubject("2"))
		if err != nil {
			t.Fatal(err)
		}
		// Expired access token, still refreshable.
		now = now.Add(10 * time.Minute)
		if _, err := manager.Decode(ctx, tok1.Raw()); !errors.Is(err, ErrTokenExpired) {
			t.Fatalf("expected expired access token, got %v", err)
		}
		if err := manager.Invalidate(ctx, tok1.Raw(), false); err != nil {
			t.Fatalf("Invalidate failed on expired-but-refreshable token: %v", err)
		}
		if _, err := manager.Refresh(ctx, tok1.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
			t.Fatalf("Refresh after Invalidate returned %v, want ErrTokenBlacklisted", err)
		}
		// Past both deadlines -> ErrTokenRefreshExpired.
		now = now.Add(2 * time.Hour)
		if err := manager.Invalidate(ctx, tok2.Raw(), false); !errors.Is(err, ErrTokenRefreshExpired) {
			t.Fatalf("Invalidate past both deadlines returned %v, want ErrTokenRefreshExpired", err)
		}
	})
}

func TestZeroGraceBlocksAcrossSkewedWorkers(t *testing.T) {
	ctx := t.Context()
	serverClock := func() time.Time { return time.Unix(1000, 0) }
	cfg := DefaultConfig()
	cfg.Keys = testKeys(t)
	cfg.Storage = NewMemoryStorage(serverClock)
	cfg.Clock = serverClock
	writer, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Clock = func() time.Time { return time.Unix(999, 0) }
	reader, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := reader.Issue(ctx, testSubject("1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Invalidate(ctx, issued.Raw(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Decode(ctx, issued.Raw()); !errors.Is(err, ErrTokenBlacklisted) {
		t.Fatalf("lagging reader accepted a revoked token: %v", err)
	}
}

type claimSubject struct {
	testSubject
	claims map[string]any
}

func (s claimSubject) JWTCustomClaims() map[string]any { return s.claims }

func TestIssueReservedClaims(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Keys = testKeys(t)
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"sub", "prv", "jti", "iss", "iat", "nbf", "exp"} {
		custom := map[string]any{key: nil}
		if _, err := m.Issue(t.Context(), claimSubject{"1", custom}); !errors.Is(err, ErrInvalidClaim) {
			t.Errorf("subject %s: %v", key, err)
		}
		if _, err := m.Issue(t.Context(), testSubject("1"), WithIssueClaims(custom)); !errors.Is(err, ErrInvalidClaim) {
			t.Errorf("inline %s: %v", key, err)
		}
	}
}
