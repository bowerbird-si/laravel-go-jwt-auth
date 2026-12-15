package laraveljwt

import (
	"context"
	"errors"
	"time"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	"go.laravel.com/cache"
)

const foreverTTL = 100 * 365 * 24 * time.Hour

// CacheStorage implements jwt-auth's Illuminate storage provider over Laravel's
// cache. Use a dedicated store when calling [CacheStorage.Flush].
type CacheStorage struct {
	cache  *cache.Cache
	store  string
	prefix string
}

var _ jwtauth.Storage = (*CacheStorage)(nil)

type wireEntry struct {
	Forever    bool  `json:"forever"`
	Immediate  bool  `json:"immediate,omitempty"`
	ValidUntil int64 `json:"valid_until"`
}

type storedEntry struct {
	Immediate  bool   `json:"immediate,omitempty"`
	Forever    *bool  `json:"forever"`
	ValidUntil *int64 `json:"valid_until"`
}

// CacheStorageOption configures jwt-auth's Laravel cache storage provider.
type CacheStorageOption func(*CacheStorage)

// WithCache supplies an explicit Laravel cache for the blacklist. Pass a cache
// without per-request memoization so revocations are checked against the store.
func WithCache(c *cache.Cache) CacheStorageOption {
	return func(s *CacheStorage) { s.cache = c }
}

// WithCacheStore selects a named Laravel store, like jwt-auth's storage provider.
func WithCacheStore(name string) CacheStorageOption {
	return func(s *CacheStorage) { s.store = name }
}

// WithCachePrefix sets the prefix for blacklist keys in the Laravel cache.
func WithCachePrefix(prefix string) CacheStorageOption {
	return func(s *CacheStorage) { s.prefix = prefix }
}

// NewCacheStorage constructs jwt-auth's cache provider. Without an explicit
// cache it resolves the default or named store from each operation's context.
func NewCacheStorage(opts ...CacheStorageOption) *CacheStorage {
	s := &CacheStorage{prefix: defaultCachePrefix}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *CacheStorage) resolve(ctx context.Context) (c *cache.Cache, err error) {
	// Laravel's cache accessors panic on missing application scope or a named
	// store that can't initialize. Convert resolution failures to a safe error.
	defer func() {
		if recover() != nil {
			c, err = nil, jwtauth.ErrStorage
		}
	}()
	switch {
	case s.cache != nil:
		c = s.cache.Resolve(ctx)
	case s.store != "":
		c = cache.Use(s.store).Resolve(ctx)
	default:
		c = cache.From(ctx)
	}
	switch any(c.Store()).(type) {
	case nil, cache.DiscardStore, *cache.DiscardStore, cache.FailoverStore, *cache.FailoverStore:
		return nil, jwtauth.ErrStorage
	}
	return c, nil
}

func safeStorageError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return jwtauth.ErrStorage
	}
}

// Get retrieves a revocation like jwt-auth's storage provider get.
func (s *CacheStorage) Get(ctx context.Context, key string) (jwtauth.BlacklistEntry, bool, error) {
	c, err := s.resolve(ctx)
	if err != nil {
		return jwtauth.BlacklistEntry{}, false, err
	}
	return getEntry(ctx, c, s.prefix+key)
}

func getEntry(ctx context.Context, c *cache.Cache, key string) (jwtauth.BlacklistEntry, bool, error) {
	var entry jwtauth.BlacklistEntry
	wire, found, err := c.Get[storedEntry](ctx, key)
	if err != nil || !found {
		return entry, false, safeStorageError(err)
	}
	if wire.Forever == nil || (!*wire.Forever && wire.ValidUntil == nil) {
		return entry, false, jwtauth.ErrStorage
	}
	entry.Forever = *wire.Forever
	entry.Immediate = wire.Immediate
	if wire.ValidUntil != nil {
		entry.ValidUntil = *wire.ValidUntil
	}
	return entry, true, nil
}

// AddIfAbsent atomically inserts a revocation, preserving the original entry
// and grace period when callers race to blacklist the same JWT.
func (s *CacheStorage) AddIfAbsent(ctx context.Context, key string, entry jwtauth.BlacklistEntry, ttl time.Duration) (bool, jwtauth.BlacklistEntry, error) {
	c, err := s.resolve(ctx)
	if err != nil {
		return false, jwtauth.BlacklistEntry{}, err
	}
	if entry.Forever {
		ttl = foreverTTL
	}
	if ttl <= 0 {
		return false, jwtauth.BlacklistEntry{}, jwtauth.ErrStorage
	}
	key = s.prefix + key
	wire := wireEntry(entry)
	for range 2 {
		added, err := c.Add(ctx, key, wire, ttl)
		if added || err != nil {
			return added, jwtauth.BlacklistEntry{}, safeStorageError(err)
		}
		prior, found, err := getEntry(ctx, c, key)
		if found || err != nil {
			return false, prior, err
		}
	}
	return false, jwtauth.BlacklistEntry{}, jwtauth.ErrStorage
}

// Forever stores an immediate revocation like jwt-auth's storage provider
// forever. Laravel's cache uses a 100-year TTL for these entries.
func (s *CacheStorage) Forever(ctx context.Context, key string, _ jwtauth.BlacklistEntry) error {
	c, err := s.resolve(ctx)
	if err != nil {
		return err
	}
	return safeStorageError(c.Put(ctx, s.prefix+key, wireEntry{Forever: true}, foreverTTL))
}

// Destroy removes a revocation like jwt-auth's storage provider destroy.
func (s *CacheStorage) Destroy(ctx context.Context, key string) (bool, error) {
	c, err := s.resolve(ctx)
	if err != nil {
		return false, err
	}
	key = s.prefix + key
	found, err := c.Has(ctx, key)
	if err != nil || !found {
		return false, safeStorageError(err)
	}
	err = safeStorageError(c.Forget(ctx, key))
	return err == nil, err
}

// Flush removes all entries in the selected Laravel cache store, like
// jwt-auth's storage provider flush. On a shared store this removes other
// packages' entries too. Use a dedicated named store to isolate blacklist Clear.
func (s *CacheStorage) Flush(ctx context.Context) error {
	c, err := s.resolve(ctx)
	if err != nil {
		return err
	}
	return safeStorageError(c.Flush(ctx))
}
