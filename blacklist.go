package jwtauth

import (
	"context"
	"errors"
	"math"
	"math/big"
	"sync"
	"time"
)

// BlacklistEntry is a jwt-auth blacklist value, with a grace deadline in Unix seconds.
type BlacklistEntry struct {
	// Forever indicates immediate and permanent revocation.
	Forever bool
	// Immediate indicates revocation without grace, even across skewed clocks.
	Immediate bool
	// ValidUntil is the Unix second when the grace period ends.
	ValidUntil int64
}

// Storage is the Go equivalent of jwt-auth's blacklist storage provider.
// AddIfAbsent must atomically return the original entry if one is active.
// A Forever entry passed to AddIfAbsent has no expiry and uses a zero TTL.
// Forever explicitly overwrites an entry, and ordinary writes cannot replace it.
type Storage interface {
	Get(ctx context.Context, key string) (BlacklistEntry, bool, error)
	AddIfAbsent(ctx context.Context, key string, entry BlacklistEntry, ttl time.Duration) (added bool, existing BlacklistEntry, err error)
	Forever(ctx context.Context, key string, entry BlacklistEntry) error
	Destroy(ctx context.Context, key string) (bool, error)
	Flush(ctx context.Context) error
}

type memoryEntry struct {
	entry  BlacklistEntry
	expiry time.Time
}

// MemoryStorage is a concurrency-safe in-process blacklist storage provider.
// Its zero value is usable. Instances do not share revocations across processes.
type MemoryStorage struct {
	mu          sync.Mutex
	entries     map[string]memoryEntry
	clock       Clock
	nextCleanup time.Time
}

// NewMemoryStorage creates a blacklist provider with an optional clock override.
func NewMemoryStorage(clocks ...Clock) *MemoryStorage {
	clock := Clock(utcNow)
	if len(clocks) != 0 && clocks[0] != nil {
		clock = clocks[0]
	}
	return &MemoryStorage{clock: clock}
}

func (s *MemoryStorage) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return utcNow()
}

func (s *MemoryStorage) active(key string, now time.Time) (memoryEntry, bool) {
	entry, found := s.entries[key]
	if found && !entry.entry.Forever && !now.Before(entry.expiry) {
		delete(s.entries, key)
		return memoryEntry{}, false
	}
	return entry, found
}

func (s *MemoryStorage) prepareWrite(now time.Time) {
	if s.entries == nil {
		s.entries = make(map[string]memoryEntry)
	}
	if !now.Before(s.nextCleanup) {
		for key := range s.entries {
			s.active(key, now)
		}
		s.nextCleanup = now.Add(time.Minute)
	}
}

// Get retrieves the active entry as the PHP storage provider's get method does.
func (s *MemoryStorage) Get(ctx context.Context, key string) (BlacklistEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return BlacklistEntry{}, false, err
	}
	entry, found := s.active(key, s.now())
	return entry.entry, found, nil
}

// AddIfAbsent atomically inserts a timed or permanent revocation.
func (s *MemoryStorage) AddIfAbsent(ctx context.Context, key string, entry BlacklistEntry, ttl time.Duration) (bool, BlacklistEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, BlacklistEntry{}, err
	}
	now := s.now()
	s.prepareWrite(now)
	if old, found := s.active(key, now); found {
		return false, old.entry, nil
	}
	stored := memoryEntry{entry: entry}
	if !entry.Forever {
		stored.expiry = now.Add(ttl)
	}
	s.entries[key] = stored
	return true, BlacklistEntry{}, nil
}

// Forever stores a permanent revocation, like the PHP storage provider's forever method.
func (s *MemoryStorage) Forever(ctx context.Context, key string, entry BlacklistEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.prepareWrite(s.now())
	entry.Forever = true
	s.entries[key] = memoryEntry{entry: entry}
	return nil
}

// Destroy deletes a revocation, like the PHP storage provider's destroy method.
func (s *MemoryStorage) Destroy(ctx context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	now := s.now()
	s.prepareWrite(now)
	_, found := s.active(key, now)
	delete(s.entries, key)
	return found, nil
}

// Flush clears all revocations, like the PHP storage provider's flush method.
func (s *MemoryStorage) Flush(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	clear(s.entries)
	return nil
}

// Blacklist is the concurrency-safe equivalent of jwt-auth's Blacklist.
type Blacklist struct {
	storage    Storage
	grace      time.Duration
	refreshTTL *time.Duration
	key        string
	clock      Clock
	leeway     time.Duration
}

// BlacklistOption configures a jwt-auth Blacklist setting.
type BlacklistOption func(*Blacklist)

// NewBlacklist constructs a jwt-auth blacklist. A nil storage uses MemoryStorage.
func NewBlacklist(storage Storage, opts ...BlacklistOption) *Blacklist {
	b := &Blacklist{storage: storage, refreshTTL: Minutes(20160), key: "jti", clock: utcNow}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	if isNil(b.storage) {
		b.storage = NewMemoryStorage(b.clock)
	}
	return b
}

// WithGracePeriod sets the delay used by Blacklist::setGracePeriod.
func WithGracePeriod(d time.Duration) BlacklistOption {
	return func(b *Blacklist) { b.grace = max(d, 0) }
}

// WithBlacklistRefreshTTL sets Blacklist::setRefreshTTL. Nil selects permanent retention.
func WithBlacklistRefreshTTL(ttl *time.Duration) BlacklistOption {
	copied := copyDuration(ttl)
	return func(b *Blacklist) { b.refreshTTL = copied }
}

// WithBlacklistKey sets the claim name used by Blacklist::setKey.
func WithBlacklistKey(claim string) BlacklistOption {
	return func(b *Blacklist) {
		if claim != "" {
			b.key = claim
		}
	}
}

// WithBlacklistClock sets the clock used for blacklist expiry and grace.
func WithBlacklistClock(clock Clock) BlacklistOption {
	return func(b *Blacklist) {
		if clock != nil {
			b.clock = clock
		}
	}
}

// GracePeriod returns Blacklist::getGracePeriod as a duration.
func (b *Blacklist) GracePeriod() time.Duration { return b.grace }

// RefreshTTL returns Blacklist::getRefreshTTL as a copied duration pointer.
func (b *Blacklist) RefreshTTL() *time.Duration { return copyDuration(b.refreshTTL) }

// Key returns the name of the claim used by Blacklist::getKey.
func (b *Blacklist) Key() string { return b.key }

func (b *Blacklist) payloadKey(payload *Payload) (string, error) {
	if payload != nil {
		if key, ok := scalarString(payload.claims[b.key]); ok && key != "" {
			return key, nil
		}
	}
	return "", failure(ErrTokenInvalid, "blacklist", "blacklist key claim is missing or invalid")
}

func storageFailure(op string, err error) error {
	if err == nil {
		return nil
	}
	// A backend can include stored data in an error. Retain only safe
	// cancellation categories for callers that need to detect them.
	e := &Error{Kind: ErrStorage, Op: op}
	switch {
	case errors.Is(err, context.Canceled):
		e.Cause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		e.Cause = context.DeadlineExceeded
	}
	return e
}

// Add inserts a revocation like Blacklist::add, preserving any existing grace.
func (b *Blacklist) Add(ctx context.Context, payload *Payload) (bool, BlacklistEntry, error) {
	return b.add(ctx, payload, b.clock(), false)
}

func (b *Blacklist) add(ctx context.Context, payload *Payload, now time.Time, forceForever bool) (bool, BlacklistEntry, error) {
	key, err := b.payloadKey(payload)
	if err != nil {
		return false, BlacklistEntry{}, err
	}
	entry := BlacklistEntry{Forever: forceForever || !payload.Has("exp") || b.refreshTTL == nil}
	var ttl time.Duration
	if !entry.Forever {
		entry.Immediate = b.grace == 0
		unix := now.Unix()
		graceSeconds := int64(b.grace / time.Second)
		entry.ValidUntil = math.MaxInt64
		if unix <= math.MaxInt64-graceSeconds {
			entry.ValidUntil = unix + graceSeconds
		}
		ttl, err = b.retention(payload, now)
		if err != nil {
			return false, BlacklistEntry{}, err
		}
	}
	added, existing, err := b.storage.AddIfAbsent(ctx, key, entry, ttl)
	if err != nil {
		return false, BlacklistEntry{}, storageFailure("add to blacklist", err)
	}
	return added, existing, nil
}

func (b *Blacklist) retention(payload *Payload, now time.Time) (time.Duration, error) {
	exp, iat := number(payload.claims["exp"]), number(payload.claims["iat"])
	if exp == nil || iat == nil {
		return 0, failure(ErrInvalidClaim, "blacklist", "retention requires expiration and issue times")
	}
	refreshEnd := iat.Add(iat, secondThreshold(0, int64(*b.refreshTTL/time.Second)))
	deadline := exp
	if refreshEnd.Cmp(exp) > 0 {
		deadline = refreshEnd
	}
	deadline.Add(deadline, secondThreshold(0, int64(b.leeway/time.Second)+60))
	deadline.Sub(deadline, secondThreshold(now.Unix(), 0))
	deadline.Mul(deadline, secondThreshold(0, int64(time.Second)))
	deadline.Sub(deadline, secondThreshold(int64(now.Nanosecond()), 0))
	if deadline.Cmp(secondThreshold(math.MaxInt64, 0)) >= 0 {
		return time.Duration(math.MaxInt64), nil
	}
	if deadline.Cmp(secondThreshold(int64(time.Minute), 0)) <= 0 {
		return time.Minute, nil
	}
	return time.Duration(new(big.Int).Quo(deadline.Num(), deadline.Denom()).Int64()), nil
}

// AddForever permanently revokes a token, like Blacklist::addForever.
func (b *Blacklist) AddForever(ctx context.Context, payload *Payload) error {
	key, err := b.payloadKey(payload)
	if err != nil {
		return err
	}
	return storageFailure("add permanent blacklist entry", b.storage.Forever(ctx, key, BlacklistEntry{Forever: true}))
}

func (b *Blacklist) has(ctx context.Context, payload *Payload, now time.Time) (bool, error) {
	key, err := b.payloadKey(payload)
	if err != nil {
		return true, err
	}
	entry, found, err := b.storage.Get(ctx, key)
	if err != nil {
		return true, storageFailure("read blacklist", err)
	}
	return found && entry.blocks(now), nil
}

// Has reports whether a revocation is in effect, like Blacklist::has.
func (b *Blacklist) Has(ctx context.Context, payload *Payload) (bool, error) {
	return b.has(ctx, payload, b.clock())
}

func (e BlacklistEntry) blocks(now time.Time) bool {
	return e.Forever || e.Immediate || now.Unix() >= e.ValidUntil
}

// Remove removes a revocation, like Blacklist::remove.
func (b *Blacklist) Remove(ctx context.Context, payload *Payload) (bool, error) {
	key, err := b.payloadKey(payload)
	if err != nil {
		return false, err
	}
	removed, err := b.storage.Destroy(ctx, key)
	return removed, storageFailure("remove blacklist entry", err)
}

// Clear removes all revocations, like Blacklist::clear.
func (b *Blacklist) Clear(ctx context.Context) error {
	return storageFailure("clear blacklist", b.storage.Flush(ctx))
}
