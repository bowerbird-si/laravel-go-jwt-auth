package laraveljwt_test

import (
	"context"
	"errors"
	goredis "github.com/redis/go-redis/v9"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/redis"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	jwt "github.com/bowerbird-si/laravel-go-jwt-auth/laraveljwt"
	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/laraveltest"
)

type blacklistStore struct {
	memory *cache.MemoryStore
}

func (s blacklistStore) Register(app *laravel.Registrar) error {
	app.CacheStore("jwt-test", s.memory)
	return nil
}

func TestCacheStorage(t *testing.T) {
	named := blacklistStore{memory: cache.NewMemoryStore()}
	c := laraveltest.New(t, baseOptions(t, named))
	ctx := c.Context()
	s := jwt.NewCacheStorage(jwt.WithCacheStore("jwt-test"), jwt.WithCachePrefix("test:"))
	entry := jwtauth.BlacklistEntry{ValidUntil: 5}
	var inserted atomic.Int64
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			added, existing, err := s.AddIfAbsent(ctx, "one", entry, time.Minute)
			if err != nil {
				t.Error(err)
			} else if added {
				inserted.Add(1)
			} else if existing != entry {
				t.Error("atomic add lost the existing revocation")
			}
		})
	}
	wg.Wait()
	if inserted.Load() != 1 {
		t.Fatal("atomic add did not have exactly one winner")
	}
	if err := s.Forever(ctx, "one", entry); err != nil {
		t.Fatal(err)
	}
	if added, existing, err := s.AddIfAbsent(ctx, "one", entry, time.Second); err != nil || added || !existing.Forever {
		t.Fatal("temporary revocation replaced a permanent one")
	}
	if added, _, err := s.AddIfAbsent(ctx, "two", jwtauth.BlacklistEntry{Forever: true}, 0); err != nil || !added {
		t.Fatal("permanent revocation was not inserted")
	}
	if got, found, err := s.Get(ctx, "two"); err != nil || !found || !got.Forever {
		t.Fatal("permanent revocation expired on insertion")
	}
	if removed, err := s.Destroy(ctx, "two"); err != nil || !removed {
		t.Fatal("Destroy did not remove the revocation")
	}
	if removed, err := s.Destroy(ctx, "two"); err != nil || removed {
		t.Fatal("Destroy found an absent revocation")
	}
	if err := named.memory.Put(ctx, "outside", []byte("sentinel"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := named.memory.Get(ctx, "outside"); err != nil || v != nil {
		t.Fatal("Flush must clear the selected store including unrelated keys")
	}
	if _, found, err := s.Get(ctx, "one"); err != nil || found {
		t.Fatal("Flush did not remove the remaining revocation")
	}
	if err := named.memory.Put(ctx, "test:corrupt", []byte(`{"forever":false}`), time.Minute); err != nil {
		t.Fatal(err)
	}
	// Use a cache without the application's store-level prefix for this fixture.
	explicit := jwt.NewCacheStorage(jwt.WithCache(cache.New(named.memory, "")), jwt.WithCachePrefix("test:"))
	if _, _, err := explicit.Get(ctx, "corrupt"); !errors.Is(err, jwtauth.ErrStorage) {
		t.Fatal("invalid wire entry did not fail closed")
	}

	vanishing := jwt.NewCacheStorage(jwt.WithCache(cache.New(&vanishingEntry{Store: cache.NewMemoryStore()}, "")))
	if added, _, err := vanishing.AddIfAbsent(ctx, "retry", entry, time.Minute); err != nil || !added {
		t.Fatal("AddIfAbsent did not retry after an existing entry vanished")
	}

	backend := jwt.NewCacheStorage(jwt.WithCache(cache.New(failingCache{Store: cache.NewMemoryStore()}, "")))
	if _, _, err := backend.Get(ctx, "missing"); !errors.Is(err, jwtauth.ErrStorage) || err.Error() != jwtauth.ErrStorage.Error() {
		t.Fatal("backend failure was not sanitized")
	}
}

type vanishingEntry struct {
	cache.Store
	missed bool
}

func (s *vanishingEntry) CompareAndSwap(ctx context.Context, key string, old, value []byte, ttl time.Duration) (bool, error) {
	if !s.missed {
		s.missed = true
		return false, nil
	}
	return s.Store.CompareAndSwap(ctx, key, old, value, ttl)
}

type failingCache struct{ cache.Store }

func (failingCache) Get(context.Context, string) ([]byte, error) {
	return nil, errors.New("backend diagnostic")
}

func TestGraceAndConcurrentRefresh(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var seconds atomic.Int64
	raw := secret(t)
	opts := baseOptions(t, jwt.New(func(cfg *jwt.Config) {
		cfg.Secret = jwtauth.NewSecret([]byte(raw))
		cfg.BlacklistGracePeriod = 2 * time.Second
		cfg.Clock = func() time.Time { return now.Add(time.Duration(seconds.Load()) * time.Second) }
	}))
	c := laraveltest.New(t, opts)
	ctx := c.Context()
	manager := jwt.From(ctx)
	token, err := jwt.NewGuard[account]().FromUser(ctx, &account{})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := manager.Decode(ctx, token.Raw())
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Invalidate(ctx, token.Raw(), false); err != nil {
		t.Fatal(err)
	}
	if blocked, err := manager.Blacklist().Has(ctx, payload); err != nil || blocked {
		t.Fatal("revocation blocked the token during grace")
	}
	seconds.Store(2)
	if blocked, err := manager.Blacklist().Has(ctx, payload); err != nil || !blocked {
		t.Fatal("revocation did not block the token after grace")
	}

	opts = baseOptions(t, jwt.New(func(cfg *jwt.Config) { cfg.Secret = jwtauth.NewSecret([]byte(raw)) }))
	c = laraveltest.New(t, opts)
	ctx = c.Context()
	manager = jwt.From(ctx)
	token, err = jwt.NewGuard[account]().FromUser(ctx, &account{})
	if err != nil {
		t.Fatal(err)
	}
	var winners atomic.Int64
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			_, err := manager.Refresh(ctx, token.Raw())
			if err == nil {
				winners.Add(1)
			} else if !errors.Is(err, jwtauth.ErrTokenBlacklisted) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("one token was refreshed more or less than once")
	}
}

func TestCacheStorageRejectsFailover(t *testing.T) {
	ctx := t.Context()
	failover := cache.NewFailoverStore(cache.NewMemoryStore(), cache.NewMemoryStore())
	storage := jwt.NewCacheStorage(jwt.WithCache(cache.New(failover, "")))
	if _, _, err := storage.Get(ctx, "one"); !errors.Is(err, jwtauth.ErrStorage) {
		t.Fatalf("failover read returned %v", err)
	}
	if _, _, err := storage.AddIfAbsent(ctx, "one", jwtauth.BlacklistEntry{Immediate: true}, time.Minute); !errors.Is(err, jwtauth.ErrStorage) {
		t.Fatalf("failover insertion returned %v", err)
	}
}

func TestCacheStorageImmediateWireCompatibility(t *testing.T) {
	ctx := t.Context()
	backend := cache.NewMemoryStore()
	storage := jwt.NewCacheStorage(jwt.WithCache(cache.New(backend, "")), jwt.WithCachePrefix("test:"))
	entry := jwtauth.BlacklistEntry{Immediate: true, ValidUntil: 1000}
	if added, _, err := storage.AddIfAbsent(ctx, "new", entry, time.Minute); err != nil || !added {
		t.Fatalf("could not write immediate revocation: %v", err)
	}
	if read, found, err := storage.Get(ctx, "new"); err != nil || !found || read != entry {
		t.Fatalf("immediate revocation did not round-trip: %+v, %v", read, err)
	}
	if err := backend.Put(ctx, "test:legacy", []byte(`{"forever":false,"valid_until":1000}`), time.Minute); err != nil {
		t.Fatal(err)
	}
	if read, found, err := storage.Get(ctx, "legacy"); err != nil || !found || read.Immediate || read.ValidUntil != 1000 {
		t.Fatalf("legacy revocation did not round-trip: %+v, %v", read, err)
	}
}

func TestSharedDatabaseRefresh(t *testing.T) {
	url := "sqlite:" + filepath.Join(t.TempDir(), "cache.sqlite")
	var connections []*db.DB
	var stores []cache.Store
	for range 2 {
		conn, err := db.Open(db.Config{URL: url}, sqlite.Driver)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		connections = append(connections, conn)
		stores = append(stores, cache.NewDatabaseStore(conn, "cache", conn, "cache_locks"))
	}
	if err := cache.CreateTables(connections[0].Context(t.Context())); err != nil {
		t.Fatal(err)
	}
	checkSharedRefresh(t, stores, func() {
		if _, err := connections[0].Exec(t.Context(), "DROP TABLE cache"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSharedRedisRefresh(t *testing.T) {
	socket := os.Getenv("JWT_TEST_REDIS_SOCKET")
	if socket == "" {
		t.Skip("set JWT_TEST_REDIS_SOCKET to an isolated local Redis socket to test shared refresh")
	}
	var stores []cache.Store
	var clients []*goredis.Client
	for range 2 {
		client := goredis.NewClient(&goredis.Options{Network: "unix", Addr: socket})
		clients = append(clients, client)
		stores = append(stores, redis.NewCacheStore(client, client))
	}
	closeClients := sync.OnceFunc(func() {
		for _, c := range clients {
			_ = c.Close()
		}
	})
	t.Cleanup(closeClients)
	checkSharedRefresh(t, stores, closeClients)
}

func checkSharedRefresh(t *testing.T, stores []cache.Store, fail func()) {
	t.Helper()
	raw := secret(t)
	var managers []*jwtauth.Manager
	var token jwtauth.Token
	for i, store := range stores {
		app := laraveltest.New(t, baseOptions(t, jwt.New(func(cfg *jwt.Config) {
			cfg.Secret = jwtauth.NewSecret([]byte(raw))
			cfg.Storage = jwt.NewCacheStorage(jwt.WithCache(cache.New(store, "")))
		})))
		managers = append(managers, jwt.From(app.Context()))
		if i == 0 {
			var err error
			token, err = jwt.NewGuard[account]().FromUser(app.Context(), &account{})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	var wg sync.WaitGroup
	var winners atomic.Int64
	for _, m := range managers {
		wg.Go(func() {
			if _, err := m.Refresh(t.Context(), token.Raw()); err == nil {
				winners.Add(1)
			} else if !errors.Is(err, jwtauth.ErrTokenBlacklisted) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("expected one successful refresh")
	}
	fail()
	for _, m := range managers {
		if _, err := m.Refresh(t.Context(), token.Raw()); !errors.Is(err, jwtauth.ErrStorage) {
			t.Fatalf("expected storage error: %v", err)
		}
	}
}
