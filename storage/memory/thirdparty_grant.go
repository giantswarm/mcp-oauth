package memory

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/giantswarm/mcp-oauth/thirdparty"
)

// thirdPartyGrantStore is the in-process thirdparty.GrantStore. It has its
// own mutex: cleanup takes it while holding Store.mu, and nothing takes
// Store.mu while holding it.
type thirdPartyGrantStore struct {
	mu     sync.Mutex
	grants map[thirdparty.GrantKey]thirdPartyGrant
	locks  refreshLocks[thirdparty.GrantKey]
}

// thirdPartyGrant is one stored sealed grant; a zero expiresAt never expires.
type thirdPartyGrant struct {
	sealed    []byte
	expiresAt time.Time
}

func (g thirdPartyGrant) expired(now time.Time) bool {
	return !g.expiresAt.IsZero() && !now.Before(g.expiresAt)
}

func newThirdPartyGrantStore() *thirdPartyGrantStore {
	return &thirdPartyGrantStore{
		grants: make(map[thirdparty.GrantKey]thirdPartyGrant),
		locks:  make(refreshLocks[thirdparty.GrantKey]),
	}
}

// ThirdPartyGrantStore returns the store's thirdparty.GrantStore, kept in
// this process like the rest of the store.
func (s *Store) ThirdPartyGrantStore() thirdparty.GrantStore {
	return s.thirdPartyGrants
}

// current returns the unexpired grant for key. Callers hold g.mu.
func (g *thirdPartyGrantStore) current(key thirdparty.GrantKey) ([]byte, bool) {
	grant, ok := g.grants[key]
	if !ok {
		return nil, false
	}
	if grant.expired(time.Now()) {
		delete(g.grants, key)
		return nil, false
	}
	return grant.sealed, true
}

// put stores a copy of sealed for key. Callers hold g.mu.
func (g *thirdPartyGrantStore) put(key thirdparty.GrantKey, sealed []byte, ttl time.Duration) {
	grant := thirdPartyGrant{sealed: bytes.Clone(sealed)}
	if ttl > 0 {
		grant.expiresAt = time.Now().Add(ttl)
	}
	g.grants[key] = grant
}

func (g *thirdPartyGrantStore) Get(_ context.Context, key thirdparty.GrantKey) ([]byte, error) {
	if err := key.Validate(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	sealed, ok := g.current(key)
	if !ok {
		return nil, thirdparty.ErrGrantNotFound
	}
	return bytes.Clone(sealed), nil
}

func (g *thirdPartyGrantStore) Save(_ context.Context, key thirdparty.GrantKey, sealed []byte, ttl time.Duration) error {
	if err := validateGrant(key, sealed, ttl); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.put(key, sealed, ttl)
	return nil
}

func (g *thirdPartyGrantStore) CompareAndSwap(ctx context.Context, key thirdparty.GrantKey, old, next []byte, ttl time.Duration) ([]byte, bool, error) {
	if err := validateGrant(key, next, ttl); err != nil {
		return nil, false, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	sealed, ok := g.current(key)
	if (!ok && old != nil) || (ok && !bytes.Equal(sealed, old)) {
		return bytes.Clone(sealed), false, nil
	}
	g.put(key, next, ttl)
	return bytes.Clone(next), true, nil
}

func (g *thirdPartyGrantStore) CompareAndDelete(ctx context.Context, key thirdparty.GrantKey, expected []byte) (bool, error) {
	if err := key.Validate(); err != nil {
		return false, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	sealed, ok := g.current(key)
	if !ok || !bytes.Equal(sealed, expected) {
		return false, nil
	}
	delete(g.grants, key)
	return true, nil
}

func (g *thirdPartyGrantStore) Delete(_ context.Context, key thirdparty.GrantKey) error {
	if err := key.Validate(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.grants, key)
	return nil
}

func (g *thirdPartyGrantStore) AcquireRefreshLock(_ context.Context, key thirdparty.GrantKey, ttl time.Duration) (string, bool, error) {
	if err := key.Validate(); err != nil {
		return "", false, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.locks.acquire(key, ttl)
}

func (g *thirdPartyGrantStore) ReleaseRefreshLock(_ context.Context, key thirdparty.GrantKey, lockValue string) error {
	if err := key.Validate(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.locks.release(key, lockValue)
	return nil
}

// cleanup removes expired grants and locks.
func (g *thirdPartyGrantStore) cleanup() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	cleaned := g.locks.cleanup()
	now := time.Now()
	for key, grant := range g.grants {
		if grant.expired(now) {
			delete(g.grants, key)
			cleaned++
		}
	}
	return cleaned
}

func validateGrant(key thirdparty.GrantKey, sealed []byte, ttl time.Duration) error {
	if err := key.Validate(); err != nil {
		return err
	}
	if len(sealed) == 0 {
		return errors.New("sealed grant cannot be empty")
	}
	if ttl < 0 {
		return errors.New("grant ttl cannot be negative")
	}
	return nil
}
