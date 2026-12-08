package memory

import (
	"context"
	"fmt"
	"time"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
)

// ============================================================
// ProviderRefreshLockStore Implementation
// ============================================================
//
// The per-user provider-refresh lock is an in-process try-lock: a map entry
// (userID -> value+deadline) guarded by s.mu. That is sufficient here — the
// memory backend is single-process by definition — while presenting the same
// acquire/release semantics as the cross-pod Valkey implementation so the
// coordination layer and the parity tests treat both identically.

// providerRefreshLock is one held lock: the owner's random value and the
// instant the lock self-expires.
type providerRefreshLock struct {
	value     string
	expiresAt time.Time
}

// refreshLocks is a set of try-locks that expire on their own. Its callers
// hold the mutex that guards it.
type refreshLocks[K comparable] map[K]providerRefreshLock

// acquire takes the lock for key unless an unexpired holder has it; an
// expired lock is replaced, so a crashed holder self-heals.
func (l refreshLocks[K]) acquire(key K, ttl time.Duration) (string, bool, error) {
	if held, ok := l[key]; ok && time.Now().Before(held.expiresAt) {
		return "", false, nil
	}
	// 128-bit random hex token identifying this one lock acquisition,
	// enabling the owner-only compare-and-delete release.
	lockValue, err := helpers.RandomHexToken(16)
	if err != nil {
		return "", false, fmt.Errorf("failed to generate lock value: %w", err)
	}
	l[key] = providerRefreshLock{value: lockValue, expiresAt: time.Now().Add(ttl)}
	return lockValue, true, nil
}

// release deletes the lock for key only while lockValue holds it, so a slow
// previous holder never releases its successor's lock.
func (l refreshLocks[K]) release(key K, lockValue string) {
	if held, ok := l[key]; ok && held.value == lockValue {
		delete(l, key)
	}
}

// cleanup removes expired locks; acquire already treats them as free.
func (l refreshLocks[K]) cleanup() int {
	cleaned := 0
	for key, held := range l {
		if !time.Now().Before(held.expiresAt) {
			delete(l, key)
			cleaned++
		}
	}
	return cleaned
}

// AcquireProviderRefreshLock attempts to acquire the per-user refresh lock
// (storage.ProviderRefreshLockStore). A held, unexpired lock makes the
// attempt fail with acquired=false; an expired one is silently replaced so a
// crashed holder self-heals.
func (s *Store) AcquireProviderRefreshLock(_ context.Context, userID string, ttl time.Duration) (string, bool, error) {
	if userID == "" {
		return "", false, fmt.Errorf("userID cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.providerRefreshLocks.acquire(userID, ttl)
}

// ReleaseProviderRefreshLock releases the lock iff lockValue matches the
// current holder (storage.ProviderRefreshLockStore). A mismatched, expired,
// or missing lock is left untouched: a slow previous holder must never
// release its successor's lock.
func (s *Store) ReleaseProviderRefreshLock(_ context.Context, userID, lockValue string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.providerRefreshLocks.release(userID, lockValue)
	return nil
}

// cleanupExpiredProviderRefreshLocks removes locks whose TTL elapsed.
// Must be called with s.mu held (from cleanup()).
func (s *Store) cleanupExpiredProviderRefreshLocks() int {
	return s.providerRefreshLocks.cleanup()
}
