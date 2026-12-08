package valkey

import (
	"context"
	"fmt"
	"time"

	vk "github.com/valkey-io/valkey-go"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
)

// ============================================================
// ProviderRefreshLockStore Implementation
// ============================================================
//
// The per-user provider-refresh lock lives in its own namespace
// ({prefix}refreshlock:{sha256(userID)}). Because the key space is shared by
// every pod talking to the same Valkey, the lock is cross-pod: at most one
// pod refreshes a user's provider credential per rotation window.
//
// The primitive follows the atomic-lock precedent of the DPoP replay cache
// (dpop.go): acquisition is a single SET NX PX (no GET+SET race), release is
// a Lua compare-and-delete against the random per-acquisition value, so a
// slow holder whose lock already expired can never release a successor's
// lock. The PX TTL makes a crashed holder's lock self-expire.

func (s *Store) providerRefreshLockKey(userID string) string {
	return s.keyOf("refreshlock", hashKeyComponent(userID))
}

// AcquireProviderRefreshLock attempts to acquire the per-user refresh lock
// (storage.ProviderRefreshLockStore).
func (s *Store) AcquireProviderRefreshLock(ctx context.Context, userID string, ttl time.Duration) (lockValue string, acquired bool, err error) {
	op := s.startTracedOp(ctx, "acquire_provider_refresh_lock")
	defer op.end(&err)

	if userID == "" {
		return "", false, fmt.Errorf("userID cannot be empty")
	}
	if err = validateInputLength(userID); err != nil {
		return "", false, err
	}
	lockValue, acquired, err = s.acquireLock(op.ctx, s.providerRefreshLockKey(userID), ttl)
	if err != nil {
		return "", false, fmt.Errorf("failed to acquire provider refresh lock: %w", err)
	}
	return lockValue, acquired, nil
}

// acquireLock takes the lock at key with one SET NX PX, so no GET+SET race
// exists, and returns the random value that releases it.
func (s *Store) acquireLock(ctx context.Context, key string, ttl time.Duration) (string, bool, error) {
	// 128-bit random hex token identifying this one lock acquisition,
	// enabling the owner-only compare-and-delete release.
	lockValue, err := helpers.RandomHexToken(16)
	if err != nil {
		return "", false, fmt.Errorf("failed to generate lock value: %w", err)
	}

	millis := max(ttl.Milliseconds(), 1)
	err = s.client.Do(ctx, s.client.B().Set().Key(key).Value(lockValue).Nx().PxMilliseconds(millis).Build()).Error()
	if err == nil {
		return lockValue, true, nil
	}
	if vk.IsValkeyNil(err) {
		// SET NX returned nil — the lock is held by another owner.
		return "", false, nil
	}
	return "", false, err
}

// luaScriptCompareAndDelete deletes a key only when its value still matches
// the caller's. GET+compare+DEL must be one atomic script: a non-atomic
// sequence could delete a value written between the compare and the delete,
// such as a successor's lock.
//
// KEYS[1] = key, ARGV[1] = the expected value. Returns 1 when deleted.
const luaScriptCompareAndDelete = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
`

// compareAndDelete runs luaScriptCompareAndDelete.
func (s *Store) compareAndDelete(ctx context.Context, key, expected string) (bool, error) {
	deleted, err := s.client.Do(ctx,
		s.client.B().Eval().Script(luaScriptCompareAndDelete).Numkeys(1).Key(key).Arg(expected).Build(),
	).AsInt64()
	return deleted == 1, err
}

// ReleaseProviderRefreshLock releases the lock iff lockValue matches the
// current holder (storage.ProviderRefreshLockStore). A mismatched, expired,
// or missing lock is a silent no-op.
func (s *Store) ReleaseProviderRefreshLock(ctx context.Context, userID, lockValue string) (err error) {
	op := s.startTracedOp(ctx, "release_provider_refresh_lock")
	defer op.end(&err)

	if _, err = s.compareAndDelete(op.ctx, s.providerRefreshLockKey(userID), lockValue); err != nil {
		return fmt.Errorf("failed to release provider refresh lock: %w", err)
	}
	return nil
}
