package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMemoryDPoPReplayCache(t *testing.T) {
	cache := NewMemoryDPoPReplayCache()

	t.Run("first call returns false", func(t *testing.T) {
		seen, err := cache.Seen(t.Context(), "jti-new", 5*time.Minute)
		require.NoError(t, err)
		require.False(t, seen)
	})

	t.Run("second call returns true", func(t *testing.T) {
		seen, err := cache.Seen(t.Context(), "jti-new", 5*time.Minute)
		require.NoError(t, err)
		require.True(t, seen)
	})

	t.Run("an expired jti is recorded again and then detected", func(t *testing.T) {
		// Record with a TTL that is already expired.
		seen, err := cache.Seen(t.Context(), "jti-expired-evict", -time.Millisecond)
		require.NoError(t, err)
		require.False(t, seen)

		// The expired entry is evicted, so the jti is new again.
		seen, err = cache.Seen(t.Context(), "jti-expired-evict", 5*time.Minute)
		require.NoError(t, err)
		require.False(t, seen)

		// The fresh record must survive the eviction of the expired one.
		seen, err = cache.Seen(t.Context(), "jti-expired-evict", 5*time.Minute)
		require.NoError(t, err)
		require.True(t, seen)
	})
}

func TestMemoryDPoPReplayCache_MaxEntries(t *testing.T) {
	t.Run("a full cache refuses a new jti and still detects replays", func(t *testing.T) {
		cache := NewMemoryDPoPReplayCacheWithLimit(2)
		for _, jti := range []string{"a", "b"} {
			seen, err := cache.Seen(t.Context(), jti, 5*time.Minute)
			require.NoError(t, err)
			require.False(t, seen)
		}

		_, err := cache.Seen(t.Context(), "c", 5*time.Minute)
		require.ErrorIs(t, err, ErrDPoPReplayCacheFull)

		seen, err := cache.Seen(t.Context(), "a", 5*time.Minute)
		require.NoError(t, err)
		require.True(t, seen)
	})

	t.Run("expired entries are evicted before the limit is checked", func(t *testing.T) {
		cache := NewMemoryDPoPReplayCacheWithLimit(1)
		_, err := cache.Seen(t.Context(), "a", -time.Millisecond)
		require.NoError(t, err)

		seen, err := cache.Seen(t.Context(), "b", 5*time.Minute)
		require.NoError(t, err)
		require.False(t, seen)

		_, err = cache.Seen(t.Context(), "c", 5*time.Minute)
		require.ErrorIs(t, err, ErrDPoPReplayCacheFull)
	})
}

func TestMemoryAssertionReplayStore_NoEntryLimit(t *testing.T) {
	store := NewMemoryAssertionReplayStore()
	for i := range DefaultMemoryDPoPReplayCacheMaxEntries + 1 {
		seen, err := store.Seen(t.Context(), fmt.Sprintf("assertion-%d", i), 5*time.Minute)
		require.NoError(t, err)
		require.False(t, seen)
	}
}

// TestMemoryDPoPReplayCache_Scale guards against a Seen call whose cost grows
// with the number of live entries: a full scan per call makes this loop
// quadratic and takes many seconds, while expiry-ordered eviction keeps it
// well under the bound.
func TestMemoryDPoPReplayCache_Scale(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test skipped in -short mode")
	}
	const n = 50000
	cache := NewMemoryDPoPReplayCache()

	start := time.Now()
	for i := range n {
		seen, err := cache.Seen(t.Context(), fmt.Sprintf("jti-%d", i), 5*time.Minute)
		require.NoError(t, err)
		require.False(t, seen)
	}
	require.Less(t, time.Since(start), time.Second, "%d unique inserts took too long", n)
}
