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

// TestMemoryDPoPReplayCache_Scale checks that Seen stays fast with many live
// entries.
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
