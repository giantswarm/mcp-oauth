package memory

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

// A refresher that stalls past its lock must neither overwrite nor delete
// the grant a successor wrote in the meantime: it adopts the successor's.
func TestThirdPartyGrantStalledRefresherAdoptsSuccessor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := New(WithCleanupInterval(time.Hour))
		t.Cleanup(store.Stop)
		grants := store.ThirdPartyGrantStore()
		ctx := t.Context()
		key := thirdparty.GrantKey{
			Owner:  providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "alice"},
			Client: "github",
		}
		require.NoError(t, grants.Save(ctx, key, []byte("v1"), 0))

		_, acquired, err := grants.AcquireRefreshLock(ctx, key, 25*time.Second)
		require.NoError(t, err)
		require.True(t, acquired)
		observedByStalled, err := grants.Get(ctx, key)
		require.NoError(t, err)

		time.Sleep(30 * time.Second)

		successorLock, acquired, err := grants.AcquireRefreshLock(ctx, key, 25*time.Second)
		require.NoError(t, err)
		require.True(t, acquired, "the stalled holder's lock expired")
		observedBySuccessor, err := grants.Get(ctx, key)
		require.NoError(t, err)
		_, swapped, err := grants.CompareAndSwap(ctx, key, observedBySuccessor, []byte("v2"), 0)
		require.NoError(t, err)
		require.True(t, swapped)
		require.NoError(t, grants.ReleaseRefreshLock(ctx, key, successorLock))

		current, swapped, err := grants.CompareAndSwap(ctx, key, observedByStalled, []byte("stale"), 0)
		require.NoError(t, err)
		require.False(t, swapped)
		require.Equal(t, []byte("v2"), current, "the stalled refresher gets the successor's grant to adopt")

		deleted, err := grants.CompareAndDelete(ctx, key, observedByStalled)
		require.NoError(t, err)
		require.False(t, deleted, "nor can it delete the successor's grant")
	})
}

func TestThirdPartyGrantsExpireOnCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := New(WithCleanupInterval(time.Hour))
		t.Cleanup(store.Stop)
		grants := store.ThirdPartyGrantStore()
		key := thirdparty.GrantKey{
			Owner:  providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "alice"},
			Client: "github",
		}
		require.NoError(t, grants.Save(t.Context(), key, []byte("v1"), time.Minute))
		_, _, err := grants.AcquireRefreshLock(t.Context(), key, time.Minute)
		require.NoError(t, err)

		time.Sleep(2 * time.Minute)
		store.cleanup()

		require.Empty(t, store.thirdPartyGrants.grants)
		require.Empty(t, store.thirdPartyGrants.locks)
	})
}
