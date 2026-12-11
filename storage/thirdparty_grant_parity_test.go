package storage_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

// TestThirdPartyGrantStore_BackendParity verifies that the memory and valkey
// backends implement thirdparty.GrantStore identically.
func TestThirdPartyGrantStore_BackendParity(t *testing.T) {
	backends := []struct {
		name    string
		factory func(t *testing.T) storage.Combined
	}{
		{name: storage.BackendMemory, factory: newMemoryBackend},
		{name: storage.BackendValkey, factory: newValkeyBackend},
	}

	alice := thirdparty.GrantKey{
		Owner:  providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "alice"},
		Client: "github",
	}

	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			t.Run("save_get_delete", func(t *testing.T) {
				grants := requireThirdPartyGrantStore(t, b.factory(t))
				ctx := t.Context()

				_, err := grants.Get(ctx, alice)
				require.ErrorIs(t, err, thirdparty.ErrGrantNotFound)

				require.NoError(t, grants.Save(ctx, alice, []byte("sealed-1\x00\xff"), 0))
				got, err := grants.Get(ctx, alice)
				require.NoError(t, err)
				require.Equal(t, []byte("sealed-1\x00\xff"), got, "binary values round-trip")

				require.NoError(t, grants.Save(ctx, alice, []byte("sealed-2"), 0))
				got, err = grants.Get(ctx, alice)
				require.NoError(t, err)
				require.Equal(t, []byte("sealed-2"), got, "Save replaces")

				require.NoError(t, grants.Delete(ctx, alice))
				_, err = grants.Get(ctx, alice)
				require.ErrorIs(t, err, thirdparty.ErrGrantNotFound)
				require.NoError(t, grants.Delete(ctx, alice), "deleting a missing grant is not an error")
			})

			t.Run("keys_are_independent", func(t *testing.T) {
				grants := requireThirdPartyGrantStore(t, b.factory(t))
				ctx := t.Context()

				others := []thirdparty.GrantKey{
					{Owner: providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "bob"}, Client: "github"},
					{Owner: alice.Owner, Client: "gitlab"},
					{Owner: providers.SubjectIdentifier{Issuer: "https://other.example", Subject: "alice"}, Client: "github"},
				}
				require.NoError(t, grants.Save(ctx, alice, []byte("alice"), 0))
				for _, other := range others {
					_, err := grants.Get(ctx, other)
					require.ErrorIs(t, err, thirdparty.ErrGrantNotFound, "%+v", other)
				}

				split := thirdparty.GrantKey{Owner: providers.SubjectIdentifier{Issuer: "ab", Subject: "c"}, Client: "github"}
				shifted := thirdparty.GrantKey{Owner: providers.SubjectIdentifier{Issuer: "a", Subject: "bc"}, Client: "github"}
				require.NoError(t, grants.Save(ctx, split, []byte("split"), 0))
				_, err := grants.Get(ctx, shifted)
				require.ErrorIs(t, err, thirdparty.ErrGrantNotFound, "issuer and subject never run together")
			})

			t.Run("invalid_input_refused", func(t *testing.T) {
				grants := requireThirdPartyGrantStore(t, b.factory(t))
				ctx := t.Context()

				for _, key := range []thirdparty.GrantKey{
					{Owner: providers.SubjectIdentifier{Subject: "alice"}, Client: "github"},
					{Owner: providers.SubjectIdentifier{Issuer: "https://dex.example"}, Client: "github"},
					{Owner: alice.Owner},
				} {
					require.Error(t, grants.Save(ctx, key, []byte("x"), 0), "%+v", key)
					_, err := grants.Get(ctx, key)
					require.Error(t, err)
					require.NotErrorIs(t, err, thirdparty.ErrGrantNotFound)
				}
				require.Error(t, grants.Save(ctx, alice, nil, 0), "an empty grant")
				require.Error(t, grants.Save(ctx, alice, []byte("x"), -time.Second), "a negative ttl")
			})

			t.Run("ttl_expires", func(t *testing.T) {
				grants := requireThirdPartyGrantStore(t, b.factory(t))
				ctx := t.Context()

				require.NoError(t, grants.Save(ctx, alice, []byte("short"), 50*time.Millisecond))
				require.Eventually(t, func() bool {
					_, err := grants.Get(ctx, alice)
					return errors.Is(err, thirdparty.ErrGrantNotFound)
				}, 2*time.Second, 10*time.Millisecond)
			})

			t.Run("ttl_zero_clears_ttl", func(t *testing.T) {
				grants := requireThirdPartyGrantStore(t, b.factory(t))
				ctx := t.Context()

				require.NoError(t, grants.Save(ctx, alice, []byte("v1"), 50*time.Millisecond))
				require.NoError(t, grants.Save(ctx, alice, []byte("v2"), 0))
				_, swapped, err := grants.CompareAndSwap(ctx, alice, []byte("v2"), []byte("v3"), 50*time.Millisecond)
				require.NoError(t, err)
				require.True(t, swapped)
				_, swapped, err = grants.CompareAndSwap(ctx, alice, []byte("v3"), []byte("v4"), 0)
				require.NoError(t, err)
				require.True(t, swapped)

				time.Sleep(150 * time.Millisecond)
				got, err := grants.Get(ctx, alice)
				require.NoError(t, err, "a write with ttl 0 keeps the grant")
				require.Equal(t, []byte("v4"), got)
			})

			t.Run("compare_and_swap", func(t *testing.T) {
				grants := requireThirdPartyGrantStore(t, b.factory(t))
				ctx := t.Context()

				current, swapped, err := grants.CompareAndSwap(ctx, alice, []byte("v1"), []byte("v2"), 0)
				require.NoError(t, err)
				require.False(t, swapped, "nothing is created")
				require.Nil(t, current)
				_, err = grants.Get(ctx, alice)
				require.ErrorIs(t, err, thirdparty.ErrGrantNotFound)

				current, swapped, err = grants.CompareAndSwap(ctx, alice, nil, []byte("v1"), 0)
				require.NoError(t, err)
				require.True(t, swapped)
				require.Equal(t, []byte("v1"), current)

				current, swapped, err = grants.CompareAndSwap(ctx, alice, nil, []byte("other-create"), 0)
				require.NoError(t, err)
				require.False(t, swapped)
				require.Equal(t, []byte("v1"), current)

				current, swapped, err = grants.CompareAndSwap(ctx, alice, []byte("v1"), []byte("v2"), time.Hour)
				require.NoError(t, err)
				require.True(t, swapped)
				require.Equal(t, []byte("v2"), current)

				current, swapped, err = grants.CompareAndSwap(ctx, alice, []byte("v1"), []byte("v3"), 0)
				require.NoError(t, err)
				require.False(t, swapped, "a stale writer loses")
				require.Equal(t, []byte("v2"), current, "and gets the grant that won")

				got, err := grants.Get(ctx, alice)
				require.NoError(t, err)
				require.Equal(t, []byte("v2"), got)
			})

			t.Run("one_of_concurrent_swaps_wins", func(t *testing.T) {
				grants := requireThirdPartyGrantStore(t, b.factory(t))
				ctx := t.Context()
				require.NoError(t, grants.Save(ctx, alice, []byte("v1"), 0))

				const writers = 20
				var (
					wg   sync.WaitGroup
					mu   sync.Mutex
					wins []string
				)
				for i := range writers {
					wg.Go(func() {
						next := fmt.Appendf(nil, "writer-%d", i)
						current, swapped, err := grants.CompareAndSwap(ctx, alice, []byte("v1"), next, 0)
						if err != nil || !swapped {
							return
						}
						mu.Lock()
						wins = append(wins, string(current))
						mu.Unlock()
					})
				}
				wg.Wait()
				require.Len(t, wins, 1)
				got, err := grants.Get(ctx, alice)
				require.NoError(t, err)
				require.Equal(t, wins[0], string(got))
			})

			t.Run("compare_and_delete", func(t *testing.T) {
				grants := requireThirdPartyGrantStore(t, b.factory(t))
				ctx := t.Context()

				require.NoError(t, grants.Save(ctx, alice, []byte("observed"), 0))
				require.NoError(t, grants.Save(ctx, alice, []byte("newer"), 0))
				deleted, err := grants.CompareAndDelete(ctx, alice, []byte("observed"))
				require.NoError(t, err)
				require.False(t, deleted, "a grant saved since it was read survives")
				got, err := grants.Get(ctx, alice)
				require.NoError(t, err)
				require.Equal(t, []byte("newer"), got)

				deleted, err = grants.CompareAndDelete(ctx, alice, []byte("newer"))
				require.NoError(t, err)
				require.True(t, deleted)
				_, err = grants.Get(ctx, alice)
				require.ErrorIs(t, err, thirdparty.ErrGrantNotFound)
			})

			t.Run("refresh_lock", func(t *testing.T) {
				backend := b.factory(t)
				grants := requireThirdPartyGrantStore(t, backend)
				ctx := t.Context()

				lockValue, acquired, err := grants.AcquireRefreshLock(ctx, alice, time.Minute)
				require.NoError(t, err)
				require.True(t, acquired)
				require.NotEmpty(t, lockValue)

				_, acquired, err = grants.AcquireRefreshLock(ctx, alice, time.Minute)
				require.NoError(t, err)
				require.False(t, acquired, "a held lock excludes a second holder")

				bob := thirdparty.GrantKey{Owner: providers.SubjectIdentifier{Issuer: alice.Owner.Issuer, Subject: "bob"}, Client: alice.Client}
				_, acquired, err = grants.AcquireRefreshLock(ctx, bob, time.Minute)
				require.NoError(t, err)
				require.True(t, acquired, "locks are per grant")

				_, acquired, err = requireProviderRefreshLockStore(t, backend).AcquireProviderRefreshLock(ctx, "alice", time.Minute)
				require.NoError(t, err)
				require.True(t, acquired, "grant locks are apart from provider refresh locks")

				require.NoError(t, grants.ReleaseRefreshLock(ctx, alice, "not-the-holder"))
				_, acquired, err = grants.AcquireRefreshLock(ctx, alice, time.Minute)
				require.NoError(t, err)
				require.False(t, acquired, "only the holder releases")

				require.NoError(t, grants.ReleaseRefreshLock(ctx, alice, lockValue))
				require.NoError(t, grants.Save(ctx, alice, []byte("before"), 0))
				expiredLock, acquired, err := grants.AcquireRefreshLock(ctx, alice, 50*time.Millisecond)
				require.NoError(t, err)
				require.True(t, acquired)

				require.Eventually(t, func() bool {
					_, acquired, err := grants.AcquireRefreshLock(ctx, alice, time.Minute)
					return err == nil && acquired
				}, 2*time.Second, 10*time.Millisecond, "a lock expires after its ttl")

				current, swapped, err := grants.CompareAndSwap(ctx, alice, []byte("before"), []byte("successor"), 0)
				require.NoError(t, err)
				require.True(t, swapped)
				require.Equal(t, []byte("successor"), current)

				require.NoError(t, grants.ReleaseRefreshLock(ctx, alice, expiredLock))
				_, acquired, err = grants.AcquireRefreshLock(ctx, alice, time.Minute)
				require.NoError(t, err)
				require.False(t, acquired)

				current, swapped, err = grants.CompareAndSwap(ctx, alice, []byte("before"), []byte("late"), 0)
				require.NoError(t, err)
				require.False(t, swapped)
				require.Equal(t, []byte("successor"), current)
				deleted, err := grants.CompareAndDelete(ctx, alice, []byte("before"))
				require.NoError(t, err)
				require.False(t, deleted)
			})
		})
	}
}

func requireThirdPartyGrantStore(t *testing.T, s storage.Combined) thirdparty.GrantStore {
	t.Helper()
	backend, ok := s.(interface {
		ThirdPartyGrantStore() thirdparty.GrantStore
	})
	require.True(t, ok, "backend must provide ThirdPartyGrantStore")
	return backend.ThirdPartyGrantStore()
}
