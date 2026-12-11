package refresh

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

func TestUpdate_RecomputesAgainstCurrentVersion(t *testing.T) {
	store := newMemStore("key", "old")
	coordinator := newCoordinator(t, store, newMemLocker(), func(context.Context, testKey, string) (string, error) {
		t.Fatal("update sends no refresh request")
		return "", nil
	})
	var seen []string
	value, err := coordinator.Update(t.Context(), "key", func(_ context.Context, current string, found bool) (string, error) {
		require.True(t, found)
		seen = append(seen, current)
		if current == "old" {
			store.set("key", "concurrent")
		}
		return current + "+updated", nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"old", "concurrent"}, seen)
	require.Equal(t, "concurrent+updated", value)
	require.Equal(t, value, store.get("key"))
}

func TestUpdate_CreatesAbsentEntry(t *testing.T) {
	store := newMemStore("other", "old")
	coordinator := newCoordinator(t, store, nil, func(context.Context, testKey, string) (string, error) {
		t.Fatal("update sends no refresh request")
		return "", nil
	})
	value, err := coordinator.Update(t.Context(), "key", func(_ context.Context, current string, found bool) (string, error) {
		require.False(t, found)
		require.Empty(t, current)
		return "new", nil
	})
	require.NoError(t, err)
	require.Equal(t, "new", value)
}

func TestDelete_OnlyDeletesTheVersionPassedToCallback(t *testing.T) {
	callbackFailure := errors.New("revocation failed")
	for _, test := range []struct {
		name        string
		replacement string
		callbackErr error
		wantErr     error
		wantStored  string
	}{
		{name: "delete after callback"},
		{name: "callback failure", callbackErr: callbackFailure, wantErr: callbackFailure, wantStored: "old"},
		{name: "version changed", replacement: "next", wantErr: ErrVersionConflict, wantStored: "next"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := newMemStore("key", "old")
			locker := newMemLocker()
			coordinator := newCoordinator(t, store, locker, func(context.Context, testKey, string) (string, error) {
				t.Fatal("delete sends no refresh request")
				return "", nil
			})
			calls := 0
			err := coordinator.Delete(t.Context(), "key", func(ctx context.Context, current string) error {
				calls++
				require.Equal(t, "old", current)
				_, acquired, err := locker.Acquire(ctx, "key", testTTL)
				require.NoError(t, err)
				require.False(t, acquired)
				if test.replacement != "" {
					store.set("key", test.replacement)
				}
				return test.callbackErr
			})
			require.ErrorIs(t, err, test.wantErr)
			require.Equal(t, 1, calls)
			require.Equal(t, test.wantStored, store.get("key"))
		})
	}
}

func TestUpdateOnce_PreparesOnceAndPreservesConcurrentWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("key", "old")
		writeFailure := errors.New("store unavailable")
		store.writeErr, store.failedWrites = writeFailure, 1
		locker := newMemLocker()
		coordinator := newCoordinator(t, store, locker, func(context.Context, testKey, string) (string, error) {
			t.Fatal("update sends no refresh request")
			return "", nil
		})
		coordinator.config.IsRetryableWriteError = func(err error) bool { return errors.Is(err, writeFailure) }
		calls := 0
		result, err := coordinator.UpdateOnce(t.Context(), "key", func(ctx context.Context, current string, found bool) (string, error) {
			calls++
			require.True(t, found)
			require.Equal(t, "old", current)
			_, acquired, err := locker.Acquire(ctx, "key", testTTL)
			require.NoError(t, err)
			require.False(t, acquired)
			return "new", nil
		})
		require.NoError(t, err)
		require.Equal(t, "new", result)
		require.Equal(t, 1, calls)
		require.EqualValues(t, 2, store.writes.Load())

		_, err = coordinator.UpdateOnce(t.Context(), "key", func(context.Context, string, bool) (string, error) {
			calls++
			store.set("key", "winner")
			return "discarded", nil
		})
		require.ErrorIs(t, err, ErrVersionConflict)
		require.Equal(t, "winner", store.get("key"))
		require.Equal(t, 2, calls)
	})
}
