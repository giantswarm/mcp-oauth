package refresh

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

var errRejected = errors.New("refresh token rejected")

// rejectingCoordinator refreshes with refresh and replaces a value whose
// refresh request failed with errRejected by "replacement", or removes it when
// remove is set.
func rejectingCoordinator(t *testing.T, store *memStore, remove bool, refresh func(context.Context, testKey, string) (string, error)) *Coordinator[testKey, string] {
	t.Helper()
	c, err := New(Config[testKey, string]{
		Store:   store,
		Locker:  newMemLocker(),
		Refresh: refresh,
		Rejected: func(_ string, err error) *Rejection[string] {
			if !errors.Is(err, errRejected) {
				return nil
			}
			return &Rejection[string]{Replacement: "replacement", Remove: remove}
		},
		Usable:       func(stored, observed string) bool { return stored != "" && stored != observed },
		WaitTimeout:  testWait,
		LockTTL:      testTTL,
		PollInterval: testPoll,
	})
	require.NoError(t, err)
	return c
}

func TestToken_RejectedRefreshStoresReplacement(t *testing.T) {
	store := newMemStore("k", "v1")
	c := rejectingCoordinator(t, store, false, func(context.Context, testKey, string) (string, error) {
		return "", errRejected
	})

	_, err := c.Token(t.Context(), "k", "v1")
	require.ErrorIs(t, err, errRejected)
	require.Equal(t, "replacement", store.get("k"))
}

func TestToken_RejectedRefreshKeepsValueStoredSince(t *testing.T) {
	store := newMemStore("k", "v1")
	c := rejectingCoordinator(t, store, false, func(context.Context, testKey, string) (string, error) {
		// A sign-in replaces the value while the rejected request is out.
		store.set("k", "v-login")
		return "", errRejected
	})

	_, err := c.Token(t.Context(), "k", "v1")
	require.ErrorIs(t, err, errRejected)
	require.Equal(t, "v-login", store.get("k"))
}

func TestToken_RetryableRefreshFailureKeepsValue(t *testing.T) {
	store := newMemStore("k", "v1")
	errDown := errors.New("provider down")
	c := rejectingCoordinator(t, store, false, func(context.Context, testKey, string) (string, error) {
		return "", errDown
	})

	_, err := c.Token(t.Context(), "k", "v1")
	require.ErrorIs(t, err, errDown)
	require.Equal(t, "v1", store.get("k"))
	require.Zero(t, store.writes.Load())
}

func TestToken_RejectedRefreshReplacementWriteFailureKeepsRefreshError(t *testing.T) {
	store := newMemStore("k", "v1")
	store.writeErr = errors.New("store down")
	store.failedWrites = 1
	c := rejectingCoordinator(t, store, false, func(context.Context, testKey, string) (string, error) {
		return "", errRejected
	})

	_, err := c.Token(t.Context(), "k", "v1")
	require.ErrorIs(t, err, errRejected)
	require.Equal(t, "v1", store.get("k"))
}

func TestToken_RejectedRefreshRemovesEntry(t *testing.T) {
	store := newMemStore("k", "v1")
	c := rejectingCoordinator(t, store, true, func(context.Context, testKey, string) (string, error) {
		return "", errRejected
	})

	_, err := c.Token(t.Context(), "k", "v1")
	require.ErrorIs(t, err, errRejected)
	_, version, err := store.Load(t.Context(), "k")
	require.NoError(t, err)
	require.Empty(t, version)

	_, err = c.Token(t.Context(), "k", "v1")
	require.ErrorIs(t, err, ErrEntryNotFound)
}

func TestToken_RejectedRefreshKeepsEntryStoredSinceInsteadOfRemoving(t *testing.T) {
	store := newMemStore("k", "v1")
	c := rejectingCoordinator(t, store, true, func(context.Context, testKey, string) (string, error) {
		store.set("k", "v-login")
		return "", errRejected
	})

	_, err := c.Token(t.Context(), "k", "v1")
	require.ErrorIs(t, err, errRejected)
	require.Equal(t, "v-login", store.get("k"))
}
