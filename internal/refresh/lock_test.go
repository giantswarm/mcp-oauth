package refresh

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

type failingLocker struct{ *memLocker }

var errLockUnavailable = errors.New("lock unavailable")

func (failingLocker) Acquire(context.Context, testKey, time.Duration) (string, bool, error) {
	return "", false, errLockUnavailable
}

func TestAcquireLock(t *testing.T) {
	for _, mode := range []string{"acquired", "no locker", "busy", "cancelled", "acquire error", "expired acquisition"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newMemStore("key", "old")
				locker := newMemLocker()
				var calls atomic.Int32
				coordinator := newCoordinator(t, store, locker, countingRefresh(&calls, "unused"))
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				switch mode {
				case "no locker":
					coordinator.config.Locker = nil
				case "busy":
					locker.holdElsewhere("key", time.Hour)
				case "cancelled":
					cancel()
				case "acquire error":
					coordinator.config.Locker = failingLocker{locker}
				case "expired acquisition":
					coordinator.config.LockTTL = 11 * time.Second
					coordinator.config.Locker = delayedLocker{memLocker: locker, delay: 9990 * time.Millisecond}
				}
				release, acquired, err := coordinator.AcquireLock(ctx, "key")
				require.NotNil(t, release)
				defer release()
				switch mode {
				case "acquired":
					require.NoError(t, err)
					require.True(t, acquired)
					cancel()
					release()
					_, reacquired, err := locker.Acquire(t.Context(), "key", testTTL)
					require.NoError(t, err)
					require.True(t, reacquired)
				case "no locker":
					require.NoError(t, err)
					require.False(t, acquired)
				case "cancelled":
					require.ErrorIs(t, err, context.Canceled)
				case "acquire error":
					require.ErrorIs(t, err, errLockUnavailable)
				default:
					require.ErrorIs(t, err, context.DeadlineExceeded)
					require.False(t, acquired)
				}
				require.Zero(t, calls.Load())
				require.Zero(t, store.writes.Load())
			})
		})
	}
}

type slowReleaseLocker struct{ *memLocker }

func (l slowReleaseLocker) Release(ctx context.Context, key testKey, value string) error {
	<-ctx.Done()
	return l.memLocker.Release(context.WithoutCancel(ctx), key, value)
}

func TestToken_ReleaseIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("key", "old")
		locker := newMemLocker()
		var calls atomic.Int32
		coordinator := newCoordinator(t, store, locker, countingRefresh(&calls, "new"))
		coordinator.config.Locker = slowReleaseLocker{locker}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err := coordinator.Token(ctx, "key", "old")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		time.Sleep(testWait)
		synctest.Wait()
		require.Equal(t, "new", store.get("key"))
		_, acquired, err := locker.Acquire(t.Context(), "key", testTTL)
		require.NoError(t, err)
		require.True(t, acquired)
	})
}

type privateErrorLocker struct{ *memLocker }

func (privateErrorLocker) Release(context.Context, testKey, string) error {
	return errors.New("private-storage-error-with-token")
}

func TestReleaseLock_RedactsBackendError(t *testing.T) {
	var logs bytes.Buffer
	coordinator := newCoordinator(t, newMemStore("key", "old"), newMemLocker(), func(context.Context, testKey, string) (string, error) {
		return "new", nil
	})
	coordinator.config.Locker = privateErrorLocker{newMemLocker()}
	coordinator.config.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	release, acquired, err := coordinator.AcquireLock(t.Context(), "key")
	require.NoError(t, err)
	require.True(t, acquired)
	release()
	require.Contains(t, logs.String(), "Failed to release refresh lock")
	require.NotContains(t, logs.String(), "private-storage-error-with-token")
}
