package refresh

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

type testKey string

func (k testKey) String() string { return string(k) }

// memStore holds one string per key. Usable values differ from the observed
// one; save hands out override when set, as a store that lost a
// compare-and-swap would.
type memStore struct {
	mu        sync.Mutex
	values    map[testKey]string
	loadErr   error
	loadDelay time.Duration
	override  string
	saves     atomic.Int32
}

func newMemStore(key testKey, value string) *memStore {
	return &memStore{values: map[testKey]string{key: value}}
}

func (s *memStore) Load(_ context.Context, key testKey) (string, error) {
	time.Sleep(s.loadDelay)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return "", s.loadErr
	}
	return s.values[key], nil
}

func (s *memStore) Save(_ context.Context, key testKey, _, next string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves.Add(1)
	if s.override != "" {
		s.values[key] = s.override
		return s.override, nil
	}
	s.values[key] = next
	return next, nil
}

func (s *memStore) set(key testKey, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[key] = value
}

func (s *memStore) get(key testKey) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values[key]
}

// memLocker is an expiring lock per key on the test's clock.
type memLocker struct {
	mu         sync.Mutex
	holders    map[testKey]lockEntry
	n          int
	acquiredAt time.Time
}

type lockEntry struct {
	value   string
	expires time.Time
}

func newMemLocker() *memLocker { return &memLocker{holders: map[testKey]lockEntry{}} }

func (l *memLocker) Acquire(_ context.Context, key testKey, ttl time.Duration) (string, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if held, ok := l.holders[key]; ok && time.Now().Before(held.expires) {
		return "", false, nil
	}
	l.n++
	value := fmt.Sprintf("lock-%d", l.n)
	l.holders[key] = lockEntry{value: value, expires: time.Now().Add(ttl)}
	l.acquiredAt = time.Now()
	return value, true, nil
}

func (l *memLocker) Release(_ context.Context, key testKey, value string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.holders[key].value == value {
		delete(l.holders, key)
	}
	return nil
}

func (l *memLocker) holdElsewhere(key testKey, ttl time.Duration) string {
	value, acquired, _ := l.Acquire(context.Background(), key, ttl)
	if !acquired {
		panic("lock already held")
	}
	return value
}

const (
	testWait = 10 * time.Second
	testTTL  = 25 * time.Second
	testPoll = 25 * time.Millisecond
)

func newCoordinator(t *testing.T, store *memStore, locker *memLocker, refresh func(context.Context, testKey, string) (string, error)) *Coordinator[testKey, string] {
	t.Helper()
	config := Config[testKey, string]{
		Store:        store,
		Refresh:      refresh,
		Usable:       func(stored, observed string) bool { return stored != "" && stored != observed },
		WaitTimeout:  testWait,
		LockTTL:      testTTL,
		PollInterval: testPoll,
	}
	if locker != nil {
		config.Locker = locker
	}
	c, err := New(config)
	require.NoError(t, err)
	return c
}

func countingRefresh(calls *atomic.Int32, next string) func(context.Context, testKey, string) (string, error) {
	return func(context.Context, testKey, string) (string, error) {
		calls.Add(1)
		return next, nil
	}
}

func TestToken_ConcurrentCallersSendOneRefreshRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		locker *memLocker
	}{
		{"with locker", newMemLocker()},
		{"without locker", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newMemStore("k", "v1")
				var calls atomic.Int32
				release := make(chan struct{})
				c := newCoordinator(t, store, tc.locker, func(context.Context, testKey, string) (string, error) {
					calls.Add(1)
					<-release
					return "v2", nil
				})

				const callers = 20
				results := make(chan string, callers)
				for range callers {
					go func() {
						got, err := c.Token(t.Context(), "k", "v1")
						require.NoError(t, err)
						results <- got
					}()
				}
				synctest.Wait()
				close(release)

				for range callers {
					require.Equal(t, "v2", <-results)
				}
				require.EqualValues(t, 1, calls.Load())
				require.Equal(t, "v2", store.get("k"))
			})
		})
	}
}

func TestToken_AdoptsValueStoredByLockHolder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("k", "v1")
		locker := newMemLocker()
		other := locker.holdElsewhere("k", testTTL)
		var calls atomic.Int32
		c := newCoordinator(t, store, locker, countingRefresh(&calls, "unused"))

		done := make(chan string)
		go func() {
			got, err := c.Token(t.Context(), "k", "v1")
			require.NoError(t, err)
			done <- got
		}()

		time.Sleep(time.Second)
		store.set("k", "v2")
		require.Equal(t, "v2", <-done)
		require.Zero(t, calls.Load())
		require.NoError(t, locker.Release(t.Context(), "k", other))
	})
}

func TestToken_SurvivorStartsNewRunWhenLeaderIsCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("k", "v1")
		locker := newMemLocker()
		other := locker.holdElsewhere("k", testTTL)
		var calls atomic.Int32
		c := newCoordinator(t, store, locker, countingRefresh(&calls, "v2"))

		leaderCtx, cancelLeader := context.WithCancel(t.Context())
		leaderErr := make(chan error)
		go func() {
			_, err := c.Token(leaderCtx, "k", "v1")
			leaderErr <- err
		}()
		synctest.Wait()

		survivor := make(chan string)
		go func() {
			got, err := c.Token(t.Context(), "k", "v1")
			require.NoError(t, err)
			survivor <- got
		}()
		synctest.Wait()

		cancelLeader()
		require.ErrorIs(t, <-leaderErr, context.Canceled)

		require.NoError(t, locker.Release(t.Context(), "k", other))
		require.Equal(t, "v2", <-survivor)
		require.EqualValues(t, 1, calls.Load())
	})
}

func TestToken_StoreErrorWithLeaderAliveIsReturned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		loadErr := errors.New("store down")
		store := newMemStore("k", "v1")
		store.loadErr = loadErr
		var calls atomic.Int32
		c := newCoordinator(t, store, newMemLocker(), countingRefresh(&calls, "v2"))

		_, err := c.Token(t.Context(), "k", "v1")
		require.ErrorIs(t, err, loadErr)
		require.Zero(t, calls.Load())
	})
}

func TestToken_CallerCancelledAfterRequestSentStillStoresResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("k", "v1")
		sent := make(chan struct{})
		answer := make(chan struct{})
		c := newCoordinator(t, store, newMemLocker(), func(ctx context.Context, _ testKey, _ string) (string, error) {
			close(sent)
			<-answer
			return "v2", ctx.Err()
		})

		ctx, cancel := context.WithCancel(t.Context())
		callerErr := make(chan error)
		go func() {
			_, err := c.Token(ctx, "k", "v1")
			callerErr <- err
		}()
		<-sent
		cancel()
		require.ErrorIs(t, <-callerErr, context.Canceled)

		close(answer)
		synctest.Wait()
		require.Equal(t, "v2", store.get("k"))
	})
}

func TestToken_RefreshRequestEndsBeforeLockExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("k", "v1")
		store.loadDelay = 5 * time.Second
		locker := newMemLocker()
		var deadline time.Time
		c, err := New(Config[testKey, string]{
			Store:  store,
			Locker: locker,
			Refresh: func(ctx context.Context, _ testKey, _ string) (string, error) {
				deadline, _ = ctx.Deadline()
				return "v2", nil
			},
			Usable:       func(stored, observed string) bool { return stored != observed },
			WaitTimeout:  10 * time.Second,
			LockTTL:      11 * time.Second,
			PollInterval: testPoll,
		})
		require.NoError(t, err)

		_, err = c.Token(t.Context(), "k", "v1")
		require.NoError(t, err)
		require.False(t, deadline.IsZero())
		require.True(t, deadline.Before(locker.acquiredAt.Add(11*time.Second)),
			"refresh deadline %v must end before the lock expires at %v", deadline, locker.acquiredAt.Add(11*time.Second))
	})
}

func TestToken_EveryCallerGetsValueStoreHandsOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("k", "v1")
		store.override = "v3"
		var calls atomic.Int32
		c := newCoordinator(t, store, newMemLocker(), countingRefresh(&calls, "v2"))

		const callers = 5
		results := make(chan string, callers)
		for range callers {
			go func() {
				got, err := c.Token(t.Context(), "k", "v1")
				require.NoError(t, err)
				results <- got
			}()
		}
		for range callers {
			require.Equal(t, "v3", <-results)
		}
		require.EqualValues(t, 1, store.saves.Load())
	})
}

func TestToken_UsableValueSendsNoRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("k", "v2")
		var calls atomic.Int32
		c := newCoordinator(t, store, newMemLocker(), countingRefresh(&calls, "unused"))

		got, err := c.Token(t.Context(), "k", "v1")
		require.NoError(t, err)
		require.Equal(t, "v2", got)
		require.Zero(t, calls.Load())
	})
}

func TestToken_GivesUpAfterWaitTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("k", "v1")
		locker := newMemLocker()
		locker.holdElsewhere("k", time.Hour)
		var calls atomic.Int32
		c := newCoordinator(t, store, locker, countingRefresh(&calls, "unused"))

		start := time.Now()
		_, err := c.Token(t.Context(), "k", "v1")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, testWait, time.Since(start))
		require.Zero(t, calls.Load())
	})
}

func TestNew_RefusesInvalidConfig(t *testing.T) {
	valid := func() Config[testKey, string] {
		return Config[testKey, string]{
			Store:        newMemStore("k", ""),
			Locker:       newMemLocker(),
			Refresh:      func(context.Context, testKey, string) (string, error) { return "", nil },
			Usable:       func(string, string) bool { return true },
			WaitTimeout:  testWait,
			LockTTL:      testTTL,
			PollInterval: testPoll,
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Config[testKey, string])
	}{
		{"no store", func(c *Config[testKey, string]) { c.Store = nil }},
		{"no refresh", func(c *Config[testKey, string]) { c.Refresh = nil }},
		{"no usable", func(c *Config[testKey, string]) { c.Usable = nil }},
		{"no wait timeout", func(c *Config[testKey, string]) { c.WaitTimeout = 0 }},
		{"no poll interval", func(c *Config[testKey, string]) { c.PollInterval = 0 }},
		{"lock ttl not above wait timeout", func(c *Config[testKey, string]) { c.LockTTL = c.WaitTimeout }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := valid()
			tc.mutate(&config)
			_, err := New(config)
			require.Error(t, err)
		})
	}

	config := valid()
	_, err := New(config)
	require.NoError(t, err)
}

type delayedLocker struct {
	*memLocker
	delay time.Duration
}

func (l delayedLocker) Acquire(ctx context.Context, key testKey, ttl time.Duration) (string, bool, error) {
	value, acquired, err := l.memLocker.Acquire(ctx, key, ttl)
	if acquired {
		time.Sleep(l.delay)
	}
	return value, acquired, err
}

func TestToken_AcquisitionLatencyCountsAgainstLockTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		locker := delayedLocker{memLocker: newMemLocker(), delay: 2 * time.Second}
		var deadline time.Time
		coordinator, err := New(Config[testKey, string]{
			Store:  newMemStore("key", "old"),
			Locker: locker,
			Refresh: func(ctx context.Context, _ testKey, _ string) (string, error) {
				deadline, _ = ctx.Deadline()
				return "new", nil
			},
			Usable:       func(stored, observed string) bool { return stored != observed },
			WaitTimeout:  10 * time.Second,
			LockTTL:      11 * time.Second,
			PollInterval: testPoll,
		})
		require.NoError(t, err)
		_, err = coordinator.Token(t.Context(), "key", "old")
		require.NoError(t, err)
		require.True(t, deadline.Before(locker.acquiredAt.Add(11*time.Second)))
	})
}

func TestToken_CancelledBeforeRefreshSendsNoRequest(t *testing.T) {
	for _, duringLoad := range []bool{false, true} {
		t.Run(map[bool]string{false: "before entry", true: "during load"}[duringLoad], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newMemStore("key", "old")
				var calls atomic.Int32
				coordinator := newCoordinator(t, store, newMemLocker(), countingRefresh(&calls, "new"))
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if duringLoad {
					store.loadDelay = 2 * time.Second
					go func() {
						time.Sleep(time.Second)
						cancel()
					}()
				} else {
					cancel()
				}
				_, err := coordinator.Token(ctx, "key", "old")
				require.ErrorIs(t, err, context.Canceled)
				time.Sleep(3 * time.Second)
				synctest.Wait()
				require.Zero(t, calls.Load())
				require.Zero(t, store.saves.Load())
			})
		})
	}
}

func TestToken_LoadPastLockDeadlineSendsNoRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("key", "old")
		store.loadDelay = 9950 * time.Millisecond
		var calls atomic.Int32
		coordinator := newCoordinator(t, store, newMemLocker(), countingRefresh(&calls, "new"))
		coordinator.config.LockTTL = 11 * time.Second
		_, err := coordinator.Token(t.Context(), "key", "old")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		synctest.Wait()
		require.Zero(t, calls.Load())
	})
}

func TestToken_StoreFailureWhileLockBusyIsReturned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("key", "old")
		store.loadErr = errors.New("store unavailable")
		locker := newMemLocker()
		locker.holdElsewhere("key", testTTL)
		var calls atomic.Int32
		coordinator := newCoordinator(t, store, locker, countingRefresh(&calls, "unused"))
		_, err := coordinator.Token(t.Context(), "key", "old")
		require.ErrorIs(t, err, store.loadErr)
		require.Zero(t, calls.Load())
	})
}

type nilStore struct{}

func (nilStore) Load(context.Context, testKey) (any, error) { return nil, nil }
func (nilStore) Save(_ context.Context, _ testKey, _, next any) (any, error) {
	return next, nil
}

func TestToken_NilInterfaceValue(t *testing.T) {
	coordinator, err := New(Config[testKey, any]{
		Store:        nilStore{},
		Refresh:      func(context.Context, testKey, any) (any, error) { return nil, nil },
		Usable:       func(any, any) bool { return true },
		WaitTimeout:  testWait,
		PollInterval: testPoll,
	})
	require.NoError(t, err)
	value, err := coordinator.Token(t.Context(), "key", nil)
	require.NoError(t, err)
	require.Nil(t, value)
}
