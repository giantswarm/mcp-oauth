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

// memStore changes the version on each stored value.
type memStore struct {
	mu            sync.Mutex
	values        map[testKey]string
	versions      map[testKey]string
	sequence      int
	loadErr       error
	loadDelay     time.Duration
	writeErr      error
	failedWrites  int32
	commitOnError bool
	beforeWrite   func()
	writes        atomic.Int32
}

func newMemStore(key testKey, value string) *memStore {
	return &memStore{
		values: map[testKey]string{key: value}, versions: map[testKey]string{key: "1"}, sequence: 1,
	}
}

func (s *memStore) Load(_ context.Context, key testKey) (string, string, error) {
	time.Sleep(s.loadDelay)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return "", "", s.loadErr
	}
	return s.values[key], s.versions[key], nil
}

func (s *memStore) CompareAndSwap(_ context.Context, key testKey, version string, next string) (string, string, bool, error) {
	if s.beforeWrite != nil {
		s.beforeWrite()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt := s.writes.Add(1)
	if s.versions[key] != version {
		return s.values[key], s.versions[key], false, nil
	}
	if attempt <= s.failedWrites {
		if s.commitOnError {
			s.setLocked(key, next)
		}
		return "", "", false, s.writeErr
	}
	s.setLocked(key, next)
	return next, s.versions[key], true, nil
}

func (s *memStore) set(key testKey, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setLocked(key, value)
}

func (s *memStore) setLocked(key testKey, value string) {
	s.sequence++
	s.values[key] = value
	s.versions[key] = fmt.Sprint(s.sequence)
}

func (s *memStore) delete(key testKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.values, key)
	delete(s.versions, key)
}

func (s *memStore) CompareAndDelete(_ context.Context, key testKey, version string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version == "" || s.versions[key] != version {
		return false, nil
	}
	delete(s.values, key)
	delete(s.versions, key)
	return true, nil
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
		Usable:       func(_ testKey, stored, observed string) bool { return stored != "" && stored != observed },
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
			Usable:       func(_ testKey, stored, observed string) bool { return stored != observed },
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

func TestToken_AdoptsConcurrentWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("k", "v1")
		var calls atomic.Int32
		c := newCoordinator(t, store, newMemLocker(), func(context.Context, testKey, string) (string, error) {
			calls.Add(1)
			store.set("k", "v3")
			return "v2", nil
		})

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
		require.EqualValues(t, 1, store.writes.Load())
		require.EqualValues(t, 1, calls.Load())
		require.Equal(t, "v3", store.get("k"))
	})
}

func TestToken_RetriesConditionalWriteWithoutRefreshingAgain(t *testing.T) {
	writeFailure := errors.New("storage unavailable")
	for _, test := range []struct {
		name        string
		retry       bool
		committed   bool
		failed      int32
		writes      int32
		wantErr     error
		storedValue string
	}{
		{name: "temporary failure", retry: true, failed: 1, writes: 2, storedValue: "new"},
		{name: "commit with lost response", retry: true, committed: true, failed: 1, writes: 2, storedValue: "new"},
		{name: "terminal failure", failed: 1, writes: 1, wantErr: writeFailure, storedValue: "old"},
		{name: "deadline exhausted", retry: true, failed: 1000, wantErr: context.DeadlineExceeded, storedValue: "old"},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newMemStore("key", "old")
				store.writeErr = writeFailure
				store.failedWrites = test.failed
				store.commitOnError = test.committed
				var calls atomic.Int32
				coordinator := newCoordinator(t, store, newMemLocker(), countingRefresh(&calls, "new"))
				coordinator.config.IsRetryableWriteError = func(err error) bool {
					return test.retry && errors.Is(err, writeFailure)
				}

				value, err := coordinator.Token(t.Context(), "key", "old")
				if test.wantErr != nil {
					if errors.Is(test.wantErr, context.DeadlineExceeded) {
						require.Error(t, err)
						require.True(t, errors.Is(err, context.DeadlineExceeded) || errors.Is(err, writeFailure))
					} else {
						require.ErrorIs(t, err, test.wantErr)
					}
				} else {
					require.NoError(t, err)
					require.Equal(t, "new", value)
				}
				synctest.Wait()
				require.Equal(t, test.storedValue, store.get("key"))
				require.EqualValues(t, 1, calls.Load())
				if test.writes != 0 {
					require.Equal(t, test.writes, store.writes.Load())
				} else {
					require.Greater(t, store.writes.Load(), int32(1))
					require.Less(t, store.writes.Load(), test.failed)
				}
			})
		})
	}
}

func TestToken_LeavesDeletedEntryAbsent(t *testing.T) {
	store := newMemStore("key", "old")
	coordinator := newCoordinator(t, store, newMemLocker(), func(context.Context, testKey, string) (string, error) {
		store.delete("key")
		return "new", nil
	})
	_, err := coordinator.Token(t.Context(), "key", "old")
	require.ErrorIs(t, err, ErrEntryNotFound)
	require.Empty(t, store.get("key"))
	require.EqualValues(t, 1, store.writes.Load())
}

func TestToken_ExpiredHolderCannotOverwriteSuccessor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore("key", "old")
		locker := newMemLocker()
		writeStarted := make(chan struct{})
		resumeWrite := make(chan struct{})
		var writesStarted atomic.Int32
		store.beforeWrite = func() {
			if writesStarted.Add(1) == 1 {
				close(writeStarted)
				<-resumeWrite
			}
		}
		var calls atomic.Int32
		first := newCoordinator(t, store, locker, countingRefresh(&calls, "stale"))
		second := newCoordinator(t, store, locker, countingRefresh(&calls, "unexpected"))
		firstError := make(chan error, 1)
		go func() {
			_, err := first.Token(t.Context(), "key", "old")
			firstError <- err
		}()
		<-writeStarted
		time.Sleep(testTTL)
		require.ErrorIs(t, <-firstError, context.DeadlineExceeded)
		value, err := second.Update(t.Context(), "key", func(context.Context, string, bool) (string, error) {
			return "current", nil
		})
		require.NoError(t, err)
		require.Equal(t, "current", value)
		close(resumeWrite)
		synctest.Wait()
		require.Equal(t, "current", store.get("key"))
		require.EqualValues(t, 2, store.writes.Load())
		require.EqualValues(t, 1, calls.Load())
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
			Usable:       func(testKey, string, string) bool { return true },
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
			Usable:       func(_ testKey, stored, observed string) bool { return stored != observed },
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
				require.Zero(t, store.writes.Load())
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

func (nilStore) Load(context.Context, testKey) (any, string, error) { return nil, "1", nil }
func (nilStore) CompareAndSwap(_ context.Context, _ testKey, _ string, next any) (any, string, bool, error) {
	return next, "2", true, nil
}

func (nilStore) CompareAndDelete(context.Context, testKey, string) (bool, error) {
	return true, nil
}

func TestToken_NilInterfaceValue(t *testing.T) {
	coordinator, err := New(Config[testKey, any]{
		Store:        nilStore{},
		Refresh:      func(context.Context, testKey, any) (any, error) { return nil, nil },
		Usable:       func(testKey, any, any) bool { return true },
		WaitTimeout:  testWait,
		PollInterval: testPoll,
	})
	require.NoError(t, err)
	value, err := coordinator.Token(t.Context(), "key", nil)
	require.NoError(t, err)
	require.Nil(t, value)
}
