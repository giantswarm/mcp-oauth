package refresh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/sync/singleflight"
)

// Store is where every replica reads and writes the value held for a key.
type Store[K fmt.Stringer, V any] interface {
	// Load returns the value stored for key.
	Load(ctx context.Context, key K) (V, error)

	// Save stores next, the result of a refresh request sent for old. It
	// returns the value callers get: next, or the value another replica
	// stored first when the store compares old before writing.
	Save(ctx context.Context, key K, old, next V) (V, error)
}

// Locker gives one replica at a time the right to send the refresh request
// for a key.
type Locker[K fmt.Stringer] interface {
	// Acquire takes the lock for key. It returns a value identifying this
	// acquisition, or acquired=false while another holder has it. The lock
	// expires after ttl.
	Acquire(ctx context.Context, key K, ttl time.Duration) (lockValue string, acquired bool, err error)

	// Release releases the lock for key only while lockValue holds it.
	Release(ctx context.Context, key K, lockValue string) error
}

// Config configures a [Coordinator].
type Config[K fmt.Stringer, V any] struct {
	// Store holds the value for every key. Required.
	Store Store[K, V]

	// Locker coordinates replicas. With no Locker, callers in one process
	// still share one refresh request per key, but replicas do not
	// coordinate.
	Locker Locker[K]

	// Refresh sends the refresh request for the stored value and returns
	// the new value. Its context is detached from every caller. Required.
	Refresh func(ctx context.Context, key K, stored V) (V, error)

	// Usable reports whether stored can be returned without a refresh
	// request: it changed since the caller observed it, or it does not
	// expire soon. observed is the zero value when the caller saw nothing.
	// Required.
	Usable func(stored, observed V) bool

	// WaitTimeout bounds a call to Token, and the refresh request and write
	// that follow it. Required.
	WaitTimeout time.Duration

	// LockTTL is the lock's lifetime. It must exceed WaitTimeout. The
	// refresh request and its write end by LockTTL less LockTTL/10 after the
	// lock was taken, so they finish while the lock still holds.
	LockTTL time.Duration

	// PollInterval is how often a caller waiting for another replica reads
	// the store again. Required.
	PollInterval time.Duration

	// Logger receives debug and warning records. Keys are logged under
	// "key": give K a LogValue method when String exposes personal data.
	// Nil discards them.
	Logger *slog.Logger
}

// Coordinator returns usable values for keys, sending at most one refresh
// request per stored value across the callers and replicas that share its
// Store and Locker.
type Coordinator[K fmt.Stringer, V any] struct {
	cfg     Config[K, V]
	flights singleflight.Group
}

// New returns a Coordinator for cfg.
func New[K fmt.Stringer, V any](cfg Config[K, V]) (*Coordinator[K, V], error) {
	switch {
	case cfg.Store == nil:
		return nil, errors.New("refresh: Store is required")
	case cfg.Refresh == nil:
		return nil, errors.New("refresh: Refresh is required")
	case cfg.Usable == nil:
		return nil, errors.New("refresh: Usable is required")
	case cfg.WaitTimeout <= 0:
		return nil, errors.New("refresh: WaitTimeout must be positive")
	case cfg.PollInterval <= 0:
		return nil, errors.New("refresh: PollInterval must be positive")
	case cfg.Locker != nil && cfg.LockTTL <= cfg.WaitTimeout:
		return nil, errors.New("refresh: LockTTL must exceed WaitTimeout")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &Coordinator[K, V]{cfg: cfg}, nil
}

// leaderGoneError marks a run that ended because the context of the caller
// running it ended before the refresh request was sent. Callers whose own
// context is alive start a new run.
type leaderGoneError struct{ err error }

func (e *leaderGoneError) Error() string { return e.err.Error() }
func (e *leaderGoneError) Unwrap() error { return e.err }

// Token returns a usable value for key. observed is the value the caller saw
// when it decided it needed a new one, or the zero value. Callers in this
// process share one run per key; each waits on its own context, at most
// WaitTimeout.
func (c *Coordinator[K, V]) Token(ctx context.Context, key K, observed V) (V, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.WaitTimeout)
	defer cancel()

	for {
		select {
		case res := <-c.flights.DoChan(key.String(), func() (any, error) { return c.shared(ctx, key, observed) }):
			value, again, err := c.result(ctx, res)
			if again {
				continue
			}
			return value, err
		case <-ctx.Done():
			var zero V
			return zero, fmt.Errorf("gave up waiting for an in-flight refresh request: %w", ctx.Err())
		}
	}
}

// shared is the run callers of one key share. It marks an error as
// leaderGoneError when the context of the caller running it ended before
// the refresh request was sent.
func (c *Coordinator[K, V]) shared(ctx context.Context, key K, observed V) (any, error) {
	detached := false
	value, err := c.run(ctx, key, observed, &detached)
	if err != nil && !detached && ctx.Err() != nil {
		return nil, &leaderGoneError{err: err}
	}
	return value, err
}

// result turns a shared run's result into this caller's answer. again
// reports that the run ended with another caller's context while this
// caller's is alive, so this caller starts a new run.
func (c *Coordinator[K, V]) result(ctx context.Context, res singleflight.Result) (value V, again bool, err error) {
	var gone *leaderGoneError
	if errors.As(res.Err, &gone) {
		if ctx.Err() == nil {
			return value, true, nil
		}
		return value, false, gone.err
	}
	if res.Err != nil {
		return value, false, res.Err
	}
	return res.Val.(V), false, nil
}

// run is one shared run: take the lock and refresh, or poll the store until
// the holder's write makes the value usable. detached is set once the
// refresh request is about to be sent.
func (c *Coordinator[K, V]) run(ctx context.Context, key K, observed V, detached *bool) (V, error) {
	if c.cfg.Locker == nil {
		c.cfg.Logger.Debug("No refresh lock, refreshing without replica coordination", "key", key)
		return c.loadOrRefresh(ctx, key, observed, time.Time{}, detached)
	}

	for {
		lockValue, acquired, err := c.cfg.Locker.Acquire(ctx, key, c.cfg.LockTTL)
		if err != nil {
			var zero V
			return zero, err
		}
		if acquired {
			return c.refreshLocked(ctx, key, observed, lockValue, time.Now(), detached)
		}

		if stored, loadErr := c.cfg.Store.Load(ctx, key); loadErr == nil && c.cfg.Usable(stored, observed) {
			c.cfg.Logger.Debug("Adopted a value refreshed by another replica", "key", key)
			return stored, nil
		}

		select {
		case <-ctx.Done():
			var zero V
			return zero, fmt.Errorf("gave up waiting for an in-flight refresh request: %w", ctx.Err())
		case <-time.After(c.cfg.PollInterval):
		}
	}
}

// refreshLocked runs loadOrRefresh under the lock and releases it on every
// path, detached from ctx. A holder that stops is covered by the lock's TTL.
func (c *Coordinator[K, V]) refreshLocked(ctx context.Context, key K, observed V, lockValue string, acquiredAt time.Time, detached *bool) (V, error) {
	defer func() {
		if err := c.cfg.Locker.Release(context.WithoutCancel(ctx), key, lockValue); err != nil {
			c.cfg.Logger.Warn("Failed to release refresh lock", "key", key, "error", err)
		}
	}()
	return c.loadOrRefresh(ctx, key, observed, acquiredAt.Add(c.cfg.LockTTL-c.cfg.LockTTL/10), detached)
}

// loadOrRefresh reads the stored value again and returns it when usable.
// Otherwise it sends the refresh request and stores the result, detached
// from ctx: aborting once the request is sent could lose a rotated refresh
// token that nobody stored. They end WaitTimeout after the request starts, or
// at lockEnd when that is earlier and set.
func (c *Coordinator[K, V]) loadOrRefresh(ctx context.Context, key K, observed V, lockEnd time.Time, detached *bool) (V, error) {
	var zero V
	stored, err := c.cfg.Store.Load(ctx, key)
	if err != nil {
		return zero, err
	}
	if c.cfg.Usable(stored, observed) {
		c.cfg.Logger.Debug("Stored value already usable, skipping the refresh request", "key", key)
		return stored, nil
	}

	*detached = true
	deadline := time.Now().Add(c.cfg.WaitTimeout)
	if !lockEnd.IsZero() && lockEnd.Before(deadline) {
		deadline = lockEnd
	}
	refreshCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()

	next, err := c.cfg.Refresh(refreshCtx, key, stored)
	if err != nil {
		return zero, err
	}
	saved, err := c.cfg.Store.Save(refreshCtx, key, stored, next)
	if err != nil {
		return zero, err
	}
	c.cfg.Logger.Debug("Refreshed and stored", "key", key)
	return saved, nil
}
