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

	// LockTTL is the lock lifetime. It must exceed WaitTimeout. Refresh and
	// save contexts expire before this lifetime, measured conservatively
	// from before acquisition. Callbacks must honor context.
	LockTTL time.Duration

	// PollInterval is how often a caller waiting for another replica reads
	// the store again. Required.
	PollInterval time.Duration

	// Logger receives debug and warning records. Keys are logged under
	// "key": give K a LogValue method when String exposes personal data.
	// Nil discards them.
	Logger *slog.Logger
}

// Coordinator serializes refresh requests per key in one process and,
// with a Locker, across replicas while the lock holds. It is an internal
// implementation helper, not an OAuth or MCP protocol concept.
// Key.String must uniquely and stably identify the stored token entry.
type Coordinator[K fmt.Stringer, V any] struct {
	config  Config[K, V]
	flights singleflight.Group
}

// New returns a Coordinator for config.
func New[K fmt.Stringer, V any](config Config[K, V]) (*Coordinator[K, V], error) {
	switch {
	case config.Store == nil:
		return nil, errors.New("refresh: Store is required")
	case config.Refresh == nil:
		return nil, errors.New("refresh: Refresh is required")
	case config.Usable == nil:
		return nil, errors.New("refresh: Usable is required")
	case config.WaitTimeout <= 0:
		return nil, errors.New("refresh: WaitTimeout must be positive")
	case config.PollInterval <= 0:
		return nil, errors.New("refresh: PollInterval must be positive")
	case config.Locker != nil && config.LockTTL <= config.WaitTimeout:
		return nil, errors.New("refresh: LockTTL must exceed WaitTimeout")
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	return &Coordinator[K, V]{config: config}, nil
}

type tokenResult[V any] struct{ value V }

// leaderContextError marks a run that ended because the context of the caller
// running it ended before the refresh request was sent. Callers whose own
// context is alive start a new run.
type leaderContextError struct{ err error }

func (e *leaderContextError) Error() string { return e.err.Error() }
func (e *leaderContextError) Unwrap() error { return e.err }

// Token returns a usable value for key. observed is the value the caller saw
// when it decided it needed a new one, or the zero value. Callers in this
// process share one run per key; each waits on its own context, at most
// WaitTimeout.
func (c *Coordinator[K, V]) Token(ctx context.Context, key K, observed V) (V, error) {
	ctx, cancel := context.WithTimeout(ctx, c.config.WaitTimeout)
	defer cancel()

	for {
		if err := ctx.Err(); err != nil {
			var zero V
			return zero, err
		}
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
// leaderContextError when the context of the caller running it ended before
// the refresh request was sent.
func (c *Coordinator[K, V]) shared(ctx context.Context, key K, observed V) (any, error) {
	detached := false
	value, err := c.run(ctx, key, observed, &detached)
	if err != nil && !detached && ctx.Err() != nil {
		return nil, &leaderContextError{err: err}
	}
	return tokenResult[V]{value: value}, err
}

// result turns a shared run's result into this caller's answer. again
// reports that the run ended with another caller's context while this
// caller's is alive, so this caller starts a new run.
func (c *Coordinator[K, V]) result(ctx context.Context, res singleflight.Result) (value V, again bool, err error) {
	var leaderError *leaderContextError
	if errors.As(res.Err, &leaderError) {
		if ctx.Err() == nil {
			return value, true, nil
		}
		return value, false, leaderError.err
	}
	if res.Err != nil {
		return value, false, res.Err
	}
	return res.Val.(tokenResult[V]).value, false, nil
}

// run is one shared run: take the lock and refresh, or poll the store until
// the holder's write makes the value usable. detached is set once the
// refresh request is about to be sent.
func (c *Coordinator[K, V]) run(ctx context.Context, key K, observed V, detached *bool) (V, error) {
	if c.config.Locker == nil {
		c.config.Logger.Debug("No refresh lock, refreshing without replica coordination", "key", key)
		return c.loadOrRefresh(ctx, key, observed, time.Time{}, detached)
	}

	for {
		release, lockDeadline, acquired, err := c.tryLock(ctx, key)
		if err != nil {
			var zero V
			return zero, err
		}
		if acquired {
			defer release()
			return c.loadOrRefresh(ctx, key, observed, lockDeadline, detached)
		}

		stored, loadErr := c.config.Store.Load(ctx, key)
		if loadErr != nil {
			var zero V
			return zero, loadErr
		}
		if c.config.Usable(stored, observed) {
			c.config.Logger.Debug("Adopted a value refreshed by another replica", "key", key)
			return stored, nil
		}

		select {
		case <-ctx.Done():
			var zero V
			return zero, fmt.Errorf("gave up waiting for an in-flight refresh request: %w", ctx.Err())
		case <-time.After(c.config.PollInterval):
		}
	}
}

// loadOrRefresh reads the stored value again and returns it when usable.
// Otherwise it sends the refresh request and stores the result, detached
// from ctx: aborting once the request is sent could lose a rotated refresh
// token that nobody stored. Their context expires WaitTimeout after the
// request starts, or at lockDeadline when that is earlier and set.
func (c *Coordinator[K, V]) loadOrRefresh(ctx context.Context, key K, observed V, lockDeadline time.Time, detached *bool) (V, error) {
	var zero V
	stored, err := c.config.Store.Load(ctx, key)
	if err != nil {
		return zero, err
	}
	if c.config.Usable(stored, observed) {
		c.config.Logger.Debug("Stored value already usable, skipping the refresh request", "key", key)
		return stored, nil
	}

	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !lockDeadline.IsZero() && !time.Now().Before(lockDeadline) {
		return zero, context.DeadlineExceeded
	}

	*detached = true
	deadline := time.Now().Add(c.config.WaitTimeout)
	if !lockDeadline.IsZero() && lockDeadline.Before(deadline) {
		deadline = lockDeadline
	}
	refreshCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()

	next, err := c.config.Refresh(refreshCtx, key, stored)
	if err != nil {
		return zero, err
	}
	if err := refreshCtx.Err(); err != nil {
		return zero, err
	}
	saved, err := c.config.Store.Save(refreshCtx, key, stored, next)
	if err != nil {
		return zero, err
	}
	c.config.Logger.Debug("Refreshed and stored", "key", key)
	return saved, nil
}
