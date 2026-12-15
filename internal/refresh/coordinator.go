package refresh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/sync/singleflight"
)

// ErrEntryNotFound means there is no value to refresh or adopt.
var ErrEntryNotFound = errors.New("refresh: entry not found")

// ErrVersionConflict means a conditional operation could no longer use the entry it read.
var ErrVersionConflict = errors.New("refresh: entry version changed")

// Store reads and conditionally replaces the value held for a key.
// Versions are opaque and the empty version denotes an absent entry.
type Store[K fmt.Stringer, V any] interface {
	Load(ctx context.Context, key K) (value V, version string, err error)

	// CompareAndSwap stores next only while key holds version. On a
	// mismatch it returns the current entry, with swapped set to false.
	CompareAndSwap(ctx context.Context, key K, version string, next V) (current V, currentVersion string, swapped bool, err error)

	// CompareAndDelete deletes the entry only while it holds version.
	CompareAndDelete(ctx context.Context, key K, version string) (deleted bool, err error)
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

	// IsRetryableWriteError reports whether a conditional write can be retried
	// within the refresh deadline. Nil disables retries.
	IsRetryableWriteError func(error) bool

	// Rejected returns what replaces stored when err, its refresh request's
	// failure, shows the request can never succeed, or nil when it can. The
	// replacement is written only while the entry still holds the version
	// the request was made from, so a value stored since then is never
	// replaced. Nil leaves the entry unchanged on every failure.
	Rejected func(stored V, err error) *Rejection[V]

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

// Rejection replaces a value whose refresh request can never succeed, so no
// caller sends that request again.
type Rejection[V any] struct {
	// Replacement is stored in place of the rejected value.
	Replacement V

	// Remove deletes the entry instead of storing Replacement.
	Remove bool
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
		release, workDeadline, acquired, err := c.tryLock(ctx, key)
		if err != nil {
			var zero V
			return zero, err
		}
		if acquired {
			defer release()
			return c.loadOrRefresh(ctx, key, observed, workDeadline, detached)
		}

		stored, version, loadErr := c.config.Store.Load(ctx, key)
		if loadErr != nil {
			var zero V
			return zero, loadErr
		}
		if version == "" {
			var zero V
			return zero, ErrEntryNotFound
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
// request starts, or at workDeadline when that is earlier and set.
func (c *Coordinator[K, V]) loadOrRefresh(ctx context.Context, key K, observed V, workDeadline time.Time, detached *bool) (V, error) {
	var zero V
	stored, version, err := c.config.Store.Load(ctx, key)
	if err != nil {
		return zero, err
	}
	if version == "" {
		return zero, ErrEntryNotFound
	}
	if c.config.Usable(stored, observed) {
		c.config.Logger.Debug("Stored value already usable, skipping the refresh request", "key", key)
		return stored, nil
	}

	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !workDeadline.IsZero() && !time.Now().Before(workDeadline) {
		return zero, context.DeadlineExceeded
	}

	*detached = true
	deadline := time.Now().Add(c.config.WaitTimeout)
	if !workDeadline.IsZero() && workDeadline.Before(deadline) {
		deadline = workDeadline
	}
	refreshCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()

	next, err := c.config.Refresh(refreshCtx, key, stored)
	if err != nil {
		c.storeRejection(refreshCtx, key, version, stored, err)
		return zero, err
	}
	return c.storeRefreshResult(refreshCtx, key, version, next)
}

// storeRejection replaces a value whose refresh request failed for good, as
// Rejected says, so no later caller, in this process or a replica, sends that
// request again. A failed write is logged only: the caller's answer is the
// refresh request's error either way.
func (c *Coordinator[K, V]) storeRejection(ctx context.Context, key K, version string, stored V, refreshErr error) {
	if c.config.Rejected == nil {
		return
	}
	rejection := c.config.Rejected(stored, refreshErr)
	if rejection == nil {
		return
	}
	var replaced bool
	var err error
	if rejection.Remove {
		replaced, err = c.config.Store.CompareAndDelete(ctx, key, version)
	} else {
		_, _, replaced, err = c.compareAndSwap(ctx, key, version, rejection.Replacement)
	}
	switch {
	case err != nil:
		c.config.Logger.Warn("Could not replace a rejected value", "key", key, "error", err)
	case replaced:
		c.config.Logger.Debug("Replaced a rejected value", "key", key, "removed", rejection.Remove)
	default:
		c.config.Logger.Debug("Kept a value stored since the rejected refresh request", "key", key)
	}
}

func (c *Coordinator[K, V]) storeRefreshResult(ctx context.Context, key K, version string, next V) (V, error) {
	current, currentVersion, swapped, err := c.compareAndSwap(ctx, key, version, next)
	if err != nil {
		var zero V
		return zero, err
	}
	return c.storedRefreshResult(key, current, currentVersion, swapped)
}

func (c *Coordinator[K, V]) compareAndSwap(ctx context.Context, key K, version string, next V) (V, string, bool, error) {
	var zero V
	if err := ctx.Err(); err != nil {
		return zero, "", false, err
	}
	delay := min(c.config.PollInterval, time.Second)
	for {
		current, currentVersion, swapped, err := c.config.Store.CompareAndSwap(ctx, key, version, next)
		if err == nil {
			return current, currentVersion, swapped, nil
		}
		if c.config.IsRetryableWriteError == nil || !c.config.IsRetryableWriteError(err) {
			return zero, "", false, err
		}
		select {
		case <-ctx.Done():
			return zero, "", false, err
		case <-time.After(delay):
		}
		if ctx.Err() != nil {
			return zero, "", false, err
		}
		delay = 2 * min(delay, time.Second/2)
	}
}

func (c *Coordinator[K, V]) storedRefreshResult(key K, current V, version string, swapped bool) (V, error) {
	if version == "" {
		var zero V
		return zero, ErrEntryNotFound
	}
	if swapped {
		c.config.Logger.Debug("Refreshed and stored", "key", key)
	}
	return current, nil
}
