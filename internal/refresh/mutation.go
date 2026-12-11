package refresh

import (
	"context"
	"errors"
	"fmt"
)

// ErrLockUnavailable identifies an error waiting for the mutation lock.
var ErrLockUnavailable = errors.New("refresh: lock unavailable")

// Update computes and conditionally stores a value under the refresh lock.
// The callback may run again with the current value after a version conflict,
// so it must have no side effects.
func (c *Coordinator[K, V]) Update(ctx context.Context, key K, mutate func(ctx context.Context, stored V, found bool) (V, error)) (V, error) {
	var zero V
	ctx, release, err := c.lockForMutation(ctx, key)
	if err != nil {
		return zero, err
	}
	defer release()

	current, version, err := c.config.Store.Load(ctx, key)
	if err != nil {
		return zero, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		next, err := mutate(ctx, current, version != "")
		if err != nil {
			return zero, err
		}
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		var swapped bool
		current, version, swapped, err = c.config.Store.CompareAndSwap(ctx, key, version, next)
		if err != nil {
			return zero, err
		}
		if swapped {
			return current, nil
		}
	}
}

// UpdateOnce obtains a value once under the refresh lock and replaces only the
// version read before prepare ran. Only the conditional write may be retried.
func (c *Coordinator[K, V]) UpdateOnce(ctx context.Context, key K, prepare func(context.Context, V, bool) (V, error)) (V, error) {
	var zero V
	ctx, release, err := c.lockForMutation(ctx, key)
	if err != nil {
		return zero, err
	}
	defer release()

	current, version, err := c.config.Store.Load(ctx, key)
	if err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	deadline, _ := ctx.Deadline()
	workCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()
	next, err := prepare(workCtx, current, version != "")
	if err != nil {
		return zero, err
	}
	current, _, swapped, err := c.compareAndSwap(workCtx, key, version, next)
	if err != nil {
		return zero, err
	}
	if !swapped {
		return zero, ErrVersionConflict
	}
	return current, nil
}

// Delete runs before on the current value under the refresh lock, then
// deletes only that version. A missing entry is already deleted. A nil
// callback deletes without a provider operation.
func (c *Coordinator[K, V]) Delete(ctx context.Context, key K, before func(context.Context, V) error) error {
	ctx, release, err := c.lockForMutation(ctx, key)
	if err != nil {
		return err
	}
	defer release()

	current, version, err := c.config.Store.Load(ctx, key)
	if err != nil || version == "" {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if before != nil {
		if err := before(ctx, current); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deleted, err := c.config.Store.CompareAndDelete(ctx, key, version)
	if err != nil {
		return err
	}
	if !deleted {
		return ErrVersionConflict
	}
	return nil
}

func (c *Coordinator[K, V]) lockForMutation(ctx context.Context, key K) (context.Context, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, c.config.WaitTimeout)
	if err := ctx.Err(); err != nil {
		cancel()
		return nil, nil, err
	}
	release, workDeadline, err := c.waitForLock(ctx, key)
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("%w: %w", ErrLockUnavailable, err)
	}
	if workDeadline.IsZero() {
		return ctx, cancel, nil
	}
	workCtx, cancelWork := context.WithDeadline(ctx, workDeadline)
	return workCtx, func() {
		cancelWork()
		cancel()
		release()
	}, nil
}
