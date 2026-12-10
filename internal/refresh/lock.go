package refresh

import (
	"context"
	"time"
)

// AcquireLock waits for the same lock used by Token, for at most WaitTimeout.
// It returns a release function on every path; callers must defer it.
// With no Locker it returns acquired=false without error.
func (c *Coordinator[K, V]) AcquireLock(ctx context.Context, key K) (release func(), acquired bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.config.WaitTimeout)
	defer cancel()
	noop := func() {}
	if c.config.Locker == nil {
		return noop, false, nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return noop, false, err
		}
		release, lockDeadline, acquired, err := c.tryLock(ctx, key)
		if err != nil {
			return noop, false, err
		}
		if acquired {
			if err := ctx.Err(); err != nil {
				release()
				return noop, false, err
			}
			if !time.Now().Before(lockDeadline) {
				release()
				return noop, false, context.DeadlineExceeded
			}
			return release, true, nil
		}
		select {
		case <-ctx.Done():
			return noop, false, ctx.Err()
		case <-time.After(c.config.PollInterval):
		}
	}
}

// tryLock counts acquisition latency against the lock's lifetime. Release
// has a bounded context independent of the caller's cancellation.
func (c *Coordinator[K, V]) tryLock(ctx context.Context, key K) (release func(), lockDeadline time.Time, acquired bool, err error) {
	acquisitionStarted := time.Now()
	lockValue, acquired, err := c.config.Locker.Acquire(ctx, key, c.config.LockTTL)
	if err != nil || !acquired {
		return nil, time.Time{}, false, err
	}
	release = func() {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.config.WaitTimeout)
		defer cancel()
		if err := c.config.Locker.Release(releaseCtx, key, lockValue); err != nil {
			c.config.Logger.Warn("Failed to release refresh lock", "key", key)
		}
	}
	return release, acquisitionStarted.Add(c.config.LockTTL - c.config.LockTTL/10), true, nil
}
