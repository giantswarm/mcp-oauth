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
	release, workDeadline, err := c.waitForLock(ctx, key)
	return release, !workDeadline.IsZero(), err
}

func (c *Coordinator[K, V]) waitForLock(ctx context.Context, key K) (func(), time.Time, error) {
	noop := func() {}
	if c.config.Locker == nil {
		return noop, time.Time{}, nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return noop, time.Time{}, err
		}
		release, workDeadline, acquired, err := c.tryLock(ctx, key)
		if err != nil {
			return noop, time.Time{}, err
		}
		if acquired {
			if err := ctx.Err(); err != nil {
				release()
				return noop, time.Time{}, err
			}
			if !time.Now().Before(workDeadline) {
				release()
				return noop, time.Time{}, context.DeadlineExceeded
			}
			return release, workDeadline, nil
		}
		select {
		case <-ctx.Done():
			return noop, time.Time{}, ctx.Err()
		case <-time.After(c.config.PollInterval):
		}
	}
}

// tryLock counts acquisition latency against the lock's lifetime. Release
// has a bounded context independent of the caller's cancellation.
func (c *Coordinator[K, V]) tryLock(ctx context.Context, key K) (release func(), workDeadline time.Time, acquired bool, err error) {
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
