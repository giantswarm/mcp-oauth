package server

import (
	"container/heap"
	"context"
	"errors"
	"sync"
	"time"
)

// DefaultMemoryDPoPReplayCacheMaxEntries is the entry limit of the cache that
// NewMemoryDPoPReplayCache returns.
const DefaultMemoryDPoPReplayCacheMaxEntries = 100000

// ErrDPoPReplayCacheFull is returned by the in-memory replay cache when it
// holds its maximum number of unexpired entries and cannot record a new JTI.
// Callers reject the proof, as for any other cache error.
var ErrDPoPReplayCacheFull = errors.New("replay cache is full")

// DPoPReplayCache tracks seen DPoP proof JTIs to prevent replay attacks.
// Implementations must be safe for concurrent use.
type DPoPReplayCache interface {
	// Seen returns true if jti was already seen within the TTL window,
	// and records it for future calls. An error means the cache is
	// unavailable; callers should reject the proof on error.
	Seen(ctx context.Context, jti string, ttl time.Duration) (bool, error)
}

// memoryDPoPReplayCache is an in-memory DPoPReplayCache with TTL eviction.
// The map answers lookups; the min-heap orders entries by expiry so that each
// Seen call evicts only the entries that have expired.
type memoryDPoPReplayCache struct {
	mu         sync.Mutex
	entries    map[string]time.Time // jti -> expiry
	expiries   replayExpiryHeap
	maxEntries int
}

// NewMemoryDPoPReplayCache returns an in-memory replay cache that holds at
// most DefaultMemoryDPoPReplayCacheMaxEntries unexpired entries.
// Expired entries are evicted lazily on each Seen call.
func NewMemoryDPoPReplayCache() DPoPReplayCache {
	return NewMemoryDPoPReplayCacheWithLimit(DefaultMemoryDPoPReplayCacheMaxEntries)
}

// NewMemoryDPoPReplayCacheWithLimit returns an in-memory replay cache that
// holds at most maxEntries unexpired entries. When the cache is full, Seen
// returns ErrDPoPReplayCacheFull for a new JTI. A maxEntries of zero or less
// selects DefaultMemoryDPoPReplayCacheMaxEntries.
func NewMemoryDPoPReplayCacheWithLimit(maxEntries int) DPoPReplayCache {
	if maxEntries <= 0 {
		maxEntries = DefaultMemoryDPoPReplayCacheMaxEntries
	}
	return newMemoryReplayCache(maxEntries)
}

func newMemoryReplayCache(maxEntries int) *memoryDPoPReplayCache {
	return &memoryDPoPReplayCache{
		entries:    make(map[string]time.Time),
		maxEntries: maxEntries,
	}
}

func (c *memoryDPoPReplayCache) Seen(_ context.Context, jti string, ttl time.Duration) (bool, error) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()

	c.evictExpired(now)

	// Every entry left in the map expires after now.
	if _, ok := c.entries[jti]; ok {
		return true, nil
	}
	if len(c.entries) >= c.maxEntries {
		return false, ErrDPoPReplayCacheFull
	}
	exp := now.Add(ttl)
	c.entries[jti] = exp
	heap.Push(&c.expiries, replayExpiry{jti: jti, exp: exp})
	return false, nil
}

// evictExpired pops every heap entry that expires at or before now. A heap
// entry deletes its map entry only when the map still holds the same expiry,
// so a stale heap entry never removes a newer record of the same JTI.
func (c *memoryDPoPReplayCache) evictExpired(now time.Time) {
	for len(c.expiries) > 0 && !c.expiries[0].exp.After(now) {
		head := heap.Pop(&c.expiries).(replayExpiry)
		if exp, ok := c.entries[head.jti]; ok && exp.Equal(head.exp) {
			delete(c.entries, head.jti)
		}
	}
}

type replayExpiry struct {
	jti string
	exp time.Time
}

// replayExpiryHeap is a min-heap of entries ordered by expiry.
type replayExpiryHeap []replayExpiry

func (h replayExpiryHeap) Len() int           { return len(h) }
func (h replayExpiryHeap) Less(i, j int) bool { return h[i].exp.Before(h[j].exp) }
func (h replayExpiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }

func (h *replayExpiryHeap) Push(x any) { *h = append(*h, x.(replayExpiry)) }

func (h *replayExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = replayExpiry{}
	*h = old[:n-1]
	return item
}
