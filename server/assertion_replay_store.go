package server

import (
	"context"
	"time"
)

// AssertionReplayStore atomically records assertion identities until their TTL expires.
// It covers client-authentication assertions and authorization-grant assertions.
// Seen returns true for an identity already recorded. Callers must fail closed on errors.
type AssertionReplayStore interface {
	Seen(context.Context, string, time.Duration) (bool, error)
}

// NewMemoryAssertionReplayStore returns a process-local store that holds at
// most DefaultMemoryDPoPReplayCacheMaxEntries unexpired entries; when it is
// full, Seen returns ErrDPoPReplayCacheFull and the assertion is rejected.
// Replicas must share a store to prevent cross-replica replay.
func NewMemoryAssertionReplayStore() AssertionReplayStore {
	return NewMemoryDPoPReplayCache()
}

// WithAssertionReplayStore sets the shared assertion replay store.
func WithAssertionReplayStore(store AssertionReplayStore) Option {
	return func(s *Server) { s.assertionReplayStore = store }
}

func (s *Server) attachAssertionReplayStore(stores ...any) {
	if s.assertionReplayStore != nil {
		return
	}
	for _, store := range stores {
		provider, ok := store.(interface {
			AssertionReplayStore() AssertionReplayStore
		})
		if ok {
			s.assertionReplayStore = provider.AssertionReplayStore()
		}
		if s.assertionReplayStore == nil {
			if legacy, ok := store.(interface {
				ClientAssertionReplayStore() AssertionReplayStore
			}); ok {
				s.assertionReplayStore = legacy.ClientAssertionReplayStore()
			}
		}
		if s.assertionReplayStore != nil {
			return
		}
	}
}
