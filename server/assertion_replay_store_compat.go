package server

// ClientAssertionReplayStore atomically records assertion identities.
//
// Deprecated: Use AssertionReplayStore.
type ClientAssertionReplayStore = AssertionReplayStore

// NewMemoryClientAssertionReplayStore returns a process-local assertion store.
//
// Deprecated: Use NewMemoryAssertionReplayStore.
func NewMemoryClientAssertionReplayStore() AssertionReplayStore {
	return NewMemoryAssertionReplayStore()
}

// WithClientAssertionReplayStore sets the shared assertion replay store.
//
// Deprecated: Use WithAssertionReplayStore.
func WithClientAssertionReplayStore(store AssertionReplayStore) Option {
	return WithAssertionReplayStore(store)
}
