package valkey

import (
	vk "github.com/valkey-io/valkey-go"

	"github.com/giantswarm/mcp-oauth/server"
)

// NewClientAssertionReplayStore returns a shared assertion store.
//
// Deprecated: Use NewAssertionReplayStore.
func NewClientAssertionReplayStore(client vk.Client, keyPrefix string) server.AssertionReplayStore {
	return NewAssertionReplayStore(client, keyPrefix)
}

// ClientAssertionReplayStore returns the store's shared assertion replay storage.
//
// Deprecated: Use AssertionReplayStore.
func (s *Store) ClientAssertionReplayStore() server.AssertionReplayStore {
	return s.AssertionReplayStore()
}
