package valkey

import (
	vk "github.com/valkey-io/valkey-go"

	"github.com/giantswarm/mcp-oauth/server"
)

// NewAssertionReplayStore returns a shared replay store isolated by keyPrefix.
func NewAssertionReplayStore(client vk.Client, keyPrefix string) server.AssertionReplayStore {
	return NewDPoPReplayCache(client, keyPrefix)
}

// AssertionReplayStore shares assertion replay records across stores
// with the same configured key prefix, apart from token and DPoP records.
func (s *Store) AssertionReplayStore() server.AssertionReplayStore {
	return NewAssertionReplayStore(s.client, s.prefix+"client-assertion:")
}
