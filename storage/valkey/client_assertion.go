package valkey

import (
	vk "github.com/valkey-io/valkey-go"

	"github.com/giantswarm/mcp-oauth/server"
)

// NewClientAssertionReplayStore returns a shared replay store isolated by keyPrefix.
func NewClientAssertionReplayStore(client vk.Client, keyPrefix string) server.ClientAssertionReplayStore {
	return NewDPoPReplayCache(client, keyPrefix)
}

// ClientAssertionReplayStore shares assertion replay records across stores
// with the same configured key prefix, apart from token and DPoP records.
func (s *Store) ClientAssertionReplayStore() server.ClientAssertionReplayStore {
	return NewClientAssertionReplayStore(s.client, s.prefix+"client-assertion:")
}
