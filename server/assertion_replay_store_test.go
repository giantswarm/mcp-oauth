package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

type storeWithAssertionReplay struct {
	*memory.Store
	replay ClientAssertionReplayStore
}

func (s *storeWithAssertionReplay) ClientAssertionReplayStore() ClientAssertionReplayStore {
	return s.replay
}

func TestNewSelectsSharedAssertionReplayStorage(t *testing.T) {
	for _, role := range []string{"token store", "client store", "nil token capability", "nil capability only", "explicit override"} {
		t.Run(role, func(t *testing.T) {
			base := memory.New()
			t.Cleanup(base.Stop)
			shared := NewMemoryClientAssertionReplayStore()
			var tokenStore storage.TokenStore = base
			var clientStore storage.ClientStore = base
			var options []Option
			switch role {
			case "token store":
				tokenStore = &storeWithAssertionReplay{Store: base, replay: shared}
				other := NewMemoryClientAssertionReplayStore()
				_, err := other.Seen(t.Context(), "assertion", time.Minute)
				require.NoError(t, err)
				clientStore = &storeWithAssertionReplay{Store: base, replay: other}
			case "client store":
				clientStore = &storeWithAssertionReplay{Store: base, replay: shared}
			case "nil token capability":
				tokenStore = &storeWithAssertionReplay{Store: base}
				clientStore = &storeWithAssertionReplay{Store: base, replay: shared}
			case "nil capability only":
				tokenStore = &storeWithAssertionReplay{Store: base}
			case "explicit override":
				_, err := shared.Seen(t.Context(), "assertion", time.Minute)
				require.NoError(t, err)
				tokenStore = &storeWithAssertionReplay{Store: base, replay: shared}
				options = []Option{WithClientAssertionReplayStore(NewMemoryClientAssertionReplayStore())}
			}
			first, err := New(mock.NewProvider(), tokenStore, clientStore, base, &Config{Issuer: testAuthIssuer}, nil, options...)
			require.NoError(t, err)
			second, err := New(mock.NewProvider(), tokenStore, clientStore, base, &Config{Issuer: testAuthIssuer}, nil, options...)
			require.NoError(t, err)
			seen, err := first.clientAssertionReplayStore.Seen(t.Context(), "assertion", time.Minute)
			require.NoError(t, err)
			require.False(t, seen)
			seen, err = second.clientAssertionReplayStore.Seen(t.Context(), "assertion", time.Minute)
			require.NoError(t, err)
			require.Equal(t, role != "nil capability only", seen)
		})
	}
}
