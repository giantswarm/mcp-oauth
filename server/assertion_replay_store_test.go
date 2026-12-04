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
	replay AssertionReplayStore
}

func (s *storeWithAssertionReplay) AssertionReplayStore() AssertionReplayStore {
	return s.replay
}

type storeWithLegacyAssertionReplay struct {
	*memory.Store
	replay AssertionReplayStore
}

func (s *storeWithLegacyAssertionReplay) ClientAssertionReplayStore() ClientAssertionReplayStore {
	return s.replay
}

type storeWithBothAssertionReplay struct {
	*storeWithAssertionReplay
	legacy AssertionReplayStore
}

func (s *storeWithBothAssertionReplay) ClientAssertionReplayStore() AssertionReplayStore {
	return s.legacy
}

func TestNewPrefersCanonicalAssertionReplayCapability(t *testing.T) {
	for _, canonicalPresent := range []bool{false, true} {
		base := memory.New()
		t.Cleanup(base.Stop)
		legacy := NewMemoryAssertionReplayStore()
		provider := &storeWithBothAssertionReplay{
			storeWithAssertionReplay: &storeWithAssertionReplay{Store: base},
			legacy:                   legacy,
		}
		want := legacy
		if canonicalPresent {
			provider.replay = NewMemoryAssertionReplayStore()
			want = provider.replay
		}
		service, err := New(mock.NewProvider(), provider, base, base, &Config{Issuer: testAuthIssuer}, nil)
		require.NoError(t, err)
		require.Same(t, want, service.assertionReplayStore)
	}
}

func TestNewSelectsLegacyAssertionReplayStorage(t *testing.T) {
	base := memory.New()
	t.Cleanup(base.Stop)
	shared := NewMemoryClientAssertionReplayStore()
	legacy := &storeWithLegacyAssertionReplay{Store: base, replay: shared}
	for _, role := range []string{"token store", "client store", "explicit option"} {
		t.Run(role, func(t *testing.T) {
			var tokenStore storage.TokenStore = base
			var clientStore storage.ClientStore = base
			var options []Option
			switch role {
			case "token store":
				tokenStore = legacy
			case "client store":
				clientStore = legacy
			case "explicit option":
				options = []Option{WithClientAssertionReplayStore(shared)}
			}
			service, err := New(mock.NewProvider(), tokenStore, clientStore, base, &Config{Issuer: testAuthIssuer}, nil, options...)
			require.NoError(t, err)
			require.Same(t, shared, service.assertionReplayStore)
		})
	}
}

func TestNewSelectsSharedAssertionReplayStorage(t *testing.T) {
	for _, role := range []string{"token store", "client store", "nil token capability", "nil capability only", "explicit override"} {
		t.Run(role, func(t *testing.T) {
			base := memory.New()
			t.Cleanup(base.Stop)
			shared := NewMemoryAssertionReplayStore()
			var tokenStore storage.TokenStore = base
			var clientStore storage.ClientStore = base
			var options []Option
			switch role {
			case "token store":
				tokenStore = &storeWithAssertionReplay{Store: base, replay: shared}
				other := NewMemoryAssertionReplayStore()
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
				options = []Option{WithAssertionReplayStore(NewMemoryAssertionReplayStore())}
			}
			first, err := New(mock.NewProvider(), tokenStore, clientStore, base, &Config{Issuer: testAuthIssuer}, nil, options...)
			require.NoError(t, err)
			second, err := New(mock.NewProvider(), tokenStore, clientStore, base, &Config{Issuer: testAuthIssuer}, nil, options...)
			require.NoError(t, err)
			seen, err := first.assertionReplayStore.Seen(t.Context(), "assertion", time.Minute)
			require.NoError(t, err)
			require.False(t, seen)
			seen, err = second.assertionReplayStore.Seen(t.Context(), "assertion", time.Minute)
			require.NoError(t, err)
			require.Equal(t, role != "nil capability only", seen)
		})
	}
}
