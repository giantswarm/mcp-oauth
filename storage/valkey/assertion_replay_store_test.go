package valkey_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	valkeystore "github.com/giantswarm/mcp-oauth/storage/valkey"
)

func TestAssertionReplayStore(t *testing.T) {
	client := testDPoPClient(t)
	prefix := fmt.Sprintf("test:client-assertion:%d:", time.Now().UnixNano())
	t.Cleanup(func() { flushDPoPPrefix(t, client, prefix) })
	first := valkeystore.NewAssertionReplayStore(client, prefix)
	second := valkeystore.NewAssertionReplayStore(client, prefix)
	seen, err := first.Seen(t.Context(), "shared", 1500*time.Millisecond)
	require.NoError(t, err)
	require.False(t, seen)
	seen, err = second.Seen(t.Context(), "shared", time.Minute)
	require.NoError(t, err)
	require.True(t, seen)
	ttl, err := client.Do(t.Context(), client.B().Ttl().Key(prefix+"shared").Build()).AsInt64()
	require.NoError(t, err)
	require.EqualValues(t, 2, ttl)

	dpop := valkeystore.NewDPoPReplayCache(client, prefix+"dpop:")
	seen, err = dpop.Seen(t.Context(), "shared", 1500*time.Millisecond)
	require.NoError(t, err)
	require.False(t, seen)
	ttl, err = client.Do(t.Context(), client.B().Ttl().Key(prefix+"dpop:shared").Build()).AsInt64()
	require.NoError(t, err)
	require.EqualValues(t, 2, ttl)
}

func TestAssertionReplayStoreLegacyNamespace(t *testing.T) {
	client := testDPoPClient(t)
	prefix := fmt.Sprintf("test:assertion-compat:%d:", time.Now().UnixNano())
	t.Cleanup(func() { flushDPoPPrefix(t, client, prefix) })
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		address = "localhost:6379"
	}
	store, err := valkeystore.New(valkeystore.Config{Address: address, KeyPrefix: prefix})
	require.NoError(t, err)
	t.Cleanup(store.Close)
	legacy := valkeystore.NewClientAssertionReplayStore(client, prefix+"client-assertion:") //nolint:staticcheck // Compatibility coverage uses the deprecated constructor.
	seen, err := legacy.Seen(t.Context(), "shared", time.Minute)
	require.NoError(t, err)
	require.False(t, seen)
	seen, err = store.AssertionReplayStore().Seen(t.Context(), "shared", time.Minute)
	require.NoError(t, err)
	require.True(t, seen)
}
