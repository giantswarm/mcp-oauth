package tokencache

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCacheScopeFollowsCredentialReplacement(t *testing.T) {
	cache := New()
	cache.SetWithScope("person/backend", "narrowed-token", tokenTypeAccessToken, "read", 90)
	first := cache.Get("person/backend")
	require.NotNil(t, first)
	require.Equal(t, "read", first.Scope)
	cache.Set("person/backend", "replacement-token", tokenTypeAccessToken, 90)
	replacement := cache.Get("person/backend")
	require.NotNil(t, replacement)
	require.Equal(t, "replacement-token", replacement.AccessToken)
	require.Empty(t, replacement.Scope)
	cache.SetWithScope("person/backend", "expired-token", tokenTypeAccessToken, "read write", -1)
	require.Nil(t, cache.Get("person/backend"))
}
