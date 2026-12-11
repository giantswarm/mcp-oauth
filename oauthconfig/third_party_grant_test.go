package oauthconfig_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/security"
)

func TestNewThirdPartyGrantKeyRingFromEnv(t *testing.T) {
	t.Setenv("OAUTH_ENCRYPTION_KEY", "")
	t.Setenv("OAUTH_ENCRYPTION_KEY_FILE", "")
	ring, err := oauthconfig.NewThirdPartyGrantKeyRingFromEnv()
	require.ErrorContains(t, err, "is required for third-party grants")
	require.Nil(t, ring)

	t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
	ring, err = oauthconfig.NewThirdPartyGrantKeyRingFromEnv()
	require.NoError(t, err)
	encryptionKey, err := security.KeyFromBase64(validKeyB64)
	require.NoError(t, err)
	grantKey, err := security.ThirdPartyGrantKey(encryptionKey)
	require.NoError(t, err)
	require.Equal(t, grantKey.ID, ring.ActiveKID())

	t.Setenv("TEST_GRANT_ENCRYPTION_KEY", "")
	t.Setenv("TEST_GRANT_ENCRYPTION_KEY_FILE", writeSecretFile(t, validKeyB64+"\n"))
	fileRing, err := oauthconfig.NewThirdPartyGrantKeyRingFromEnvWithPrefix("TEST_GRANT_")
	require.NoError(t, err)
	require.Equal(t, ring.ActiveKID(), fileRing.ActiveKID())
}
