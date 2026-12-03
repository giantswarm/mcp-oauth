package oauthconfig_test

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/requeststate"
)

var alice = &providers.UserInfo{Issuer: "https://dex.example", ID: "alice", ClientID: "cursor"}

var otherKeyB64 = base64.StdEncoding.EncodeToString([]byte("fedcba9876543210FEDCBA9876543210"))

func newRequestStateSealer(t *testing.T) *requeststate.Sealer {
	t.Helper()
	sealer, err := oauthconfig.NewRequestStateSealerFromEnv()
	require.NoError(t, err)
	require.NotNil(t, sealer)
	return sealer
}

func TestNewRequestStateSealerFromEnv(t *testing.T) {
	t.Run("no encryption key returns nil", func(t *testing.T) {
		setRequired(t, "")
		sealer, err := oauthconfig.NewRequestStateSealerFromEnv()
		require.NoError(t, err)
		require.Nil(t, sealer)
	})

	t.Run("file variant", func(t *testing.T) {
		setRequired(t, "")
		t.Setenv("OAUTH_ENCRYPTION_KEY_FILE", writeSecretFile(t, validKeyB64+"\n"))
		newRequestStateSealer(t)
	})

	t.Run("instances sharing the encryption key open each other's values", func(t *testing.T) {
		setRequired(t, "")
		t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
		sealed, err := newRequestStateSealer(t).Seal(alice, "tools/call:deploy", []byte("x"), time.Minute)
		require.NoError(t, err)

		t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyHex)
		got, err := newRequestStateSealer(t).Open(alice, "tools/call:deploy", sealed)
		require.NoError(t, err)
		require.Equal(t, []byte("x"), got)

		t.Setenv("OAUTH_ENCRYPTION_KEY", otherKeyB64)
		_, err = newRequestStateSealer(t).Open(alice, "tools/call:deploy", sealed)
		require.ErrorIs(t, err, requeststate.ErrInvalid)
	})

	t.Run("malformed encryption key is refused", func(t *testing.T) {
		setRequired(t, "")
		t.Setenv("OAUTH_ENCRYPTION_KEY", "not-a-key")
		_, err := oauthconfig.NewRequestStateSealerFromEnv()
		require.ErrorContains(t, err, "OAUTH_ENCRYPTION_KEY")
	})

	t.Run("custom prefix", func(t *testing.T) {
		setRequired(t, "")
		t.Setenv("CUSTOM_OAUTH_ENCRYPTION_KEY", validKeyB64)
		sealer, err := oauthconfig.NewRequestStateSealerFromEnvWithPrefix("CUSTOM_OAUTH_")
		require.NoError(t, err)
		require.NotNil(t, sealer)
	})
}
