package oauthconfig_test

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/requeststate"
	"github.com/giantswarm/mcp-oauth/security"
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

func TestNewRequestStateSealerFromEnvPreservesExplicitKeys(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		useFile bool
	}{
		{name: "environment"},
		{name: "file", useFile: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			setRequired(t, "")
			var logs bytes.Buffer
			previousLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previousLogger) })

			setKey := func(name, value string) {
				if testCase.useFile {
					t.Setenv(name, "")
					t.Setenv(name+"_FILE", writeSecretFile(t, value+"\n"))
				} else {
					t.Setenv(name, value)
				}
			}
			key, err := security.KeyFromBase64(validKeyB64)
			require.NoError(t, err)
			ring, err := security.NewKeyRing(security.Key{ID: security.KeyID(key), Secret: key})
			require.NoError(t, err)
			original, err := requeststate.New(ring)
			require.NoError(t, err)
			sealed, err := original.Seal(alice, "tools/call:deploy", []byte("pending"), time.Minute)
			require.NoError(t, err)

			setKey("OAUTH_REQUEST_STATE_KEY", validKeyB64)
			before := newRequestStateSealer(t)
			opened, err := before.Open(alice, "tools/call:deploy", sealed)
			require.NoError(t, err)
			require.Equal(t, []byte("pending"), opened)

			t.Setenv("OAUTH_ENCRYPTION_KEY", otherKeyB64)
			opened, err = newRequestStateSealer(t).Open(alice, "tools/call:deploy", sealed)
			require.NoError(t, err, "explicit keys take precedence over derivation")
			require.Equal(t, []byte("pending"), opened)

			setKey("OAUTH_REQUEST_STATE_KEY", otherKeyB64)
			setKey("OAUTH_REQUEST_STATE_PREVIOUS_KEY", validKeyB64)
			after := newRequestStateSealer(t)
			opened, err = after.Open(alice, "tools/call:deploy", sealed)
			require.NoError(t, err)
			require.Equal(t, []byte("pending"), opened)
			current, err := after.Seal(alice, "tools/call:deploy", []byte("current"), time.Minute)
			require.NoError(t, err)
			_, err = before.Open(alice, "tools/call:deploy", current)
			require.ErrorIs(t, err, requeststate.ErrInvalid)
			require.Contains(t, logs.String(), "DEPRECATED: OAUTH_REQUEST_STATE_KEY")
			require.NotContains(t, logs.String(), validKeyB64)
			require.NotContains(t, logs.String(), otherKeyB64)
		})
	}
}

func TestNewRequestStateSealerFromEnvRejectsInvalidExplicitKeys(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		active   string
		previous string
	}{
		{name: "malformed active", active: "not-a-key"},
		{name: "malformed previous", active: validKeyB64, previous: "not-a-key"},
		{name: "duplicate ID", active: validKeyB64, previous: validKeyHex},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			setRequired(t, "")
			t.Setenv("OAUTH_ENCRYPTION_KEY", otherKeyB64)
			t.Setenv("OAUTH_REQUEST_STATE_KEY", testCase.active)
			t.Setenv("OAUTH_REQUEST_STATE_PREVIOUS_KEY", testCase.previous)
			sealer, err := oauthconfig.NewRequestStateSealerFromEnv()
			require.Error(t, err)
			require.Nil(t, sealer)
		})
	}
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
