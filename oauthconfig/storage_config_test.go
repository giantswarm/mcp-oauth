package oauthconfig

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStorageConfigFromEnvUsername(t *testing.T) {
	for _, prefix := range []string{"OAUTH_", "CUSTOM_OAUTH_"} {
		t.Run(prefix, func(t *testing.T) {
			t.Setenv(prefix+"STORAGE_BACKEND", "valkey")
			t.Setenv(prefix+"VALKEY_ADDR", "localhost:6379")
			t.Setenv(prefix+"VALKEY_PASSWORD", "test-password")
			t.Setenv(prefix+"VALKEY_PASSWORD_FILE", "")
			for _, username := range []string{"service", ""} {
				t.Setenv(prefix+"VALKEY_USERNAME", username)
				configuration, err := processEnvironment.storageConfigFromEnv(prefix)
				require.NoError(t, err)
				require.Equal(t, username, configuration.Username)
				require.Equal(t, "test-password", configuration.Password)
			}
		})
	}
}
