package oauthconfig_test

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/oauthconfig"
)

func mapLookup(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, ok := values[name]
		return value, ok
	}
}

func lookupSettingsValues(t *testing.T) map[string]string {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	secretFile := filepath.Join(t.TempDir(), "client-secret")
	require.NoError(t, os.WriteFile(secretFile, []byte("from-file\n"), 0o600))
	return map[string]string{
		"APP_ISSUER":                 "https://mcp.example.com",
		"APP_PROVIDER":               "dex",
		"APP_DEX_ISSUER_URL":         "https://dex.example.com",
		"APP_DEX_CLIENT_ID":          "mcp",
		"APP_DEX_CLIENT_SECRET_FILE": secretFile,
		"APP_STORAGE_BACKEND":        "valkey",
		"APP_VALKEY_ADDR":            "valkey.example.com:6379",
		"APP_ENCRYPTION_KEY":         base64.StdEncoding.EncodeToString(key),
		"APP_TRUSTED_ISSUERS":        dexTrustedIssuers,
		"APP_AUTHORIZATION_SERVERS":  "https://mcp.example.com",
		"APP_RESOURCE":               "https://mcp.example.com/mcp",
	}
}

func TestSettingsFromLookup(t *testing.T) {
	t.Setenv("APP_ISSUER", "https://environment.example.com")
	t.Setenv("APP_PROVIDER", "github")

	settings, err := oauthconfig.SettingsFromLookup("APP_", mapLookup(lookupSettingsValues(t)))

	require.NoError(t, err)
	require.Equal(t, "https://mcp.example.com", settings.Server.Issuer)
	require.NotNil(t, settings.Dex)
	require.Nil(t, settings.GitHub)
	require.Equal(t, "from-file", settings.Dex.ClientSecret)
	require.NotNil(t, settings.Valkey)
	require.Equal(t, "valkey.example.com:6379", settings.Valkey.Address)
	require.NotNil(t, settings.Encryptor)
	require.Len(t, settings.TrustedIssuers, 1)
}

func TestSettingsFromLookupRequiresVariables(t *testing.T) {
	t.Setenv("APP_ISSUER", "https://mcp.example.com")

	_, err := oauthconfig.SettingsFromLookup("APP_", mapLookup(nil))

	require.ErrorContains(t, err, "APP_ISSUER")
}

func TestSettingsFromLookupTightSecretPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not checked on Windows")
	}
	t.Setenv("OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS", "")
	values := lookupSettingsValues(t)
	require.NoError(t, os.Chmod(values["APP_DEX_CLIENT_SECRET_FILE"], 0o666)) //nolint:gosec // G302: the unsafe mode under test
	values["OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS"] = "true"

	_, err := oauthconfig.SettingsFromLookup("APP_", mapLookup(values))

	require.ErrorContains(t, err, "APP_DEX_CLIENT_SECRET_FILE")
}
