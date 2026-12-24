package oauthconfig_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/dex"
	"github.com/giantswarm/mcp-oauth/providers/google"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage/valkey"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

func resolvedGoogleSettings() oauthconfig.Settings {
	return oauthconfig.Settings{
		Server: &server.Config{Issuer: "https://auth.example.test", TrustedAudiences: []string{"platform"}},
		Google: &google.Config{ClientID: "client", ClientSecret: "test-secret", RedirectURL: "https://auth.example.test/oauth/callback"},
		Logger: slog.New(slog.DiscardHandler),
	}
}

func TestSetupResolvedSettingsAndRoutes(t *testing.T) {
	t.Setenv("OAUTH_ISSUER", "https://ignored.example.test")
	t.Setenv("OAUTH_PROVIDER", "invalid")
	runtime, cleanup, err := oauthconfig.Setup(resolvedGoogleSettings())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })
	require.Equal(t, []string{"platform"}, runtime.Server.Config.TrustedAudiences)
	mux := http.NewServeMux()
	runtime.Handler.RegisterOAuthRoutes(mux, handler.OAuthRoutesOptions{MCPPath: "/mcp", IncludeMetadata: true})
	mux.Handle("/mcp", runtime.Handler.ValidateToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))
	listener := httptest.NewServer(mux)
	t.Cleanup(listener.Close)
	response, err := listener.Client().Get(listener.URL + "/.well-known/oauth-authorization-server")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	var metadata map[string]any
	require.NoError(t, json.NewDecoder(response.Body).Decode(&metadata))
	require.Equal(t, "https://auth.example.test", metadata["issuer"])
	require.NoError(t, response.Body.Close())
	response, err = listener.Client().Get(listener.URL + "/mcp")
	require.NoError(t, err)
	defer func() { require.NoError(t, response.Body.Close()) }()
	require.Equal(t, http.StatusUnauthorized, response.StatusCode)
	require.Contains(t, response.Header.Get("WWW-Authenticate"), "resource_metadata=")
	require.NoError(t, cleanup(t.Context()))
	require.NoError(t, cleanup(t.Context()))
}

// dexDiscovery serves OIDC discovery over TLS and returns its issuer and the
// PEM file of its certificate.
func dexDiscovery(t *testing.T) (issuer, caFile string) {
	t.Helper()
	identityProvider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`, issuer, issuer+"/authorize", issuer+"/token", issuer+"/keys")
	}))
	t.Cleanup(identityProvider.Close)
	issuer = identityProvider.URL
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identityProvider.Certificate().Raw}), 0o600))
	return issuer, caFile
}

func resolvedDexSettings(t *testing.T) oauthconfig.Settings {
	t.Helper()
	issuer, caFile := dexDiscovery(t)
	settings := resolvedGoogleSettings()
	settings.Google = nil
	settings.RootCAFile = caFile
	settings.Dex = &dex.Config{IssuerURL: issuer, ClientID: "client", ClientSecret: "test-secret", RedirectURL: settings.Server.Issuer + "/oauth/callback", DiscoveryTimeout: time.Second}
	return settings
}

func TestSetupDexCustomTrustRoot(t *testing.T) {
	settings := resolvedDexSettings(t)
	runtime, cleanup, err := oauthconfig.Setup(settings)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })
	require.NotNil(t, runtime.Server.Config.JWKSRootCAs)
	require.Nil(t, settings.Server.JWKSRootCAs)
}

func TestSetupRefusesInvalidConfiguration(t *testing.T) {
	for _, name := range []string{"missing server", "missing provider", "multiple providers", "persistent without encryption", "invalid CA", "invalid server", "invalid trusted issuer"} {
		t.Run(name, func(t *testing.T) {
			settings := resolvedGoogleSettings()
			switch name {
			case "missing server":
				settings.Server = nil
			case "missing provider":
				settings.Google = nil
			case "multiple providers":
				settings.Dex = &dex.Config{}
			case "persistent without encryption":
				settings.Valkey = &valkey.Config{Address: "127.0.0.1:1"}
			case "invalid CA":
				settings.RootCAFile = filepath.Join(t.TempDir(), "missing")
			case "invalid server":
				settings.Server.Issuer = ""
			case "invalid trusted issuer":
				settings.TrustedIssuers = []server.TrustedIssuer{{Issuer: "https://issuer.example.com"}}
			}
			runtime, cleanup, err := oauthconfig.Setup(settings)
			require.Error(t, err)
			require.Nil(t, runtime)
			require.Nil(t, cleanup)
		})
	}
}

func TestSetupDexFromEnvSharesResolvedCA(t *testing.T) {
	var issuer string
	identityProvider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`, issuer, issuer+"/authorize", issuer+"/token", issuer+"/keys")
	}))
	t.Cleanup(identityProvider.Close)
	issuer = identityProvider.URL
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identityProvider.Certificate().Raw}), 0o600))
	clearProviderEnv(t)
	clearStorageEnv(t)
	resourceEnv(t)
	t.Setenv("OAUTH_PROVIDER", "dex")
	t.Setenv("OAUTH_DEX_ISSUER_URL", issuer)
	t.Setenv("OAUTH_DEX_CLIENT_ID", "client")
	t.Setenv("OAUTH_DEX_CLIENT_SECRET", "test-secret")
	t.Setenv("OAUTH_DEX_CA_FILE", caFile)
	settings, err := oauthconfig.SettingsFromEnv()
	require.NoError(t, err)
	require.Same(t, settings.Dex.RootCAs, settings.Server.JWKSRootCAs)
	require.NoError(t, os.Remove(caFile))
	settings.Dex.DiscoveryTimeout = time.Second
	runtime, cleanup, err := oauthconfig.Setup(settings)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })
	require.Same(t, settings.Dex.RootCAs, runtime.Server.Config.JWKSRootCAs)
}

func TestSetupValkeyLive(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("set VALKEY_TEST_ADDR to run")
	}
	t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
	encryptor, err := oauthconfig.NewEncryptorFromEnv()
	require.NoError(t, err)
	settings := resolvedGoogleSettings()
	settings.Valkey = &valkey.Config{Address: address, KeyPrefix: fmt.Sprintf("setup-test:%d:", time.Now().UnixNano())}
	settings.Encryptor = encryptor
	runtime, cleanup, err := oauthconfig.Setup(settings)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })
	token := (&oauth2.Token{AccessToken: "test-provider-access", Expiry: time.Now().Add(time.Hour)}).WithExtra(map[string]any{"id_token": "test-provider-id"})
	store := runtime.Server.TokenStore()
	require.NoError(t, store.SaveToken(t.Context(), "test-user", token))
	stored, err := store.GetToken(t.Context(), "test-user")
	require.NoError(t, err)
	require.Equal(t, token.AccessToken, stored.AccessToken)
	require.Equal(t, "test-provider-id", stored.Extra("id_token"))
	require.NoError(t, store.DeleteToken(t.Context(), "test-user"))
	require.NoError(t, cleanup(t.Context()))
	require.NoError(t, cleanup(t.Context()))
}

func TestSetupGivesDexTheLogger(t *testing.T) {
	const warning = "AllowPrivateIP is deprecated"
	for name, own := range map[string]bool{"settings logger": false, "own logger": true} {
		var settingsLog, dexLog bytes.Buffer
		settings := resolvedDexSettings(t)
		settings.Logger = slog.New(slog.NewTextHandler(&settingsLog, nil))
		settings.Dex.AllowPrivateIP = true //nolint:staticcheck // its deprecation warning is what the test observes
		if own {
			settings.Dex.Logger = slog.New(slog.NewTextHandler(&dexLog, nil))
		}
		_, cleanup, err := oauthconfig.Setup(settings)
		require.NoError(t, err, name)
		require.NoError(t, cleanup(context.WithoutCancel(t.Context())), name)
		require.Equal(t, !own, strings.Contains(settingsLog.String(), warning), name)
		require.Equal(t, own, strings.Contains(dexLog.String(), warning), name)
		require.Equal(t, own, settings.Dex.Logger != nil, "%s: the caller's Dex config is not changed", name)
	}
}

func TestSetupAuditLog(t *testing.T) {
	const record = `"msg":"security_audit"`
	refuseRefresh := func(t *testing.T, settingsLog *bytes.Buffer, options ...server.Option) {
		t.Helper()
		settings := resolvedGoogleSettings()
		settings.Logger = slog.New(slog.NewJSONHandler(settingsLog, nil))
		runtime, cleanup, err := oauthconfig.Setup(settings, options...)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })
		_, err = runtime.Server.RefreshAccessToken(t.Context(), "unknown-refresh-token", "client")
		require.Error(t, err)
	}
	t.Run("on by default", func(t *testing.T) {
		var settingsLog bytes.Buffer
		refuseRefresh(t, &settingsLog)
		require.Equal(t, 1, strings.Count(settingsLog.String(), record))
		require.Contains(t, settingsLog.String(), `"event_type":"auth_failure"`)
		require.Contains(t, settingsLog.String(), `"reason":"client_unknown"`)
		require.NotContains(t, settingsLog.String(), "unknown-refresh-token")
	})
	t.Run("the caller's auditor replaces it", func(t *testing.T) {
		var settingsLog, auditLog bytes.Buffer
		auditor := security.NewAuditor(slog.New(slog.NewJSONHandler(&auditLog, nil)), true)
		refuseRefresh(t, &settingsLog, server.WithAuditor(auditor))
		require.Equal(t, 1, strings.Count(auditLog.String(), record))
		require.NotContains(t, settingsLog.String(), record)
	})
	t.Run("the caller turns it off", func(t *testing.T) {
		var settingsLog bytes.Buffer
		refuseRefresh(t, &settingsLog, server.WithAuditor(security.NewAuditor(nil, false)))
		require.NotContains(t, settingsLog.String(), record)
	})
}

func TestSetupProtectedPaths(t *testing.T) {
	settings := resolvedGoogleSettings()
	settings.Server.ResourceMetadataByPath = map[string]server.ProtectedResourceConfig{
		"/":    {AuthorizationServers: []string{"https://dex.example.test"}},
		"/mcp": {AuthorizationServers: []string{"https://other.example.test"}},
	}
	settings.ProtectedPaths = []string{"/api/v1", "/mcp/", "", "/"}
	runtime, cleanup, err := oauthconfig.Setup(settings)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })

	require.Equal(t, map[string]server.ProtectedResourceConfig{
		"/":       {AuthorizationServers: []string{"https://dex.example.test"}},
		"/mcp":    {AuthorizationServers: []string{"https://other.example.test"}},
		"/api/v1": {AuthorizationServers: []string{"https://dex.example.test"}},
	}, runtime.Server.Config.ResourceMetadataByPath)
	require.Len(t, settings.Server.ResourceMetadataByPath, 2, "the caller's configuration is not changed")
}

func TestSetupThirdPartyGrantStoreInMemory(t *testing.T) {
	runtime, cleanup, err := oauthconfig.Setup(resolvedGoogleSettings())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })
	key := testGrantKey()
	require.NoError(t, runtime.ThirdPartyGrantStore().Save(t.Context(), key, []byte("sealed"), time.Hour))
	sealed, err := runtime.ThirdPartyGrantStore().Get(t.Context(), key)
	require.NoError(t, err)
	require.Equal(t, []byte("sealed"), sealed)
}

func TestSetupThirdPartyGrantStoreValkeyLive(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("set VALKEY_TEST_ADDR to run")
	}
	t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
	encryptor, err := oauthconfig.NewEncryptorFromEnv()
	require.NoError(t, err)
	prefix := fmt.Sprintf("setup-grant-test:%d:", time.Now().UnixNano())
	replica := func(keyPrefix string) *oauthconfig.Runtime {
		settings := resolvedGoogleSettings()
		settings.Valkey = &valkey.Config{Address: address, KeyPrefix: keyPrefix}
		settings.Encryptor = encryptor
		runtime, cleanup, err := oauthconfig.Setup(settings)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })
		return runtime
	}
	writer, reader, other := replica(prefix), replica(prefix), replica(prefix+"other:")
	key := testGrantKey()
	t.Cleanup(func() {
		require.NoError(t, writer.ThirdPartyGrantStore().Delete(context.WithoutCancel(t.Context()), key))
	})

	require.NoError(t, writer.ThirdPartyGrantStore().Save(t.Context(), key, []byte("sealed"), time.Hour))
	sealed, err := reader.ThirdPartyGrantStore().Get(t.Context(), key)
	require.NoError(t, err, "a replica with the same key prefix reads the grant")
	require.Equal(t, []byte("sealed"), sealed)
	_, err = other.ThirdPartyGrantStore().Get(t.Context(), key)
	require.ErrorIs(t, err, thirdparty.ErrGrantNotFound, "a server with another key prefix does not")
}

func testGrantKey() thirdparty.GrantKey {
	return thirdparty.GrantKey{
		Owner:  providers.SubjectIdentifier{Issuer: "https://dex.example.test", Subject: "owner"},
		Client: "github",
	}
}
