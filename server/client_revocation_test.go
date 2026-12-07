package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

func TestClientDeletionInvalidatesIssuedAccess(t *testing.T) {
	server, store, _ := setupFlowTestServer(t)
	seedProviderToken(t, store, "old-access", "first-user", &oauth2.Token{AccessToken: "upstream", Expiry: time.Now().Add(time.Hour)})
	seedProviderToken(t, store, "second-user-access", "second-user", &oauth2.Token{AccessToken: "upstream-second", Expiry: time.Now().Add(time.Hour)})
	seedProviderToken(t, store, "other-client-access", "first-user", &oauth2.Token{AccessToken: "upstream", Expiry: time.Now().Add(time.Hour)})
	registerTestClient(t, store, "other-client")
	require.NoError(t, store.SaveTokenMetadata(t.Context(), "other-client-access", storage.TokenMetadata{ClientID: "other-client", UserID: "first-user", TokenType: "access", Audience: server.Config.GetResourceIdentifier(), ExpiresAt: time.Now().Add(time.Hour)}))
	_, _, err := server.validateStoredToken(t.Context(), "old-access")
	require.NoError(t, err)
	require.NoError(t, server.DeleteClient(t.Context(), "test-client"))
	for _, access := range []string{"old-access", "second-user-access"} {
		_, _, err := server.validateStoredToken(t.Context(), access)
		require.ErrorIs(t, err, errInvalidAccessToken)
	}
	_, _, err = server.validateStoredToken(t.Context(), "other-client-access")
	require.NoError(t, err)
}

func TestClientRegisteredCheck(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	const (
		metadataDocument        = "https://client.example.com/metadata.json"
		retiredMetadataDocument = "https://client.example.com/retired.json"
	)
	store := memory.New()
	t.Cleanup(store.Stop)
	logger, logs := captureLogger()
	service, err := NewWithCombined(mock.NewProvider(), store, &Config{
		Issuer: "https://auth.example.com", PreRegisteredClients: []ClientMetadata{metadata},
		EnableClientIDMetadataDocuments: true,
	}, logger, WithAuditor(security.NewAuditor(logger, true)))
	require.NoError(t, err)
	for _, clientID := range []string{"stored", "retired", retiredMetadataDocument} {
		require.NoError(t, store.SaveClient(t.Context(), &storage.Client{ClientID: clientID}))
	}
	require.NoError(t, service.DeleteClient(t.Context(), "retired"))
	require.NoError(t, service.DeleteClient(t.Context(), retiredMetadataDocument))

	for _, testCase := range []struct {
		name        string
		clientID    string
		configure   func(*Config)
		wantErr     error
		auditReason string
	}{
		{name: "no client", clientID: ""},
		{name: "pre-registered", clientID: metadata.ClientID},
		{name: "stored", clientID: "stored"},
		{name: "client ID metadata document", clientID: metadataDocument},
		{name: "unknown", clientID: "unknown", wantErr: errInvalidAccessToken, auditReason: "client_unknown"},
		{name: "retired", clientID: "retired", wantErr: errInvalidAccessToken, auditReason: "client_revoked"},
		{name: "retired client ID metadata document", clientID: retiredMetadataDocument, wantErr: errInvalidAccessToken, auditReason: "client_revoked"},
		{
			name: "client ID metadata documents disabled", clientID: metadataDocument,
			configure: func(config *Config) { config.EnableClientIDMetadataDocuments = false },
			wantErr:   errInvalidAccessToken, auditReason: "client_unknown",
		},
		{
			name: "client ID metadata document no longer allowed", clientID: metadataDocument,
			configure: func(config *Config) { config.RestrictClientMetadata = true },
			wantErr:   errInvalidAccessToken, auditReason: "client_unknown",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			logs.Reset()
			if testCase.configure != nil {
				original := *service.Config
				testCase.configure(service.Config)
				t.Cleanup(func() { *service.Config = original })
			}
			err := service.checkClientRegistered(t.Context(), testCase.clientID)
			if testCase.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, testCase.wantErr)
			require.True(t, containsAuthFailure(logs.String(), testCase.auditReason))
		})
	}

	service.clientStore = unavailableClientStore{store}
	require.ErrorIs(t, service.checkClientRegistered(t.Context(), "stored"), ErrStorageUnavailable)
}

type unavailableRevocationStore struct {
	storage.ClientStore
}

func (unavailableRevocationStore) IsClientRevoked(context.Context, string) (bool, error) {
	return false, errors.New("store unavailable")
}

func TestClientRevocationFailureIsUnavailable(t *testing.T) {
	server, _, _ := setupFlowTestServer(t)
	server.clientStore = unavailableRevocationStore{ClientStore: server.clientStore}
	require.ErrorIs(t, server.checkClientRevocation(t.Context(), "client"), ErrStorageUnavailable)
}

func TestClientDeletionInvalidatesSignedAccess(t *testing.T) {
	server := newJWTModeServer(t, "https://api.example.com/mcp")
	require.NoError(t, server.SaveClient(t.Context(), &storage.Client{ClientID: "signed-client"}))
	access, err := server.issueAccessToken(t.Context(), accessTokenIssueParams{UserID: "person", ClientID: "signed-client", ExpiresAt: time.Now().Add(time.Hour)})
	require.NoError(t, err)
	_, err = server.ValidateToken(t.Context(), access)
	require.NoError(t, err)
	require.NoError(t, server.DeleteClient(t.Context(), "signed-client"))
	_, err = server.ValidateToken(t.Context(), access)
	require.ErrorIs(t, err, errInvalidAccessToken)
	introspection, err := server.IntrospectToken(t.Context(), access, "signed-client")
	require.NoError(t, err)
	require.Equal(t, false, introspection["active"])
}

type clientStoreWithoutRevocation struct{ storage.ClientStore }

func TestClientDeletionRequiresRevocationSupport(t *testing.T) {
	server, store, _ := setupFlowTestServer(t)
	require.NoError(t, store.SaveClient(t.Context(), &storage.Client{ClientID: "client"}))
	server.clientStore = clientStoreWithoutRevocation{ClientStore: store}
	require.Error(t, server.DeleteClient(t.Context(), "client"))
	_, err := store.GetClient(t.Context(), "client")
	require.NoError(t, err)
}

func TestRevocationCannotRevokeAnotherClientsSignedAccess(t *testing.T) {
	server := newJWTModeServer(t, "https://api.example.com/mcp")
	registerTestClient(t, server.clientStore, "owner")
	access, err := server.issueAccessToken(t.Context(), accessTokenIssueParams{UserID: "person", ClientID: "owner", ExpiresAt: time.Now().Add(time.Hour)})
	require.NoError(t, err)
	require.NoError(t, server.RevokeToken(t.Context(), access, "different-client", "192.0.2.1"))
	_, err = server.ValidateToken(t.Context(), access)
	require.NoError(t, err)
	require.NoError(t, server.RevokeToken(t.Context(), access, "owner", "192.0.2.1"))
	_, err = server.ValidateToken(t.Context(), access)
	require.Error(t, err)
}
