package server

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/storage"
)

type authorizationClientReads struct {
	storage.ClientStore
	reads int
}

func (s *authorizationClientReads) GetClient(ctx context.Context, clientID string) (*storage.Client, error) {
	s.reads++
	return s.ClientStore.GetClient(ctx, clientID)
}

func TestPrepareAuthorization_SingleReadAndStoredRequestRevalidation(t *testing.T) {
	for _, change := range []string{"deleted client", "changed redirect", "changed scope"} {
		t.Run(change, func(t *testing.T) {
			authorizationServer, store, _ := setupFlowTestServer(t)
			const redirect = "http://127.0.0.1:54321/callback"
			client, _, err := authorizationServer.RegisterClient(t.Context(), "authorization reads", ClientTypePublic, "none", []string{redirect}, []string{"openid", "email"}, "203.0.113.1", 10)
			require.NoError(t, err)
			counter := &authorizationClientReads{ClientStore: store}
			authorizationServer.clientStore = counter
			redirectURI, err := url.Parse(redirect)
			require.NoError(t, err)
			request, err := authorizationServer.PrepareAuthorization(t.Context(), client.ClientID, redirectURI, "openid email", "", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", PKCEMethodS256, "opaque-state", nil)
			require.NoError(t, err)
			require.Equal(t, 1, counter.reads)
			encoded, err := json.Marshal(request)
			require.NoError(t, err)
			var restored AuthorizationRequest
			require.NoError(t, json.Unmarshal(encoded, &restored))
			switch change {
			case "deleted client":
				require.NoError(t, store.DeleteClient(t.Context(), client.ClientID))
			case "changed redirect":
				client.RedirectURIs = []string{"http://127.0.0.1:54321/another"}
				require.NoError(t, store.SaveClient(t.Context(), client))
			case "changed scope":
				client.Scopes = []string{"openid"}
				require.NoError(t, store.SaveClient(t.Context(), client))
			}
			_, err = authorizationServer.BeginAuthorization(t.Context(), &restored)
			require.Error(t, err)
			require.Equal(t, 2, counter.reads)
		})
	}
}

func TestPrepareAuthorization_OversizedStateHasNoRedirect(t *testing.T) {
	authorizationServer, _, _ := setupFlowTestServer(t)
	const redirect = "http://127.0.0.1:54321/callback"
	client, _, err := authorizationServer.RegisterClient(t.Context(), "oversized state", ClientTypePublic, "none", []string{redirect}, nil, "203.0.113.1", 10)
	require.NoError(t, err)
	redirectURI, err := url.Parse(redirect)
	require.NoError(t, err)
	_, err = authorizationServer.PrepareAuthorization(t.Context(), client.ClientID, redirectURI, "openid", "", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", PKCEMethodS256, strings.Repeat("a", authorizationServer.Config.MaxStateLength+1), nil)
	var refused *AuthorizationRequestError
	require.ErrorAs(t, err, &refused)
	require.Nil(t, refused.RedirectURI)
}
