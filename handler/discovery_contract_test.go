package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDiscoveryContract_RegisteredRoutes(t *testing.T) {
	for _, jwtAccessTokens := range []bool{false, true} {
		name := "opaque access tokens"
		if jwtAccessTokens {
			name = "JWT access tokens"
		}
		t.Run(name, func(t *testing.T) {
			var handler *Handler
			if jwtAccessTokens {
				handler = newJWTModeHandler(t)
			} else {
				opaqueHandler, store := setupTestHandler(t)
				handler = opaqueHandler
				t.Cleanup(store.Stop)
			}
			mux := http.NewServeMux()
			handler.RegisterAuthorizationServerMetadataRoutes(mux)
			backend := httptest.NewServer(mux)
			t.Cleanup(backend.Close)
			var canonical map[string]any
			for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, backend.URL+path, nil)
				require.NoError(t, err)
				response, err := backend.Client().Do(request)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, response.StatusCode)
				var metadata map[string]any
				require.NoError(t, json.NewDecoder(response.Body).Decode(&metadata))
				require.NoError(t, response.Body.Close())
				for _, field := range []string{"subject_types_supported", "claims_supported", "id_token_signing_alg_values_supported"} {
					require.NotContains(t, metadata, field)
				}
				require.Equal(t, handler.server.Config.Issuer, metadata["issuer"])
				require.Equal(t, handler.server.Config.AuthorizationEndpoint(), metadata["authorization_endpoint"])
				require.Equal(t, handler.server.Config.TokenEndpoint(), metadata["token_endpoint"])
				require.Contains(t, metadata["code_challenge_methods_supported"], "S256")
				if jwtAccessTokens {
					require.Contains(t, metadata, "jwks_uri")
					require.Contains(t, metadata, "access_token_signing_alg_values_supported")
				} else {
					require.NotContains(t, metadata, "jwks_uri")
				}
				if canonical == nil {
					canonical = metadata
				} else {
					require.Equal(t, canonical, metadata)
				}
			}
		})
	}
}
