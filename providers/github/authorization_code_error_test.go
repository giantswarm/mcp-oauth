package github

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
)

func TestExchangeCode_ClassifiesProviderRejection(t *testing.T) {
	for _, code := range []string{"bad_verification_code", "incorrect_client_credentials", "redirect_uri_mismatch"} {
		for _, status := range []int{http.StatusOK, http.StatusBadRequest} {
			t.Run(code+http.StatusText(status), func(t *testing.T) {
				backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					if err := json.NewEncoder(w).Encode(map[string]string{"error": code}); err != nil {
						t.Error(err)
					}
				}))
				t.Cleanup(backend.Close)
				provider, err := NewProvider(&Config{ClientID: testClientID, ClientSecret: testClientSecret, RedirectURL: testCallbackURL})
				require.NoError(t, err)
				provider.Endpoint.TokenURL = backend.URL
				_, err = provider.ExchangeCode(t.Context(), "invalid-code", "")
				require.Error(t, err)
				require.Equal(t, code == "bad_verification_code", errors.Is(err, providers.ErrAuthorizationCodeRejected))
			})
		}
	}
}
