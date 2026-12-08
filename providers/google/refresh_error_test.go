package google

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
)

func TestProviderRefreshTokenClassifiesInvalidGrant(t *testing.T) {
	for _, tt := range []struct {
		code     string
		status   int
		rejected bool
	}{
		{code: "invalid_grant", status: http.StatusBadRequest, rejected: true},
		{code: "invalid_client", status: http.StatusUnauthorized},
		{status: http.StatusServiceUnavailable},
	} {
		t.Run(tt.code+http.StatusText(tt.status), func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{"error": tt.code}))
			}))
			t.Cleanup(backend.Close)
			provider, err := NewProvider(&Config{ClientID: "client", ClientSecret: "secret", RedirectURL: "https://example.com/callback"})
			require.NoError(t, err)
			provider.Endpoint.TokenURL = backend.URL

			_, err = provider.RefreshToken(t.Context(), "refresh-token")
			require.Error(t, err)
			require.Equal(t, tt.rejected, errors.Is(err, providers.ErrRefreshTokenRejected))
		})
	}
}
