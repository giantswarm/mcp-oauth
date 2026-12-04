package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

func TestStoredClientTokenExchangeScopePolicy(t *testing.T) {
	store := memory.New()
	t.Cleanup(store.Stop)
	configuration := idJAGTestConfig(t)
	service, err := NewWithCombined(mock.NewProvider(), store, configuration, nil,
		WithSubjectTokenValidator(SubjectTokenTypeIDToken, &stubTokenValidator{byToken: map[string]*SubjectIdentity{
			"subject": {Subject: "person", Issuer: "https://idp.example.test"},
		}}),
	)
	require.NoError(t, err)
	require.NoError(t, service.SaveClient(t.Context(), &storage.Client{
		ClientID: "stored-client", ClientType: ClientTypeConfidential,
		TokenEndpointAuthMethod: TokenEndpointAuthMethodBasic,
		GrantTypes:              []string{GrantTypeTokenExchange}, Scopes: []string{"mcp"},
	}))
	for _, scope := range []string{"admin", "outside-server-scopes"} {
		t.Run(scope, func(t *testing.T) {
			result, err := service.SelfIssuedExchange(t.Context(), SelfIssuedExchangeRequest{
				ClientID: "stored-client", SubjectExchange: SubjectExchange{
					Subject: TypedToken{Token: "subject", Type: SubjectTokenTypeIDToken}, Scope: scope,
				},
			})
			require.NoError(t, err)
			require.Equal(t, scope, result.Scope)
		})
	}
}
