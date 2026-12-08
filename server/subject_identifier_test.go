package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
)

func TestSubjectIdentifier_NamesTheAccountAtItsIssuer(t *testing.T) {
	srv, _, provider := setupFlowTestServer(t)
	provider.IssuerURLFunc = func() string { return "https://dex.example.com" }

	for name, tc := range map[string]struct {
		user *providers.UserInfo
		want providers.SubjectIdentifier
	}{
		"a token this server issued names the provider's account": {
			user: &providers.UserInfo{ID: "dex-sub", Issuer: srv.Config.Issuer, TokenSource: providers.TokenSourceOAuth},
			want: providers.SubjectIdentifier{Issuer: "https://dex.example.com", Subject: "dex-sub"},
		},
		"a forwarded ID token names its own issuer": {
			user: &providers.UserInfo{ID: "dex-sub", Issuer: "https://dex.example.com", TokenSource: providers.TokenSourceSSO},
			want: providers.SubjectIdentifier{Issuer: "https://dex.example.com", Subject: "dex-sub"},
		},
		"a trusted issuer's token keeps its sub, not the mapped name": {
			user: &providers.UserInfo{ID: "dex-sub", Username: "person@example.com", Issuer: "https://dex.example.com", TokenSource: providers.TokenSourceTrustedIssuer},
			want: providers.SubjectIdentifier{Issuer: "https://dex.example.com", Subject: "dex-sub"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := srv.SubjectIdentifier(tc.user)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestSubjectIdentifier_Refusals(t *testing.T) {
	srv, _, provider := setupFlowTestServer(t)
	for name, user := range map[string]*providers.UserInfo{
		"no user":           nil,
		"no subject":        {Issuer: "https://dex.example.com", TokenSource: providers.TokenSourceSSO},
		"no issuer":         {ID: "dex-sub", TokenSource: providers.TokenSourceTrustedIssuer},
		"a self-issued JWT": {ID: "person@example.com", Issuer: srv.Config.Issuer, TokenSource: providers.TokenSourceJWT},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := srv.SubjectIdentifier(user)
			require.ErrorIs(t, err, ErrNoSubjectIdentifier)
		})
	}
	t.Run("a provider without an issuer", func(t *testing.T) {
		provider.IssuerURLFunc = func() string { return "" }
		_, err := srv.SubjectIdentifier(&providers.UserInfo{ID: "1234", TokenSource: providers.TokenSourceOAuth})
		require.ErrorIs(t, err, ErrNoSubjectIdentifier)
	})
}

func TestIdentityFlow_ExchangeIdentityNamesTheAccountAtTheProvider(t *testing.T) {
	srv, store, flow := setupIdentityTestServer(t)
	provider := srv.provider.(interface{ IssuerURL() string })
	code := flow.signIn(t, srv, store)

	identity, err := srv.ExchangeIdentity(t.Context(), code, flow.returnURL, flow.verifier)

	require.NoError(t, err)
	require.Equal(t, providers.SubjectIdentifier{Issuer: provider.IssuerURL(), Subject: testMockUserID}, identity)
	same, err := srv.SubjectIdentifier(&providers.UserInfo{ID: testMockUserID, Issuer: provider.IssuerURL(), TokenSource: providers.TokenSourceTrustedIssuer})
	require.NoError(t, err)
	require.Equal(t, same, identity, "a sign-in and a forwarded token of one account name it alike")
}

func TestIdentityFlow_DeprecatedRedeemNamesStillExchange(t *testing.T) {
	srv, store, flow := setupIdentityTestServer(t)
	code := flow.signIn(t, srv, store)
	identity, err := srv.RedeemIdentity(t.Context(), code, flow.returnURL, flow.verifier) //nolint:staticcheck // the deprecated name must keep working
	require.NoError(t, err)
	require.Equal(t, testMockUserID, identity.Subject)

	code = flow.signIn(t, srv, store)
	subject, err := srv.RedeemIdentityCode(t.Context(), code, flow.returnURL, flow.verifier) //nolint:staticcheck // the deprecated name must keep working
	require.NoError(t, err)
	require.Equal(t, testMockUserID, subject)
}
