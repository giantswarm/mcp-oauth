package thirdparty_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage/memory"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

type clientProvider struct {
	*mock.Provider
	clientID string
}

func (p clientProvider) OAuthClientID() string { return p.clientID }

func TestGrantIsBoundToTheClientItWasIssuedTo(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	t.Cleanup(store.Stop)
	root, err := security.GenerateKey()
	require.NoError(t, err)
	grantKey, err := security.ThirdPartyGrantKey(root)
	require.NoError(t, err)
	ring, err := security.NewKeyRing(grantKey)
	require.NoError(t, err)
	key := thirdparty.GrantKey{
		Owner:  providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "owner"},
		Client: "github",
	}

	first := newGrants(t, store.ThirdPartyGrantStore(), ring, clientProvider{mock.NewProvider(), "first-app"})
	require.NoError(t, first.ExchangeCode(ctx, key, "code", oauth2.GenerateVerifier()))
	token, err := first.Token(ctx, key)
	require.NoError(t, err)
	require.NotEmpty(t, token.AccessToken)

	sameClient := newGrants(t, store.ThirdPartyGrantStore(), ring, clientProvider{mock.NewProvider(), "first-app"})
	again, err := sameClient.Token(ctx, key)
	require.NoError(t, err)
	require.Equal(t, token.AccessToken, again.AccessToken)

	replaced := newGrants(t, store.ThirdPartyGrantStore(), ring, clientProvider{mock.NewProvider(), "second-app"})
	_, err = replaced.Token(ctx, key)
	var required *thirdparty.AuthorizationRequiredError
	require.ErrorAs(t, err, &required)
	_, err = store.ThirdPartyGrantStore().Get(ctx, key)
	require.ErrorIs(t, err, thirdparty.ErrGrantNotFound)

	require.NoError(t, replaced.ExchangeCode(ctx, key, "code", oauth2.GenerateVerifier()))
	_, err = replaced.Token(ctx, key)
	require.NoError(t, err)
}

func TestGrantWithoutRecordedClientStaysUsable(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	t.Cleanup(store.Stop)
	root, err := security.GenerateKey()
	require.NoError(t, err)
	grantKey, err := security.ThirdPartyGrantKey(root)
	require.NoError(t, err)
	ring, err := security.NewKeyRing(grantKey)
	require.NoError(t, err)
	key := thirdparty.GrantKey{
		Owner:  providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "owner"},
		Client: "github",
	}

	unbound := newGrants(t, store.ThirdPartyGrantStore(), ring, mock.NewProvider())
	require.NoError(t, unbound.ExchangeCode(ctx, key, "code", oauth2.GenerateVerifier()))

	bound := newGrants(t, store.ThirdPartyGrantStore(), ring, clientProvider{mock.NewProvider(), "first-app"})
	_, err = bound.Token(ctx, key)
	require.NoError(t, err)
}

func TestOAuthClientIDOf(t *testing.T) {
	require.Equal(t, "first-app", providers.OAuthClientIDOf(clientProvider{mock.NewProvider(), "first-app"}))
	require.Empty(t, providers.OAuthClientIDOf(mock.NewProvider()))
}

func TestRevokeDeletesAGrantOfAnotherClientWithoutCallingTheProvider(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	t.Cleanup(store.Stop)
	root, err := security.GenerateKey()
	require.NoError(t, err)
	grantKey, err := security.ThirdPartyGrantKey(root)
	require.NoError(t, err)
	ring, err := security.NewKeyRing(grantKey)
	require.NoError(t, err)
	key := thirdparty.GrantKey{
		Owner:  providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "owner"},
		Client: "github",
	}

	first := newGrants(t, store.ThirdPartyGrantStore(), ring, clientProvider{mock.NewProvider(), "first-app"})
	require.NoError(t, first.ExchangeCode(ctx, key, "code", oauth2.GenerateVerifier()))

	replacement := mock.NewProvider()
	replacement.RevokeTokenFunc = func(context.Context, string) error {
		t.Fatal("a grant of another client must not be sent to this client's revocation endpoint")
		return nil
	}
	replaced := newGrants(t, store.ThirdPartyGrantStore(), ring, clientProvider{replacement, "second-app"})
	require.NoError(t, replaced.Revoke(ctx, key))
	_, err = store.ThirdPartyGrantStore().Get(ctx, key)
	require.ErrorIs(t, err, thirdparty.ErrGrantNotFound)
}
