package thirdparty_test

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage/memory"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

// revokeRecorder records the tokens a provider was asked to revoke.
type revokeRecorder struct {
	mu      sync.Mutex
	tokens  []string
	grants  []string
	refresh int
}

func (r *revokeRecorder) record(list *[]string, token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	*list = append(*list, token)
}

func newRevokeProvider(r *revokeRecorder, issued *oauth2.Token) *mock.Provider {
	p := mock.NewProvider()
	p.ExchangeCodeFunc = func(context.Context, string, string) (*oauth2.Token, error) {
		token := *issued
		return &token, nil
	}
	p.ValidateTokenFunc = func(context.Context, string) (*providers.UserInfo, error) {
		return &providers.UserInfo{ID: "1234"}, nil
	}
	p.RefreshTokenFunc = func(context.Context, string) (*oauth2.Token, error) {
		r.mu.Lock()
		r.refresh++
		r.mu.Unlock()
		return &oauth2.Token{AccessToken: "refreshed-access", Expiry: time.Now().Add(time.Hour)}, nil
	}
	p.RevokeTokenFunc = func(_ context.Context, token string) error {
		r.record(&r.tokens, token)
		return nil
	}
	return p
}

// grantRevokingProvider revokes whole grants, as providers/github does.
type grantRevokingProvider struct {
	*mock.Provider
	recorder *revokeRecorder
}

func (p grantRevokingProvider) RevokeGrant(_ context.Context, accessToken string) error {
	p.recorder.record(&p.recorder.grants, accessToken)
	return nil
}

func storedGrant(t *testing.T, provider providers.Provider) (*thirdparty.Grants, thirdparty.GrantKey) {
	t.Helper()
	root, err := security.GenerateKey()
	require.NoError(t, err)
	derived, err := security.ThirdPartyGrantKey(root)
	require.NoError(t, err)
	ring, err := security.NewKeyRing(derived)
	require.NoError(t, err)
	store := memory.New()
	t.Cleanup(store.Stop)
	grants := newGrants(t, store.ThirdPartyGrantStore(), ring, provider)
	key := thirdparty.GrantKey{
		Owner:  providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "owner"},
		Client: "github",
	}
	require.NoError(t, grants.ExchangeCode(t.Context(), key, "code", oauth2.GenerateVerifier()))
	return grants, key
}

func requireGrantGone(t *testing.T, grants *thirdparty.Grants, key thirdparty.GrantKey) {
	t.Helper()
	_, err := grants.Token(t.Context(), key)
	var required *thirdparty.AuthorizationRequiredError
	require.ErrorAs(t, err, &required)
}

func TestRevoke_SendsTheRefreshTokenToRFC7009Providers(t *testing.T) {
	recorder := &revokeRecorder{}
	grants, key := storedGrant(t, newRevokeProvider(recorder, &oauth2.Token{
		AccessToken: "access", RefreshToken: "refresh", Expiry: time.Now().Add(time.Hour),
	}))

	require.NoError(t, grants.Revoke(t.Context(), key))

	require.Equal(t, []string{"refresh"}, recorder.tokens)
	requireGrantGone(t, grants, key)
}

func TestRevoke_SendsTheAccessTokenWithoutARefreshToken(t *testing.T) {
	recorder := &revokeRecorder{}
	grants, key := storedGrant(t, newRevokeProvider(recorder, &oauth2.Token{
		AccessToken: "access", Expiry: time.Now().Add(time.Hour),
	}))

	require.NoError(t, grants.Revoke(t.Context(), key))

	require.Equal(t, []string{"access"}, recorder.tokens)
	requireGrantGone(t, grants, key)
}

func TestRevoke_RefreshesAnExpiredAccessTokenBeforeRevokingTheGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recorder := &revokeRecorder{}
		provider := grantRevokingProvider{Provider: newRevokeProvider(recorder, &oauth2.Token{
			AccessToken: "access", RefreshToken: "refresh", Expiry: time.Now().Add(time.Hour),
		}), recorder: recorder}
		grants, key := storedGrant(t, provider)
		time.Sleep(2 * time.Hour)

		require.NoError(t, grants.Revoke(t.Context(), key))

		require.Equal(t, 1, recorder.refresh)
		require.Equal(t, []string{"refreshed-access"}, recorder.grants)
		require.Empty(t, recorder.tokens)
		requireGrantGone(t, grants, key)
	})
}
