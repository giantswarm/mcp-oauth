package thirdparty_test

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/thirdparty"
)

func TestTokenRejected_DeletesTheGrantAndAsksForAuthorizationAgain(t *testing.T) {
	grants, key := storedGrant(t, newRevokeProvider(&revokeRecorder{}, &oauth2.Token{
		AccessToken: "access", RefreshToken: "refresh", Expiry: time.Now().Add(time.Hour),
	}))

	err := grants.TokenRejected(t.Context(), key, "access")
	required, ok := errors.AsType[*thirdparty.AuthorizationRequiredError](err)
	require.True(t, ok, "got %v", err)
	require.NotEmpty(t, required.ConnectURL)
	requireGrantGone(t, grants, key)
}

func TestTokenRejected_KeepsAGrantRefreshedSinceAndStillAsks(t *testing.T) {
	issued := &oauth2.Token{AccessToken: "old-access", Expiry: time.Now().Add(time.Hour)}
	grants, key := storedGrant(t, newRevokeProvider(&revokeRecorder{}, issued))
	*issued = oauth2.Token{AccessToken: "new-access", Expiry: time.Now().Add(time.Hour)}
	require.NoError(t, grants.ExchangeCode(t.Context(), key, "code", oauth2.GenerateVerifier()))

	err := grants.TokenRejected(t.Context(), key, "old-access")
	_, ok := errors.AsType[*thirdparty.AuthorizationRequiredError](err)
	require.True(t, ok, "got %v", err)
	token, err := grants.Token(t.Context(), key)
	require.NoError(t, err)
	require.Equal(t, "new-access", token.AccessToken)
}

func TestTokenRejected_RefusesAnUnknownClientOrNoToken(t *testing.T) {
	grants, key := storedGrant(t, newRevokeProvider(&revokeRecorder{}, &oauth2.Token{AccessToken: "access", Expiry: time.Now().Add(time.Hour)}))

	err := grants.TokenRejected(t.Context(), thirdparty.GrantKey{Owner: key.Owner, Client: "gitlab"}, "access")
	_, ok := errors.AsType[*thirdparty.AuthorizationRequiredError](err)
	require.False(t, ok)
	require.Error(t, err)
	err = grants.TokenRejected(t.Context(), key, "")
	_, ok = errors.AsType[*thirdparty.AuthorizationRequiredError](err)
	require.False(t, ok)
	require.Error(t, err)
}
