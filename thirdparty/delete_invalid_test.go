package thirdparty_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

func TestDeleteInvalid_DeletesTheGrantHoldingTheInvalidToken(t *testing.T) {
	recorder := &revokeRecorder{}
	grants, key := storedGrant(t, newRevokeProvider(recorder, &oauth2.Token{
		AccessToken: "access", RefreshToken: "refresh", Expiry: time.Now().Add(time.Hour),
	}))

	deleted, err := grants.DeleteInvalid(t.Context(), key, "access")
	require.NoError(t, err)
	require.True(t, deleted)
	requireGrantGone(t, grants, key)
	require.Empty(t, recorder.tokens, "the provider is not asked to revoke an invalid token")

	deleted, err = grants.DeleteInvalid(t.Context(), key, "access")
	require.NoError(t, err)
	require.False(t, deleted, "a grant already gone is not an error")
}

func TestDeleteInvalid_KeepsTheGrantThatReplacedTheInvalidToken(t *testing.T) {
	issued := &oauth2.Token{AccessToken: "old-access", Expiry: time.Now().Add(time.Hour)}
	grants, key := storedGrant(t, newRevokeProvider(&revokeRecorder{}, issued))
	*issued = oauth2.Token{AccessToken: "new-access", Expiry: time.Now().Add(time.Hour)}
	require.NoError(t, grants.ExchangeCode(t.Context(), key, "code", oauth2.GenerateVerifier()))

	deleted, err := grants.DeleteInvalid(t.Context(), key, "old-access")
	require.NoError(t, err)
	require.False(t, deleted)
	token, err := grants.Token(t.Context(), key)
	require.NoError(t, err)
	require.Equal(t, "new-access", token.AccessToken)
}

func TestDeleteInvalid_RefusesAnUnknownClientOrNoToken(t *testing.T) {
	grants, key := storedGrant(t, newRevokeProvider(&revokeRecorder{}, &oauth2.Token{AccessToken: "access", Expiry: time.Now().Add(time.Hour)}))

	_, err := grants.DeleteInvalid(t.Context(), thirdparty.GrantKey{Owner: key.Owner, Client: "gitlab"}, "access")
	require.Error(t, err)
	_, err = grants.DeleteInvalid(t.Context(), thirdparty.GrantKey{Owner: providers.SubjectIdentifier{}, Client: key.Client}, "access")
	require.Error(t, err)
	_, err = grants.DeleteInvalid(t.Context(), key, "")
	require.Error(t, err)
	_, err = grants.Token(t.Context(), key)
	require.NoError(t, err, "an invalid argument deletes nothing")
}
