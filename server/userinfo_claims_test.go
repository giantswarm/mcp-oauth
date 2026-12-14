package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

func TestIDTokenClaimsToUserInfoClaims(t *testing.T) {
	raw := map[string]any{"sub": "s", "federated_claims": map[string]any{"connector_id": "agents"}}
	claims := &oidc.IDTokenClaims{Raw: raw}
	claims.Subject = "s"
	require.Equal(t, raw, (&Server{}).idTokenClaimsToUserInfo(claims).Claims)
}

func TestUserInfoFromJWTClaimsClaims(t *testing.T) {
	raw := map[string]any{"iss": "https://issuer.example.test", "sub": "subject", "client_id": "c", "tenant": "t1"}
	info, err := userInfoFromJWTClaims(raw)
	require.NoError(t, err)
	require.Equal(t, raw, info.Claims)
}
