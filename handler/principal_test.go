package handler_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/providers"
)

func TestPrincipal(t *testing.T) {
	principal := func(user *providers.UserInfo) (string, bool) {
		ctx := t.Context()
		if user != nil {
			ctx = handler.ContextWithUserInfo(ctx, user)
		}
		return handler.Principal(ctx)
	}
	person := func() *providers.UserInfo {
		return &providers.UserInfo{Issuer: "https://dex.example.test", ID: "jane", ClientID: "portal", TokenSource: providers.TokenSourceOAuth}
	}
	jane, ok := principal(person())
	require.True(t, ok)
	again, _ := principal(person())
	require.Equal(t, jane, again, "the same token context is the same principal")

	for name, change := range map[string]func(*providers.UserInfo){
		"another person":       func(u *providers.UserInfo) { u.ID = "john" },
		"another issuer":       func(u *providers.UserInfo) { u.Issuer = "https://other.example.test" },
		"another client":       func(u *providers.UserInfo) { u.ClientID = "cli" },
		"an actor":             func(u *providers.UserInfo) { u.ActorIssuer, u.ActorSubject = "https://dex.example.test", "agent" },
		"another token source": func(u *providers.UserInfo) { u.TokenSource = providers.TokenSourceJWT },
	} {
		user := person()
		change(user)
		other, ok := principal(user)
		require.True(t, ok, name)
		require.NotEqual(t, jane, other, name)
	}

	for name, user := range map[string]*providers.UserInfo{
		"no caller":  nil,
		"no issuer":  {ID: "jane"},
		"no subject": {Issuer: "https://dex.example.test"},
	} {
		got, ok := principal(user)
		require.False(t, ok, name)
		require.Empty(t, got, name)
	}
}
