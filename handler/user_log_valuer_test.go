package handler_test

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/providers"
)

func TestUserLogValuer(t *testing.T) {
	require.True(t, handler.UserLogValuer(t.Context()) == nil, "no validated user")
	require.True(t, handler.UserLogValuer(handler.ContextWithUserInfo(t.Context(), nil)) == nil, "a nil user is an untyped nil")

	user := &providers.UserInfo{ID: "jane", Issuer: "https://dex.example.test", Email: "jane@example.test"}
	valuer := handler.UserLogValuer(handler.ContextWithUserInfo(t.Context(), user))
	require.Equal(t, slog.GroupValue(slog.String("issuer", "https://dex.example.test"), slog.String("subject", "jane")), valuer.LogValue())
}
