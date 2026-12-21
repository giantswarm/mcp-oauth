package handler

import (
	"context"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
)

// AuthorizationContextID identifies the authorization context of the
// validated token in ctx: its source, issuer, subject, client and current
// actor (RFC 8693 act). MCP binds sessions and tasks to this context (MCP
// 2025-11-25 Tasks, Security Considerations), so the same person through
// another client, as another actor or with another kind of token is another
// context. It reports false when ctx carries no validated issuer and subject.
// The identifier is opaque: compare or hash it, do not parse or display it.
func AuthorizationContextID(ctx context.Context) (string, bool) {
	user, ok := UserInfoFromContext(ctx)
	if !ok || user == nil || user.Issuer == "" || user.ID == "" {
		return "", false
	}
	return helpers.EncodeStringTuple(string(user.TokenSource), user.Issuer, user.ID, user.ClientID, user.ActorIssuer, user.ActorSubject), true
}
