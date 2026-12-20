package handler

import (
	"context"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
)

// Principal identifies the authorization context of the validated token in
// ctx: its source, issuer, subject, client and current actor (RFC 8693 act).
// The same person through another client, as another actor or with another
// kind of token is another principal. It is the value MCP sessions, tasks and
// event subscriptions are bound to, and reports false when ctx carries no
// validated issuer and subject. The value is opaque: compare or hash it, do
// not parse or display it.
func Principal(ctx context.Context) (string, bool) {
	user, ok := UserInfoFromContext(ctx)
	if !ok || user == nil || user.Issuer == "" || user.ID == "" {
		return "", false
	}
	return helpers.EncodeStringTuple(string(user.TokenSource), user.Issuer, user.ID, user.ClientID, user.ActorIssuer, user.ActorSubject), true
}
