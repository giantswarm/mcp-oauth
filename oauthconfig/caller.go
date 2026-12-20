package oauthconfig

import (
	"context"
	"crypto/rand"
	"net/http"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

// UserGrantKey identifies the validated user's grant for registrationName.
// Requests without a validated user or with a delegated actor are refused.
func (r *Runtime) UserGrantKey(ctx context.Context, registrationName string) (thirdparty.GrantKey, error) {
	user, ok := handler.UserInfoFromContext(ctx)
	if !ok || user == nil {
		return thirdparty.GrantKey{}, thirdparty.ErrUnverifiedCaller
	}
	if user.IsOBO() {
		return thirdparty.GrantKey{}, thirdparty.ErrDelegatedCaller
	}
	owner, err := r.Server.SubjectIdentifier(user)
	if err != nil {
		return thirdparty.GrantKey{}, err
	}
	key := thirdparty.GrantKey{Owner: owner, Client: registrationName}
	if err := key.Validate(); err != nil {
		return thirdparty.GrantKey{}, err
	}
	return key, nil
}

// SessionOwner names the owner of the MCP session r opens or uses: the
// validated token's source, issuer, subject, client and current actor. A
// request without a validated issuer and subject receives a per-request
// owner, so no later request can use its session.
func (r *Runtime) SessionOwner(req *http.Request) string {
	user, ok := handler.UserInfoFromContext(req.Context())
	if !ok || user == nil || user.Issuer == "" || user.ID == "" {
		return rand.Text()
	}
	return helpers.EncodeStringTuple(string(user.TokenSource), user.Issuer, user.ID, user.ClientID, user.ActorIssuer, user.ActorSubject)
}
