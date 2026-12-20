package oauthconfig

import (
	"context"
	"crypto/rand"
	"net/http"

	"github.com/giantswarm/mcp-oauth/handler"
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

// SessionOwner names the owner of the MCP session req opens or uses: its
// principal ([handler.Principal]). A request without a principal receives a
// per-request owner, so no later request can use its session.
//
// Deprecated: pass [handler.Principal] to mcp-toolkit's
// CallerBoundLegacySessionOptions, which reads the principal from the request
// context.
func (r *Runtime) SessionOwner(req *http.Request) string {
	if principal, ok := handler.Principal(req.Context()); ok {
		return principal
	}
	return rand.Text()
}
