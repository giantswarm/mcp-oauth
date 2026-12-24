package oauthconfig

import (
	"context"
	"crypto/rand"
	"net/http"

	"golang.org/x/oauth2"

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

// UserGrant is the validated user's grant for one of the server's OAuth client
// registrations. Each method resolves the user from the request context with
// [Runtime.UserGrantKey], so a request without a validated user or with a
// delegated actor is refused.
type UserGrant struct {
	runtime          *Runtime
	grants           *thirdparty.Grants
	registrationName string
}

// UserGrant returns the validated user's grant for registrationName, held in
// grants, which [Runtime.RegisterThirdPartyGrants] returns.
func (r *Runtime) UserGrant(grants *thirdparty.Grants, registrationName string) *UserGrant {
	return &UserGrant{runtime: r, grants: grants, registrationName: registrationName}
}

// Token returns the user's access token at the third party, refreshed when it
// expired. It is thirdparty.Grants.Token for the user: without a usable grant
// it returns an *thirdparty.AuthorizationRequiredError with the connect URL.
func (g *UserGrant) Token(ctx context.Context) (*oauth2.Token, error) {
	key, err := g.runtime.UserGrantKey(ctx, g.registrationName)
	if err != nil {
		return nil, err
	}
	return g.grants.Token(ctx, key)
}

// TokenRejected answers the third party refusing accessToken with
// invalid_token (RFC 6750 section 3.1). It is thirdparty.Grants.TokenRejected
// for the user.
func (g *UserGrant) TokenRejected(ctx context.Context, accessToken string) error {
	key, err := g.runtime.UserGrantKey(ctx, g.registrationName)
	if err != nil {
		return err
	}
	return g.grants.TokenRejected(ctx, key, accessToken)
}

// SessionOwner names the owner of the MCP session req opens or uses: its
// authorization context ([handler.AuthorizationContextID]). A request without
// one receives a per-request owner, so no later request can use its session.
//
// Deprecated: use [handler.AuthorizationContextID], which reads the
// authorization context from a context.
func (r *Runtime) SessionOwner(req *http.Request) string {
	if id, ok := handler.AuthorizationContextID(req.Context()); ok {
		return id
	}
	return rand.Text()
}
