package oauthconfig

import (
	"context"
	"crypto/rand"
	"net/http"
	"strconv"
	"strings"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

// CallerGrantKey is the key of the validated caller's grant of client, the
// name of a ThirdPartyClient: its owner is the caller's SubjectIdentifier.
// A request without a validated caller, or whose caller has no issuer and
// subject, is thirdparty.ErrUnverifiedCaller; one where an actor acts for the
// caller (RFC 8693 section 4.1) is thirdparty.ErrDelegatedCaller.
func (r *Runtime) CallerGrantKey(ctx context.Context, client string) (thirdparty.GrantKey, error) {
	user, ok := handler.UserInfoFromContext(ctx)
	if !ok || user == nil {
		return thirdparty.GrantKey{}, thirdparty.ErrUnverifiedCaller
	}
	if user.IsOBO() {
		return thirdparty.GrantKey{}, thirdparty.ErrDelegatedCaller
	}
	owner, err := r.Server.SubjectIdentifier(user)
	if err != nil {
		return thirdparty.GrantKey{}, thirdparty.ErrUnverifiedCaller
	}
	return thirdparty.GrantKey{Owner: owner, Client: client}, nil
}

// SessionOwner names the owner of the MCP session r opens or uses: the
// validated caller's issuer and subject and the actor acting for them, so
// that neither another person nor an agent acting for this one uses the
// session (MCP 2025-11-25, security best practices: bind session IDs to
// user-specific information). A request without a caller who has an issuer
// and subject gets a value no other request repeats, so its session serves no
// later request.
func (r *Runtime) SessionOwner(req *http.Request) string {
	user, ok := handler.UserInfoFromContext(req.Context())
	if !ok || user == nil {
		return rand.Text()
	}
	owner, err := r.Server.SubjectIdentifier(user)
	if err != nil {
		return rand.Text()
	}
	return strings.Join([]string{
		strconv.Quote(owner.Issuer), strconv.Quote(owner.Subject),
		strconv.Quote(user.ActorIssuer), strconv.Quote(user.ActorSubject),
	}, " ")
}
