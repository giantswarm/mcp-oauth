package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
)

// ErrProviderUnavailable marks a refresh grant or a token validation that
// failed because the upstream identity provider did not answer the
// provider-token refresh or its discovery, userinfo or JWKS endpoint: it
// returned a 5xx or 429, the call timed out (Config.TokenValidationTimeout
// bounds a whole bearer validation), or the connection failed. The provider did
// not reject the grant or the bearer and the refresh token was not consumed,
// so the client must retry the same request. HTTP handlers answer it as 503
// with a Retry-After header and no OAuth error code, never as invalid_grant
// or 401 invalid_token, which clients read as "the token is dead" and answer
// by discarding the token and forcing a new sign-in.
//
// The token-exchange grant answers it the same way for transient downstream
// Exchanger failures and subject or actor tokens whose issuer did not answer.
// Exchanger and SubjectTokenValidator implementations can also return an error
// wrapping it explicitly.
//
// Browser callbacks also match this error for transient exchange and userinfo
// failures. Their state or provider code may be consumed, so they require a
// new sign-in rather than replaying the callback.
//
// Match it with errors.Is; it wraps the provider's error.
var ErrProviderUnavailable = errors.New("identity provider temporarily unavailable")

// auditReasonProviderUnavailable is the audit reason of a request failed with
// ErrProviderUnavailable.
const auditReasonProviderUnavailable = "provider_unavailable"

// isTransientProviderError reports whether a provider error means the
// provider did not answer rather than rejected the grant or the bearer: an
// OAuth error response, a discovery, userinfo or JWKS answer with status 5xx
// or 429, an OAuth error response with a transientOAuthErrorCodes code
// whatever its status, a timeout or cancellation, or a network error. Any
// other status (invalid_grant, a userinfo 401 and the other 4xx rejections)
// is permanent, and so is the SSRF guard's refusal to dial a restricted
// address, which reaches here as a network error.
func isTransientProviderError(err error) bool {
	if errors.Is(err, oidc.ErrRestrictedAddress) {
		return false
	}
	var retrieveErr *oauth2.RetrieveError
	if errors.As(err, &retrieveErr) {
		if slices.Contains(transientOAuthErrorCodes, retrieveErr.ErrorCode) {
			return true
		}
		return retrieveErr.Response != nil && isTransientStatus(retrieveErr.Response.StatusCode)
	}
	var userInfoErr *providers.UserInfoStatusError
	if errors.As(err, &userInfoErr) {
		return isTransientStatus(userInfoErr.StatusCode)
	}
	var discoveryErr *oidc.DiscoveryStatusError
	if errors.As(err, &discoveryErr) {
		return isTransientStatus(discoveryErr.StatusCode)
	}
	var jwksErr *oidc.JWKSStatusError
	if errors.As(err, &jwksErr) {
		return isTransientStatus(jwksErr.StatusCode)
	}
	var exchangeErr *oidc.TokenExchangeError
	if errors.As(err, &exchangeErr) {
		return isTransientStatus(exchangeErr.StatusCode)
	}
	if isContextError(err) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

// transientOAuthErrorCodes are the OAuth error codes with which a provider
// says it could not serve the request rather than refused it (RFC 6749
// §4.1.2.1). Some providers answer them from the token endpoint with status
// 400, which alone would read as a refusal.
var transientOAuthErrorCodes = []string{"temporarily_unavailable", "server_error"}

// isTransientStatus reports whether an IdP answer with this status means the
// IdP did not serve the request (5xx, 429) rather than rejected it.
func isTransientStatus(code int) bool {
	return code >= http.StatusInternalServerError || code == http.StatusTooManyRequests
}

// providerUnavailable classifies a transient provider failure met during op
// (the refresh grant's provider-token refresh, a bearer's validation): it
// logs the failure, audits it under the reason provider_unavailable and
// returns err wrapped in ErrProviderUnavailable.
func (s *Server) providerUnavailable(ctx context.Context, op, userID, clientID string, err error) error {
	s.Logger.Warn("Identity provider temporarily unavailable during "+op,
		logKeyReason, auditReasonProviderUnavailable, paramClientID, clientID, "user_id_hash", helpers.HashForLogging(userID))

	s.Auditor.LogEvent(ctx, security.Event{
		Type: security.EventAuthFailure, UserID: userID, ClientID: clientID,
		Details: exchangeFailureAuditDetails(ctx, map[string]any{logKeyReason: auditReasonProviderUnavailable}),
	})
	if errors.Is(err, ErrProviderUnavailable) {
		return fmt.Errorf("%s: %w", op, err)
	}
	return fmt.Errorf("%w: %s: %w", ErrProviderUnavailable, op, err)
}
