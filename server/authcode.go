package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/internal/constants"
	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/internal/refresh"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
)

// logAuthCodeValidationFailure logs authorization code validation failures with
// consistent formatting and returns a generic error per RFC 6749.
// This helper reduces code duplication and ensures consistent error handling.
func (s *Server) logAuthCodeValidationFailure(ctx context.Context, reason, clientID, userID, codePrefix string) error {
	s.Logger.Debug("Authorization code validation failed",
		logKeyReason, reason,
		paramClientID, clientID,
		"user_id", userID,
		"code_prefix", codePrefix)

	if s.Auditor != nil {
		s.Auditor.LogAuthFailure(ctx, userID, clientID, "", reason)
	}

	// Return generic error per RFC 6749 (don't reveal details to attacker)
	return errInvalidGrant
}

// validatePKCEForAuthFlow validates PKCE parameters for authorization flow start
// Returns nil if validation passes, error otherwise
func (s *Server) validatePKCEForAuthFlow(ctx context.Context, clientID, codeChallenge, codeChallengeMethod string) error {
	// PKCE validation (secure by default, configurable for backward compatibility)
	if s.Config.RequirePKCE && (codeChallenge == "" || codeChallengeMethod == "") {
		s.logAuthFailure(ctx, "", clientID, "missing_pkce_parameters")
		return newAuthorizationRequestError(ErrorCodeInvalidRequest, "PKCE is required: code_challenge and code_challenge_method parameters are mandatory", nil)
	}

	// Validate PKCE method if provided
	if codeChallenge == "" {
		return nil
	}

	if codeChallengeMethod == "" {
		s.logAuthFailure(ctx, "", clientID, "missing_code_challenge_method")
		return newAuthorizationRequestError(ErrorCodeInvalidRequest, "code_challenge_method is required when code_challenge is provided", nil)
	}

	if codeChallengeMethod == PKCEMethodPlain && !s.Config.AllowPKCEPlain {
		s.logAuthFailure(ctx, "", clientID, "plain_pkce_not_allowed")
		return newAuthorizationRequestError(ErrorCodeInvalidRequest, "code_challenge_method plain is not allowed, use S256", nil)
	}

	if codeChallengeMethod != PKCEMethodS256 && codeChallengeMethod != PKCEMethodPlain {
		s.logAuthFailure(ctx, "", clientID, fmt.Sprintf("invalid_pkce_method: %s", codeChallengeMethod))
		supportedMethods := "S256"
		if s.Config.AllowPKCEPlain {
			supportedMethods = "S256, plain"
		}
		return newAuthorizationRequestError(ErrorCodeInvalidRequest, "code_challenge_method is not supported, use "+supportedMethods,
			fmt.Errorf("unsupported code_challenge_method: %s (supported: %s)", codeChallengeMethod, supportedMethods))
	}

	if err := validateCodeChallengeFormat(codeChallenge, codeChallengeMethod); err != nil {
		s.logAuthFailure(ctx, "", clientID, "invalid_code_challenge_format")
		return newAuthorizationRequestError(ErrorCodeInvalidRequest, err.Error(), nil)
	}

	return nil
}

// validateScopesForAuthFlow validates scopes for authorization flow
// Checks length, server configuration, and client authorization
func (s *Server) validateScopesForAuthFlow(ctx context.Context, clientID, scope string, clientScopes []string) error {
	// Validate scope string length to prevent DoS attacks
	if len(scope) > s.Config.MaxScopeLength {
		s.logAuthFailure(ctx, "", clientID, fmt.Sprintf("scope_too_long: %d characters (max: %d)", len(scope), s.Config.MaxScopeLength))
		return newAuthorizationRequestError(ErrorCodeInvalidScope, fmt.Sprintf("scope parameter exceeds maximum length of %d characters", s.Config.MaxScopeLength), nil)
	}

	// Validate scopes against server configuration
	if err := s.validateScopes(scope); err != nil {
		s.logAuthFailure(ctx, "", clientID, fmt.Sprintf("%s: %v", ErrorCodeInvalidScope, err))
		return newAuthorizationRequestError(ErrorCodeInvalidScope, "scope is not supported by this server", err)
	}

	// Validate scopes against client's allowed scopes
	if err := s.validateClientScopes(scope, clientScopes); err != nil {
		s.logAuthFailure(ctx, "", clientID, fmt.Sprintf("%s: %v", ErrorCodeInvalidScope, err))
		return newAuthorizationRequestError(ErrorCodeInvalidScope, "scope is not allowed for this client", err)
	}

	return nil
}

// handleCodeReuseDetection handles authorization code reuse security event.
// It revokes the tokens issued based on the code (OAuth 2.1 4.1.2), whichever
// client presents it; see revokeReusedCode.
func (s *Server) handleCodeReuseDetection(ctx context.Context, authCode *storage.AuthorizationCode, presentedClientID, code string, span trace.Span) error {
	// Record code reuse detection metric
	if s.Instrumentation != nil {
		s.Instrumentation.Metrics().RecordCodeReuseDetected(ctx)
	}

	if span != nil {
		span.SetAttributes(
			attribute.String("oauth.user_id", authCode.UserID),
			attribute.String("security.event", "code_reuse_detected"),
		)
		span.SetStatus(codes.Error, "authorization code reuse detected")
	}

	// Deleting the code before revoking its tokens is what lets an exchange of
	// the code still in flight see this reuse: see refuseIfCodeReused.
	if err := s.flowStore.DeleteAuthorizationCode(ctx, code); err != nil {
		s.Logger.Error("Failed to delete reused authorization code", logKeyError, err)
	}
	action := s.revokeReusedCode(ctx, authCode, code)

	// Rate limit logging to prevent DoS via log flooding
	if s.SecurityEventRateLimiter == nil || s.SecurityEventRateLimiter.Allow(authCode.UserID+":"+authCode.ClientID) {
		s.Logger.Error("Authorization code reuse detected",
			"user_id", authCode.UserID, paramClientID, authCode.ClientID,
			"presented_client_id", presentedClientID, logKeyAction, action, logKeyOAuthSpec, oauthSpecSection412)
	}

	if s.Auditor != nil {
		s.Auditor.LogEvent(ctx, security.Event{
			Type:     security.EventAuthorizationCodeReuseDetected,
			UserID:   authCode.UserID,
			ClientID: authCode.ClientID,
			Details: map[string]any{
				logKeySeverity: severityCritical, logKeyAction: action, logKeyOAuthSpec: oauthSpecSection412,
				"presented_client_id": presentedClientID,
			},
		})
		s.Auditor.LogAuthFailure(ctx, authCode.UserID, presentedClientID, "", "authorization_code_reuse")
	}

	return errInvalidGrant
}

// refuseIfCodeReused reads code back once its exchange has stored the tokens.
// A reuse deletes the code before it revokes the code's tokens, and the
// exchange stores its tokens before this read, so whichever runs second sees
// the other: a reuse that raced the exchange either revoked these tokens or is
// seen here, and the exchange then revokes them itself and is refused. A code
// that cannot be read back is treated the same way, failing closed.
func (s *Server) refuseIfCodeReused(ctx context.Context, authCode *storage.AuthorizationCode, clientID, code string) error {
	_, err := s.flowStore.GetAuthorizationCode(ctx, code)
	if err == nil || errors.Is(err, storage.ErrTokenExpired) {
		return nil
	}
	s.revokeReusedCode(ctx, authCode, code)
	if errors.Is(err, storage.ErrAuthorizationCodeNotFound) {
		return s.logAuthCodeValidationFailure(ctx, "authorization_code_reused_during_exchange", clientID, authCode.UserID, helpers.SafeTruncate(code, 8))
	}
	return s.storageUnavailable(ctx, "check authorization code after exchange", clientID, authCode.UserID, err)
}

// codeFamilyID is the ID of the token family an exchange of code starts. It is
// derived from the code so that a reuse of the code finds the family without
// the used code recording it.
func codeFamilyID(code string) string {
	sum := sha256.Sum256([]byte("mcp-oauth/code-family:" + code))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// revokeReusedCode revokes the token family the exchange of a reused code
// started, as refresh-token reuse does, so the person's other sessions stay
// signed in, and returns the audited action. The family is named by the code,
// so it is revoked whether or not the exchange stored it: an exchange that was
// refused issued nothing, and one that has not finished has its tokens so far
// revoked. A store that cannot revoke a family's access tokens has every token
// of the person at the client the code was issued to revoked.
func (s *Server) revokeReusedCode(ctx context.Context, authCode *storage.AuthorizationCode, code string) string {
	familyStore, tracked := s.tokenStore.(storage.RefreshTokenFamilyStore)
	if _, revocable := s.tokenStore.(storage.TokenFamilyRevocationStore); tracked && revocable {
		s.revokeReusedFamily(ctx, &storage.RefreshTokenFamilyMetadata{
			FamilyID: codeFamilyID(code), UserID: authCode.UserID, ClientID: authCode.ClientID,
		}, familyStore)
		return actionFamilyRevoked
	}
	if err := s.RevokeAllTokensForUserClient(ctx, authCode.UserID, authCode.ClientID); err != nil {
		s.Logger.Error("Failed to revoke tokens after code reuse detection", logKeyError, err)
	}
	return "all_tokens_revoked"
}

// validatePublicClientPKCE validates that public clients use PKCE
// Returns error if public client is not using PKCE and it's required
func (s *Server) validatePublicClientPKCE(ctx context.Context, client *storage.Client, authCode *storage.AuthorizationCode, _ string) error {
	if !client.IsPublic() || authCode.CodeChallenge != "" {
		return nil // Not a public client or PKCE is used
	}

	if !s.Config.AllowPublicClientsWithoutPKCE {
		s.Logger.Error("Public client attempted token exchange without PKCE",
			paramClientID, client.ClientID, "user_id", authCode.UserID,
			"client_type", client.ClientType, logKeyOAuthSpec, OAuthSpecVersion)

		if s.Auditor != nil {
			s.Auditor.LogEvent(ctx, security.Event{
				Type:     security.EventPKCERequiredForPublicClient,
				UserID:   authCode.UserID,
				ClientID: client.ClientID,
				Details: map[string]any{
					logKeySeverity: severityHigh, "client_type": client.ClientType, logKeyOAuthSpec: OAuthSpecVersion,
				},
			})
			s.Auditor.LogAuthFailure(ctx, authCode.UserID, client.ClientID, "", "pkce_required_for_public_client")
		}
		return errInvalidGrant
	}

	// Warn about insecure configuration
	s.Logger.Warn("INSECURE: Public client token exchange without PKCE allowed by configuration",
		paramClientID, client.ClientID, "user_id", authCode.UserID, "security_risk", "authorization_code_theft")

	if s.Auditor != nil {
		s.Auditor.LogEvent(ctx, security.Event{
			Type:     security.EventInsecurePublicClientWithoutPKCE,
			UserID:   authCode.UserID,
			ClientID: client.ClientID,
			Details: map[string]any{
				logKeySeverity: severityWarning, "client_type": client.ClientType, "config": "AllowPublicClientsWithoutPKCE=true",
			},
		})
	}
	return nil
}

// validatePKCEWithAudit validates PKCE and logs audit events on failure
func (s *Server) validatePKCEWithAudit(ctx context.Context, authCode *storage.AuthorizationCode, clientID, codeVerifier string, span trace.Span) error {
	if authCode.CodeChallenge == "" {
		return nil // No PKCE to validate
	}

	if err := s.validatePKCE(authCode.CodeChallenge, authCode.CodeChallengeMethod, codeVerifier); err != nil {
		if s.Instrumentation != nil {
			s.Instrumentation.Metrics().RecordPKCEValidationFailed(ctx, authCode.CodeChallengeMethod)
		}

		if span != nil {
			span.SetAttributes(
				attribute.String("oauth.pkce_method", authCode.CodeChallengeMethod),
				attribute.String("security.event", "pkce_validation_failed"),
			)
			span.RecordError(err)
			span.SetStatus(codes.Error, "PKCE validation failed")
		}

		if s.Auditor != nil {
			s.Auditor.LogEvent(ctx, security.Event{
				Type:     security.EventPKCEValidationFailed,
				UserID:   authCode.UserID,
				ClientID: clientID,
				Details:  map[string]any{logKeyReason: err.Error()},
			})
			s.Auditor.LogAuthFailure(ctx, authCode.UserID, clientID, "", fmt.Sprintf("pkce_validation_failed: %v", err))
		}
		return fmt.Errorf("PKCE validation failed: %w", err)
	}
	return nil
}

// ValidateRedirectURIForAuthorization resolves the redirect URI to its
// canonical, registered form for the client. Callers redirecting /authorize
// protocol errors back to the client MUST use this return value as the
// redirect target — it provably originates from server-side storage, not from
// the request, satisfying RFC 6749 §3.1.2.4. A client that cannot be loaded
// is ErrClientNotVerified, or ErrStorageUnavailable when the store did not
// answer.
func (s *Server) ValidateRedirectURIForAuthorization(ctx context.Context, clientID, redirectURI string) (*url.URL, error) {
	_, canonical, err := s.checkClientRedirectURI(ctx, clientID, redirectURI)
	return canonical, err
}

func (s *Server) checkClientRedirectURI(ctx context.Context, clientID, redirectURI string) (*storage.Client, *url.URL, error) {
	client, err := s.GetClient(ctx, clientID)
	if errors.Is(err, ErrStorageUnavailable) {
		return nil, nil, err
	}
	if err != nil {
		s.logAuthFailure(ctx, "", clientID, ErrorCodeInvalidClient)
		return nil, nil, fmt.Errorf("%s: %w: %w", ErrorCodeInvalidClient, ErrClientNotVerified, err)
	}
	canonical, err := s.resolveRegisteredRedirectURI(client, redirectURI)
	if err != nil {
		s.logAuthFailure(ctx, "", clientID, ErrorCodeInvalidRedirectURI)
		return nil, nil, newAuthorizationRequestError(ErrorCodeInvalidRequest, "redirect_uri is not registered for this client", fmt.Errorf("%s: %w: %w", ErrorCodeInvalidRedirectURI, ErrRedirectURIRejected, err))
	}
	parsed, err := url.Parse(canonical)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: canonical redirect URI is not a valid URL: %w", ErrorCodeInvalidRedirectURI, err)
	}
	parsed.Scheme = canonical[:len(parsed.Scheme)]
	if err := s.ValidateRedirectURIAtAuthorizationTime(ctx, canonical); err != nil {
		s.logAuthFailure(ctx, "", clientID, "redirect_uri_security_violation")
		return nil, nil, newAuthorizationRequestError(ErrorCodeInvalidRequest, "redirect_uri failed security validation", fmt.Errorf("%w: %w", ErrRedirectURIRejected, err))
	}
	return client, parsed, nil
}

// StartAuthorizationFlow checks an authorization request and starts the
// upstream flow for it. It does not ask the person for consent: a caller
// serving a browser uses [Server.PrepareAuthorization],
// [Server.RequiresConsent] and [Server.BeginAuthorization] instead, as
// handler.ServeAuthorization does.
//
// redirectURI is resolved to the client's canonical registered URI before
// checking the request and storing authorization state.
// clientState is the client's optional, opaque state parameter.
// resource is the target resource server identifier per RFC 8707 (optional for backward compatibility).
// authOpts contains optional OIDC parameters (prompt, login_hint, id_token_hint) for upstream IdP forwarding.
func (s *Server) StartAuthorizationFlow(ctx context.Context, clientID string, redirectURI *url.URL, scope, resource, codeChallenge, codeChallengeMethod, clientState string, authOpts *providers.AuthorizationURLOptions) (string, error) {
	authorizationRequest, err := s.PrepareAuthorization(ctx, clientID, redirectURI, scope, resource, codeChallenge, codeChallengeMethod, clientState, authOpts)
	if err != nil {
		return "", err
	}
	return s.beginAuthorization(ctx, authorizationRequest)
}

// PrepareAuthorization runs every check of an authorization request and
// returns it with its redirect URI and scopes resolved. It stores nothing, so
// a request the person has not approved leaves no state behind. The parameters are those of
// [Server.StartAuthorizationFlow].
func (s *Server) PrepareAuthorization(ctx context.Context, clientID string, redirectURI *url.URL, scope, resource, codeChallenge, codeChallengeMethod, clientState string, authOpts *providers.AuthorizationURLOptions) (*AuthorizationRequest, error) {
	if err := s.requireAuthorizationServer(); err != nil {
		return nil, err
	}
	if redirectURI == nil {
		return nil, newAuthorizationRequestError(ErrorCodeInvalidRequest, "redirect_uri is required", ErrRedirectURIRejected)
	}
	client, canonical, err := s.checkClientRedirectURI(ctx, clientID, redirectURI.String())
	if err != nil {
		return nil, err
	}
	request, err := s.prepareAuthorization(ctx, client, canonical, scope, resource, codeChallenge, codeChallengeMethod, clientState, authOpts)
	var refused *AuthorizationRequestError
	if errors.As(err, &refused) && len(clientState) <= s.Config.MaxStateLength {
		refused.RedirectURI = canonical
	}
	return request, err
}

func (s *Server) prepareAuthorization(ctx context.Context, client *storage.Client, redirectURI *url.URL, scope, resource, codeChallenge, codeChallengeMethod, clientState string, authOpts *providers.AuthorizationURLOptions) (*AuthorizationRequest, error) {
	clientID := client.ClientID
	if err := s.validateClientStateParameter(clientState); err != nil {
		s.logAuthFailure(ctx, "", clientID, "invalid_state_parameter")
		return nil, newAuthorizationRequestError(ErrorCodeInvalidRequest, err.Error(), fmt.Errorf("oauth security bcp violation: %w", err))
	}
	if err := s.checkDeclaredGrant(ctx, clientID, grantTypeAuthorizationCode); err != nil {
		return nil, newAuthorizationRequestError(constants.ErrorCodeUnauthorizedClient, "client is not registered for the authorization code grant", err)
	}

	if err := s.validatePKCEForAuthFlow(ctx, clientID, codeChallenge, codeChallengeMethod); err != nil {
		return nil, err
	}

	// Resolve scopes - use provider defaults if client didn't provide any
	scope = s.resolveScopes(ctx, scope, client)

	if err := s.validateScopesForAuthFlow(ctx, clientID, scope, client.Scopes); err != nil {
		return nil, err
	}

	// RFC 8707: Validate resource parameter if provided
	if resource != "" {
		if err := s.validateResourceParameter(resource); err != nil {
			s.logAuthFailure(ctx, "", clientID, fmt.Sprintf("invalid_resource: %v", err))
			return nil, newAuthorizationRequestError(ErrorCodeInvalidTarget, "resource parameter is invalid", fmt.Errorf("resource parameter is invalid: %w", err))
		}
	}

	return &AuthorizationRequest{
		ClientID:            clientID,
		RedirectURI:         redirectURI.String(),
		Scope:               scope,
		Resource:            resource,
		State:               clientState,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		Options:             authOpts,
		UpstreamScopes:      s.authorizationScopes(scope, authOpts),
		ClientName:          client.ClientName,
		LoopbackOnly:        hasLocalhostRedirectURIsOnly(client.RedirectURIs),
		checked:             true,
	}, nil
}

// BeginAuthorization starts the upstream flow for a request prepared by
// [Server.PrepareAuthorization]: it stores the authorization state and returns
// the upstream authorization URL. A request that did not come from
// PrepareAuthorization, such as one decoded from storage, has its client and
// redirect URI checked again, since the client's registration may have changed.
func (s *Server) BeginAuthorization(ctx context.Context, authorizationRequest *AuthorizationRequest) (string, error) {
	if err := s.requireAuthorizationServer(); err != nil {
		return "", err
	}
	if authorizationRequest.BrowserBinding != "" {
		if _, ok := s.flowStore.(storage.AuthorizationStateConsumer); !ok {
			return "", fmt.Errorf("flow store does not support atomic browser callbacks")
		}
	}
	if !authorizationRequest.checked {
		client, _, err := s.checkClientRedirectURI(ctx, authorizationRequest.ClientID, authorizationRequest.RedirectURI)
		if err != nil {
			return "", err
		}
		if err := s.checkDeclaredGrant(ctx, authorizationRequest.ClientID, grantTypeAuthorizationCode); err != nil {
			return "", err
		}
		if err := s.validateScopesForAuthFlow(ctx, authorizationRequest.ClientID, authorizationRequest.Scope, client.Scopes); err != nil {
			return "", err
		}
	}
	if !sameScopes(authorizationRequest.UpstreamScopes, s.authorizationScopes(authorizationRequest.Scope, authorizationRequest.Options)) {
		return "", ErrAuthorizationPermissionsChanged
	}
	return s.beginAuthorization(ctx, authorizationRequest)
}

func (s *Server) authorizationScopes(scope string, options *providers.AuthorizationURLOptions) []string {
	scopes := helpers.SplitScopes(scope)
	if resolver, ok := s.provider.(providers.AuthorizationScopeResolver); ok {
		scopes = resolver.AuthorizationScopes(scopes, options)
	} else if len(scopes) == 0 {
		scopes = s.provider.DefaultScopes()
	}
	if len(s.Config.RequiredUpstreamScopes) == 0 {
		return scopes
	}
	// Providers may return a shared slice; appending must not change its backing array.
	scopes = slices.Clip(scopes)
	for _, required := range s.Config.RequiredUpstreamScopes {
		if !slices.Contains(scopes, required) {
			scopes = append(scopes, required)
		}
	}
	return scopes
}

func sameScopes(left, right []string) bool {
	left, right = slices.Clone(left), slices.Clone(right)
	slices.Sort(left)
	slices.Sort(right)
	return slices.Equal(slices.Compact(left), slices.Compact(right))
}

var ErrAuthorizationPermissionsChanged = errors.New("upstream permissions changed; consent is required again")

// beginAuthorization stores the authorization state for a checked request and
// returns the upstream authorization URL.
func (s *Server) beginAuthorization(ctx context.Context, authorizationRequest *AuthorizationRequest) (string, error) {
	// The client's state is opaque and may be short or absent, so it never
	// keys stored state; two clients sending the same value must not collide.
	stateID := generateRandomToken()
	providerState := generateRandomToken()

	// Generate PKCE for server-to-provider leg (OAuth 2.1)
	providerCodeChallenge, providerCodeVerifier := generatePKCEPair()

	effectiveNonce, authOpts := s.resolveAuthorizationNonce(authorizationRequest.ClientID, strings.Join(authorizationRequest.UpstreamScopes, " "), authorizationRequest.Options)
	if authOpts == nil {
		authOpts = &providers.AuthorizationURLOptions{}
	} else {
		copied := *authOpts
		authOpts = &copied
	}
	if authorizationRequest.UpstreamScopes != nil {
		authOpts.ResolvedScopes = slices.Clone(authorizationRequest.UpstreamScopes)
	}

	s.logAuthorizationFlowStarted(ctx, authorizationRequest.ClientID, authorizationRequest.RedirectURI, authorizationRequest.Scope, authorizationRequest.CodeChallengeMethod, authorizationRequest.Resource, authOpts)

	// Save authorization state with both client and server PKCE parameters and resource binding
	authState := &storage.AuthorizationState{
		StateID:              stateID,
		OriginalClientState:  authorizationRequest.State, // Empty if client didn't provide state
		ClientID:             authorizationRequest.ClientID,
		RedirectURI:          authorizationRequest.RedirectURI,
		Scope:                authorizationRequest.Scope,
		Resource:             authorizationRequest.Resource, // RFC 8707: Bind authorization to target resource server
		CodeChallenge:        authorizationRequest.CodeChallenge,
		CodeChallengeMethod:  authorizationRequest.CodeChallengeMethod,
		ProviderState:        providerState,
		ProviderCodeVerifier: providerCodeVerifier,
		BrowserBinding:       hashBrowserBinding(authorizationRequest.BrowserBinding),
		ConsentApproved:      authorizationRequest.ConsentApproved,
		UpstreamScopes:       slices.Clone(authorizationRequest.UpstreamScopes),
		Prompt:               authOpts.Prompt,
		Nonce:                effectiveNonce,
		CreatedAt:            time.Now(),
		ExpiresAt:            time.Now().Add(time.Duration(s.Config.AuthorizationCodeTTL) * time.Second),
	}
	if err := s.flowStore.SaveAuthorizationState(ctx, authState); err != nil {
		return "", fmt.Errorf("failed to save authorization state: %w", err)
	}

	// Parse scopes to pass to provider
	// If client didn't request scopes, pass empty slice and provider will use its defaults
	requestedScopes := helpers.SplitScopes(authorizationRequest.Scope)

	return s.provider.AuthorizationURL(providerState, providerCodeChallenge, "S256", requestedScopes, authOpts), nil
}

// minClientNonceLength is the lower bound on client-supplied nonce *length*.
// 24 characters is a coarse proxy for entropy; the check does not validate
// base64 or assert any particular charset — the upstream IdP is the authority
// on the accepted nonce shape. Shorter values are replaced server-side.
const minClientNonceLength = 24

// resolveAuthorizationNonce returns the nonce to persist with the
// AuthorizationState and the authOpts forwarded to the upstream IdP. Non-OIDC
// scopes drop the nonce; OIDC scopes reuse a sufficiently long client value
// or generate a server-side replacement.
//
// Caller-visible behaviour: a client-supplied nonce shorter than
// [minClientNonceLength] is silently replaced with a server-generated value.
// RPs that rely on the upstream id_token echoing the client's original nonce
// will see the substituted value on callback, not their own. The substitution
// is logged at WARN level on the [Server.Logger]; there is no /authorize-time
// 400 rejection because the parameter is otherwise spec-conforming.
func (s *Server) resolveAuthorizationNonce(clientID, scope string, authOpts *providers.AuthorizationURLOptions) (nonce string, forwarded *providers.AuthorizationURLOptions) {
	if !helpers.HasScope(scope, "openid") {
		if authOpts != nil && authOpts.Nonce != "" {
			s.Logger.Debug("Dropping client-supplied nonce on non-OIDC flow",
				paramClientID, clientID,
				paramScope, scope)
			amended := *authOpts
			amended.Nonce = ""
			return "", &amended
		}
		return "", authOpts
	}

	if authOpts != nil && authOpts.Nonce != "" {
		if len(authOpts.Nonce) < minClientNonceLength {
			s.Logger.Warn("Client-supplied nonce below minimum length; replacing with server-generated value",
				paramClientID, clientID,
				"client_nonce_length", len(authOpts.Nonce),
				"min_required", minClientNonceLength)
			generated := generateRandomToken()
			amended := *authOpts
			amended.Nonce = generated
			return generated, &amended
		}
		return authOpts.Nonce, authOpts
	}

	generated := generateRandomToken()
	if authOpts == nil {
		return generated, &providers.AuthorizationURLOptions{Nonce: generated}
	}
	amended := *authOpts
	amended.Nonce = generated
	return generated, &amended
}

// HandleProviderCallback handles the callback from the OAuth provider
// Returns: (authorizationCode, clientState, error)
// clientState is the original state parameter from the client for CSRF validation
// VerifyAuthorizationResponseIssuer checks the iss parameter of an
// authorization response the provider sent to the callback against the issuer
// its authorization server identifies itself with (RFC 9207 section 2.4),
// before the response's error or code is used. A provider whose authorization
// server does not identify itself checks nothing.
func (s *Server) VerifyAuthorizationResponseIssuer(response url.Values) error {
	return providers.VerifyAuthorizationResponseIssuer(providers.AuthorizationResponseIssuerOf(s.provider), response)
}

func (s *Server) HandleProviderCallback(ctx context.Context, providerState, code string) (*storage.AuthorizationCode, string, error) {
	result, err := s.completeProviderCallback(ctx, providerState, code, "", false)
	if err != nil {
		return nil, "", err
	}
	return s.IssueAuthorizationCode(ctx, result)
}

// AuthorizationResult holds the validated upstream identity until this user's
// consent permits issuing a downstream authorization code.
type AuthorizationResult struct {
	State      *storage.AuthorizationState
	User       *providers.UserInfo
	Token      *oauth2.Token
	TokenExtra map[string]any
	Subject    string
}

func hashBrowserBinding(binding string) string {
	if binding == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(binding))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// CompleteBrowserAuthorization returns a non-nil result once the callback's
// state is consumed, including on provider failure, so the caller can retire
// the browser binding. Only a nil error permits issuing an authorization code.
func (s *Server) CompleteBrowserAuthorization(ctx context.Context, providerState, code, binding string) (*AuthorizationResult, error) {
	return s.completeProviderCallback(ctx, providerState, code, binding, true)
}

// CancelBrowserAuthorization consumes a browser-bound provider error callback
// without exchanging a code or issuing downstream credentials.
func (s *Server) CancelBrowserAuthorization(ctx context.Context, providerState, binding string) error {
	_, err := s.CancelBrowserAuthorizationState(ctx, providerState, binding)
	return err
}

// CancelBrowserAuthorizationState is [Server.CancelBrowserAuthorization] that
// also returns the consumed flow, so the caller can report the failure to the
// client's redirect URI with the client's state (RFC 6749 §4.1.2.1).
func (s *Server) CancelBrowserAuthorizationState(ctx context.Context, providerState, binding string) (*storage.AuthorizationState, error) {
	return s.consumeProviderCallback(ctx, providerState, binding, true)
}

func (s *Server) consumeProviderCallback(ctx context.Context, providerState, binding string, browser bool) (*storage.AuthorizationState, error) {
	authState, err := s.validateAndRetrieveAuthState(ctx, providerState)
	if err != nil {
		return nil, err
	}
	if browser && !authState.IdentityOnly && (binding == "" || authState.BrowserBinding == "" || subtle.ConstantTimeCompare([]byte(authState.BrowserBinding), []byte(hashBrowserBinding(binding))) != 1) {
		return nil, ErrBrowserBinding
	}
	clientID := authState.ClientID
	if consumer, ok := s.flowStore.(storage.AuthorizationStateConsumer); ok {
		authState, err = consumer.ConsumeAuthorizationState(ctx, providerState)
	} else if browser && !authState.IdentityOnly {
		return nil, fmt.Errorf("flow store does not support atomic browser callbacks")
	} else {
		err = s.flowStore.DeleteAuthorizationState(ctx, providerState)
	}
	if err != nil {
		if storage.IsTransientError(err) {
			return nil, s.storageUnavailable(ctx, "consume authorization state", clientID, "", err)
		}
		return nil, err
	}
	return authState, nil
}

func (s *Server) completeProviderCallback(ctx context.Context, providerState, code, binding string, browser bool) (*AuthorizationResult, error) {
	if err := s.requireAuthorizationServer(); err != nil {
		return nil, err
	}
	authState, err := s.consumeProviderCallback(ctx, providerState, binding, browser)
	if err != nil {
		return nil, err
	}
	result := &AuthorizationResult{State: authState}
	providerToken, err := s.exchangeCodeWithProvider(ctx, code, authState.ProviderCodeVerifier, authState, providerState)
	if err != nil {
		return result, err
	}
	if err := s.validateUpstreamIDTokenNonce(ctx, authState, providerToken); err != nil {
		return result, err
	}
	userInfo, err := s.provider.ValidateToken(ctx, providerToken.AccessToken)
	if err != nil {
		if isTransientProviderError(err) || errors.Is(err, ErrProviderUnavailable) {
			return result, s.providerUnavailable(ctx, "callback userinfo", "", authState.ClientID, err)
		}
		return result, fmt.Errorf("failed to get user info: %w", err)
	}
	if userInfo.ID == "" {
		return result, fmt.Errorf("provider did not supply a subject claim")
	}
	issuer := providers.IssuerOf(s.provider)
	if issuer == "" {
		issuer = s.provider.Name()
	}
	subject := hashBrowserBinding(issuer + "\x00" + userInfo.ID)
	user := *userInfo
	user.Username = cmp.Or(user.Username, user.ID)
	result.User = &user
	result.Token = providerToken
	result.TokenExtra = storage.ExtractTokenExtra(providerToken)
	result.Subject = subject
	return result, nil
}

var ErrBrowserBinding = errors.New("authorization callback does not match this browser")

func (s *Server) IssueAuthorizationCode(ctx context.Context, result *AuthorizationResult) (*storage.AuthorizationCode, string, error) {
	if err := s.requireAuthorizationServer(); err != nil {
		return nil, "", err
	}
	if result == nil || result.State == nil || result.User == nil || result.Token == nil {
		return nil, "", fmt.Errorf("invalid authorization result")
	}
	authState, userInfo := result.State, result.User
	clientState := authState.OriginalClientState
	providerToken := result.Token.WithExtra(result.TokenExtra)

	if authState.IdentityOnly {
		if userInfo.ID == "" {
			return nil, "", fmt.Errorf("provider did not supply a subject claim")
		}
		authCodeObj, err := s.createAndSaveAuthorizationCode(ctx, authState, userInfo, nil)
		if err != nil {
			return nil, "", err
		}
		s.logIdentityCodeEvent(ctx, security.EventIdentityCodeIssued, authCodeObj)
		return authCodeObj, clientState, nil
	}
	client, _, err := s.checkClientRedirectURI(ctx, authState.ClientID, authState.RedirectURI)
	if err != nil {
		return nil, "", err
	}
	if err := s.checkDeclaredGrant(ctx, authState.ClientID, grantTypeAuthorizationCode); err != nil {
		return nil, "", err
	}
	if err := s.validateScopesForAuthFlow(ctx, authState.ClientID, authState.Scope, client.Scopes); err != nil {
		return nil, "", err
	}

	if err := s.saveUserInfoAndToken(ctx, userInfo, providerToken); err != nil {
		return nil, "", fmt.Errorf("failed to persist provider token: %w", err)
	}

	authCodeObj, err := s.createAndSaveAuthorizationCode(ctx, authState, userInfo, providerToken)
	if err != nil {
		return nil, "", err
	}

	s.logAuthorizationCodeIssued(ctx, userInfo.ID, authState.ClientID, authState.Scope)
	return authCodeObj, clientState, nil
}

// validateAndRetrieveAuthState validates the provider state and retrieves the authorization state.
func (s *Server) validateAndRetrieveAuthState(ctx context.Context, providerState string) (*storage.AuthorizationState, error) {
	if err := s.validateProviderStateParameter(providerState); err != nil {
		s.logInvalidProviderCallback(ctx, "invalid_state_format")
		return nil, fmt.Errorf("invalid state parameter: %w", err)
	}

	authState, err := s.flowStore.GetAuthorizationStateByProviderState(ctx, providerState)
	if err != nil {
		if storage.IsTransientError(err) {
			return nil, s.storageUnavailable(ctx, "get authorization state", "", "", err)
		}
		if storage.IsNotFoundError(err) || storage.IsExpiredError(err) {
			s.logInvalidProviderCallback(ctx, "state_not_found")
		}
		return nil, fmt.Errorf("invalid state parameter: %w", err)
	}

	if subtle.ConstantTimeCompare([]byte(authState.ProviderState), []byte(providerState)) != 1 {
		s.logProviderStateMismatch(ctx, authState.ClientID)
		return nil, fmt.Errorf("state parameter mismatch")
	}

	return authState, nil
}

// logInvalidProviderCallback logs an invalid provider callback event.
func (s *Server) logInvalidProviderCallback(ctx context.Context, reason string) {
	if s.Auditor != nil {
		s.Auditor.LogEvent(ctx, security.Event{
			Type:    security.EventInvalidProviderCallback,
			Details: map[string]any{logKeyReason: reason},
		})
	}
}

// logProviderStateMismatch logs a provider state mismatch event.
func (s *Server) logProviderStateMismatch(ctx context.Context, clientID string) {
	if s.Auditor != nil {
		s.Auditor.LogEvent(ctx, security.Event{
			Type:     security.EventProviderStateMismatch,
			ClientID: clientID,
			Details:  map[string]any{logKeySeverity: severityCritical},
		})
	}
}

// validateUpstreamIDTokenNonce requires the upstream id_token's `nonce` claim
// to equal authState.Nonce. No-op when authState has no nonce or
// RequireNonceEcho is false. When a nonce was bound, an absent id_token in
// the provider response is rejected as a downgrade attempt — non-conformant
// IdPs are the use case for DisableNonceEchoRequirement.
//
// The id_token claims are parsed without signature verification: this echo
// check is defence-in-depth against authorization-response forgery, not the
// primary signature gate. Providers implementing [providers.JWKSProvider]
// run the OIDC Verifier on the SSO path; for OAuth-only providers (e.g.
// GitHub) the upstream token is a confidential channel and the nonce echo
// is the only replay defence available at this seam.
func (s *Server) validateUpstreamIDTokenNonce(ctx context.Context, authState *storage.AuthorizationState, providerToken *oauth2.Token) error {
	if authState == nil || authState.Nonce == "" {
		return nil
	}
	if !s.Config.RequireNonceEcho {
		return nil
	}

	idToken := ExtractIDToken(providerToken)
	if idToken == "" {
		s.logProviderNonceMismatch(ctx, authState.ClientID, "id_token_missing")
		return fmt.Errorf("upstream id_token missing: %w", oidc.ErrNonceMismatch)
	}

	claims, parseErr := oidc.ParseUnverifiedClaims(idToken)
	if parseErr != nil {
		s.logProviderNonceMismatch(ctx, authState.ClientID, "id_token_parse_failed")
		return fmt.Errorf("upstream id_token parse failed: %w", parseErr)
	}

	claimNonce, wrongType := extractNonceClaim(claims)
	if wrongType {
		s.logProviderNonceMismatch(ctx, authState.ClientID, "wrong_type")
		return fmt.Errorf("upstream id_token nonce wrong_type: %w", oidc.ErrNonceMismatch)
	}
	if err := oidc.ValidateNonceClaim(claimNonce, authState.Nonce); err != nil {
		reason := nonceMismatchReason(claimNonce)
		s.logProviderNonceMismatch(ctx, authState.ClientID, reason)
		return fmt.Errorf("upstream id_token nonce %s: %w", reason, err)
	}

	return nil
}

// extractNonceClaim returns the `nonce` claim as a string. wrongType is true
// when the claim is present but not a JSON string (e.g. a number or array) —
// distinguishable from an absent claim for audit forensics.
func extractNonceClaim(claims map[string]any) (nonce string, wrongType bool) {
	raw, ok := claims["nonce"]
	if !ok || raw == nil {
		return "", false
	}
	value, isString := raw.(string)
	if !isString {
		return "", true
	}
	return value, false
}

func nonceMismatchReason(claimNonce string) string {
	if claimNonce == "" {
		return "absent"
	}
	return "mismatch"
}

// logProviderNonceMismatch emits the audit event for an upstream id_token
// nonce echo failure. severity=high — replay-attack indicator.
func (s *Server) logProviderNonceMismatch(ctx context.Context, clientID, reason string) {
	if s.Auditor == nil {
		return
	}
	s.Auditor.LogEvent(ctx, security.Event{
		Type:     security.EventProviderNonceMismatch,
		ClientID: clientID,
		Details: map[string]any{
			logKeySeverity: severityHigh,
			logKeyReason:   reason,
		},
	})
}

// exchangeCodeWithProvider exchanges the authorization code with the provider.
func (s *Server) exchangeCodeWithProvider(ctx context.Context, code, providerVerifier string, authState *storage.AuthorizationState, providerState string) (*oauth2.Token, error) {
	providerToken, err := s.provider.ExchangeCode(ctx, code, providerVerifier)
	if err != nil {
		reason := "provider_error"
		var retrieveError *oauth2.RetrieveError
		rejected := errors.Is(err, providers.ErrAuthorizationCodeRejected) || (errors.As(err, &retrieveError) && retrieveError.ErrorCode == "invalid_grant")
		switch {
		case isTransientProviderError(err), errors.Is(err, ErrProviderUnavailable):
			reason = auditReasonProviderUnavailable
		case rejected:
			reason = "authorization_code_rejected"
		}
		if s.Auditor != nil {
			s.Auditor.LogEvent(ctx, security.Event{
				Type: security.EventProviderCodeExchangeFailed,
				Details: map[string]any{
					logKeyProvider:  s.provider.Name(),
					logKeyReason:    reason,
					"pkce_enabled":  providerVerifier != "",
					paramClientID:   authState.ClientID,
					"state_id_hash": helpers.HashForLogging(providerState),
				},
			})
		}
		if reason == auditReasonProviderUnavailable {
			return nil, s.providerUnavailable(ctx, "callback code exchange", "", authState.ClientID, err)
		}
		if rejected {
			return nil, fmt.Errorf("%w: %w", providers.ErrAuthorizationCodeRejected, err)
		}
		return nil, fmt.Errorf("failed to exchange code with provider: %w", err)
	}
	return providerToken, nil
}

// saveUserInfoAndToken persists the provider token + UserInfo keyed by user
// subject ID (required) and email (best-effort). ID-keyed failures are fatal:
// they surface to the OAuth flow rather than producing a successful auth code
// against an empty token store, which would manifest as silently broken SSO.
// Email-keyed failures are audited and logged but do not fail the flow, since
// ID-keyed lookups remain functional.
//
// With a storage.UserProviderTokenStore backend the provider token is stored
// once as the user's shared entry, carrying the provider's real expiry (the
// backend keeps the entry alive while the refresh token can renew it). The
// write merges with the existing entry — a login token without a refresh
// token carries the entry's existing refresh token forward instead of
// clobbering it, or is skipped outright when the per-user refresh lock is
// unavailable (see saveLoginProviderToken). With a legacy backend, per-key
// copies are stored with an extended expiry (ProviderTokenTTL) so SSO token
// forwarding outlives short upstream access-token lifetimes; the original
// RefreshToken is preserved on the copy.
func providerUserInfoToStorage(u *providers.UserInfo) *storage.UserInfo {
	return &storage.UserInfo{
		ID:            u.ID,
		Email:         u.Email,
		EmailVerified: u.EmailVerified,
		Name:          u.Name,
		GivenName:     u.GivenName,
		FamilyName:    u.FamilyName,
		Picture:       u.Picture,
		Locale:        u.Locale,
		Groups:        u.Groups,
	}
}

func (s *Server) saveUserInfoAndToken(ctx context.Context, userInfo *providers.UserInfo, providerToken *oauth2.Token) error {
	if userInfo.ID == "" {
		s.auditProviderTokenStorageFailed(ctx, userInfo, "missing_subject")
		return fmt.Errorf("UserInfo.ID is empty; provider did not supply a subject claim")
	}

	storedInfo := providerUserInfoToStorage(userInfo)

	if err := s.tokenStore.SaveUserInfo(ctx, userInfo.ID, storedInfo); err != nil {
		return s.providerTokenStorageFailure(ctx, userInfo, "save_user_info_by_id", "save user info by id", err)
	}

	if upts, unified := s.userProviderTokenStore(); unified {
		// Unified layout: one shared provider-token entry per user, stored
		// with the provider's REAL expiry — refresh coordination judges
		// freshness on it, so it must not be inflated for storage-TTL
		// purposes (the backend keeps the entry alive via its own TTL).
		// A login that carries a fresh refresh token fully overwrites the
		// entry — that is what lets a single re-login repair all of the
		// user's sessions at once. A login WITHOUT one (client without
		// offline_access, silent re-auth where the provider omits it) merges
		// instead: the existing entry's refresh token is carried forward so
		// an RT-less login never strips the one credential every session's
		// refresh depends on — and is skipped entirely when the per-user
		// refresh lock is unavailable, so it can never resurrect a refresh
		// token an in-flight rotation is about to invalidate. See
		// saveLoginProviderToken.
		if err := s.saveLoginProviderToken(ctx, upts, userInfo.ID, providerToken); err != nil {
			return s.providerTokenStorageFailure(ctx, userInfo, "save_token_by_id", "save shared provider token", err)
		}
	} else if err := s.tokenStore.SaveToken(ctx, userInfo.ID, s.extendTokenExpiryForStorage(providerToken)); err != nil {
		return s.providerTokenStorageFailure(ctx, userInfo, "save_token_by_id", "save provider token by id", err)
	}

	if userInfo.Email == "" {
		return nil
	}
	if err := s.tokenStore.SaveUserInfo(ctx, userInfo.Email, storedInfo); err != nil {
		s.Logger.Warn("Failed to save user info by email", logKeyReason, "save_user_info_by_email")
		s.auditProviderTokenStorageFailed(ctx, userInfo, "save_user_info_by_email")
	}
	// Email-keyed provider-token copies exist only in the legacy layout; the
	// unified layout resolves email → UserInfo → ID → shared entry instead of
	// keeping a second copy that write-backs would miss.
	if _, unified := s.userProviderTokenStore(); !unified {
		if err := s.tokenStore.SaveToken(ctx, userInfo.Email, s.extendTokenExpiryForStorage(providerToken)); err != nil {
			s.Logger.Warn("Failed to save provider token by email", logKeyReason, "save_token_by_email")
			s.auditProviderTokenStorageFailed(ctx, userInfo, "save_token_by_email")
		}
	}
	return nil
}

func (s *Server) providerTokenStorageFailure(ctx context.Context, userInfo *providers.UserInfo, reason, operation string, err error) error {
	s.auditProviderTokenStorageFailed(ctx, userInfo, reason)
	if storage.IsTransientError(err) {
		return s.storageUnavailable(ctx, operation, "", userInfo.ID, err)
	}
	return fmt.Errorf("%s: %w", operation, err)
}

// loginProviderTokenLockWait bounds how long the interactive-login callback
// waits for the per-user provider-refresh lock before giving up on it.
// Deliberately much shorter than providerRefreshWaitTimeout: a user-facing
// login must never fail or hang on lock contention. What happens without the
// lock depends on the login token — see saveLoginProviderToken.
const loginProviderTokenLockWait = 2 * time.Second

// saveLoginProviderToken persists an interactive login's provider token as
// the user's shared entry (storage.UserProviderTokenStore) with the same
// write discipline every other writer of the entry uses:
//
//   - Merge: a login token WITHOUT a refresh token adopts the existing
//     entry's refresh token (preserveRefreshToken semantics) instead of
//     clobbering it — otherwise a single RT-less login (client without
//     offline_access, silent re-auth) would break refresh for every one of
//     the user's sessions, and on Valkey collapse the entry's TTL to the
//     short access-token expiry. A login that carries its own refresh token
//     fully overwrites the entry.
//   - Locking: the read-merge-write runs under the per-user provider-refresh
//     lock (the one the refresh coordinator holds) when the backend provides
//     one, so it cannot interleave with an in-flight rotation. Best-effort
//     only — a login never fails or hangs on lock contention — but the
//     unlocked fallback is asymmetric:
//
// Without the lock, only an RT-carrying login writes (harmless
// last-writer-wins: both its refresh token and any concurrently rotated one
// stay live at the provider). An RT-less login SKIPS the write entirely: an
// unlocked merge could read the entry's pre-rotation refresh token while a
// coordinated refresh is mid-flight at the provider (the winner holds the
// lock for up to providerRefreshWaitTimeout, longer than we wait), then land
// after the winner's write-back and resurrect a refresh token the provider's
// single-use rotation has already invalidated — stranding every session until an
// RT-carrying re-login. Skipping loses nothing essential: the existing entry
// keeps its refresh token, which the next provider refresh exchanges for a
// new access token.
func (s *Server) saveLoginProviderToken(ctx context.Context, upts storage.UserProviderTokenStore, userID string, providerToken *oauth2.Token) error {
	if _, ok := s.tokenStore.(storage.VersionedUserProviderTokenStore); ok {
		return s.updateLoginProviderToken(ctx, upts, userID, providerToken)
	}
	release, locked := s.acquireProviderRefreshLockForLogin(ctx, userID)
	defer release()

	if !locked && (providerToken == nil || providerToken.RefreshToken == "") {
		s.Logger.Info("Skipping shared provider token write: login carries no refresh token and the provider refresh lock is unavailable",
			"user_id_hash", helpers.HashForLogging(userID))
		return nil
	}

	return upts.SaveUserProviderToken(ctx, userID, s.mergedLoginProviderToken(ctx, upts, userID, providerToken))
}

func (s *Server) updateLoginProviderToken(ctx context.Context, store storage.UserProviderTokenStore, userID string, token *oauth2.Token) error {
	coordinator, err := s.providerTokenCoordinator()
	if err != nil {
		return err
	}
	waitCtx, cancel := context.WithTimeout(ctx, loginProviderTokenLockWait)
	defer cancel()
	_, err = coordinator.Update(waitCtx, providerTokenKey{userID: userID},
		func(_ context.Context, current *oauth2.Token, found bool) (*oauth2.Token, error) {
			if token != nil && found && current.RefreshToken != "" {
				return preserveRefreshToken(token, current.RefreshToken), nil
			}
			return token, nil
		})
	if !errors.Is(err, refresh.ErrLockUnavailable) {
		return err
	}
	s.Logger.Warn("Provider refresh lock unavailable during login token save",
		"user_id_hash", helpers.HashForLogging(userID), logKeyReason, "acquire_provider_refresh_lock")
	if token == nil || token.RefreshToken == "" {
		s.Logger.Info("Skipping shared provider token write while refresh lock is unavailable",
			"user_id_hash", helpers.HashForLogging(userID))
		return nil
	}
	return store.SaveUserProviderToken(ctx, userID, token)
}

// mergedLoginProviderToken returns the token to write as the user's shared
// entry for an interactive login. A token carrying its own refresh token is
// returned unchanged (full overwrite — one re-login repairs all sessions);
// an RT-less token adopts the existing entry's refresh token via
// preserveRefreshToken. A missing or expired-beyond-renewal existing entry
// means there is nothing to preserve; any other read failure is logged and
// the login token is saved as-is — a login never fails on the merge read.
func (s *Server) mergedLoginProviderToken(ctx context.Context, upts storage.UserProviderTokenStore, userID string, providerToken *oauth2.Token) *oauth2.Token {
	if providerToken == nil || providerToken.RefreshToken != "" {
		return providerToken
	}

	existing, err := upts.GetUserProviderToken(ctx, userID)
	if err != nil {
		if !storage.IsNotFoundError(err) && !storage.IsExpiredError(err) {
			s.Logger.Warn("Failed to read shared provider token for login merge, saving login token as-is",
				"user_id_hash", helpers.HashForLogging(userID), logKeyReason, "read_provider_token")
		}
		return providerToken
	}
	if existing == nil || existing.RefreshToken == "" {
		return providerToken
	}

	s.Logger.Debug("Login token has no refresh token, carrying the shared entry's refresh token forward",
		"user_id_hash", helpers.HashForLogging(userID))
	return preserveRefreshToken(providerToken, existing.RefreshToken)
}

// acquireProviderRefreshLockForLogin serializes login writes with provider refresh.
// Acquisition is best-effort so contention cannot prevent interactive login.
// The release function is always safe to defer, including without a lock.
func (s *Server) acquireProviderRefreshLockForLogin(ctx context.Context, userID string) (release func(), locked bool) {
	coordinator, err := s.providerTokenCoordinator()
	if err != nil {
		s.Logger.Warn("Provider token coordinator unavailable during login",
			"user_id_hash", helpers.HashForLogging(userID))
		return func() {}, false
	}
	waitCtx, cancel := context.WithTimeout(ctx, loginProviderTokenLockWait)
	defer cancel()
	release, locked, err = coordinator.AcquireLock(waitCtx, providerTokenKey{userID: userID})
	if err != nil {
		s.Logger.Warn("Provider refresh lock unavailable during login token save, proceeding without lock",
			"user_id_hash", helpers.HashForLogging(userID), logKeyReason, "acquire_provider_refresh_lock")
	}
	return release, locked
}

// auditProviderTokenStorageFailed emits the stable audit event and metric for
// each provider-token persistence failure path. The reason enum is the stable
// dimension dashboards split on.
func (s *Server) auditProviderTokenStorageFailed(ctx context.Context, userInfo *providers.UserInfo, reason string) {
	if s.Instrumentation != nil {
		s.Instrumentation.Metrics().RecordProviderTokenStorageFailed(ctx, reason)
	}
	if s.Auditor == nil {
		return
	}
	userID := ""
	if userInfo != nil {
		userID = userInfo.ID
	}
	s.Auditor.LogEvent(ctx, security.Event{
		Type:   security.EventProviderTokenStorageFailed,
		UserID: userID,
		Details: map[string]any{
			logKeyReason:   reason,
			logKeySeverity: severityHigh,
		},
	})
}

// extendTokenExpiryForStorage creates a copy of the token with an extended expiry
// based on ProviderTokenTTL configuration. This ensures provider tokens remain
// available for SSO token forwarding regardless of the original access token's lifetime.
//
// The function preserves all original token data (access_token, refresh_token, id_token in Extra)
// but extends the Expiry field to ensure the storage backend (Valkey) keeps the token
// for the configured ProviderTokenTTL duration.
//
// Rationale:
//   - Provider access tokens may have short lifetimes (5-15 minutes)
//   - SSO token forwarding needs the id_token for longer (user session duration)
//   - If refresh_token is present, the token can be refreshed when access_token expires
//   - Storage TTL should be independent of access_token expiry
func (s *Server) extendTokenExpiryForStorage(token *oauth2.Token) *oauth2.Token {
	if token == nil {
		return nil
	}

	// Calculate the extended expiry based on ProviderTokenTTL
	extendedExpiry := time.Now().Add(time.Duration(s.Config.ProviderTokenTTL) * time.Second)

	// If the token already has a longer expiry, keep it
	if !token.Expiry.IsZero() && token.Expiry.After(extendedExpiry) {
		return token
	}

	// Create a new token with extended expiry, preserving all other fields
	// Note: We can't modify the original token as it may be used elsewhere
	extendedToken := &oauth2.Token{
		AccessToken:  token.AccessToken,
		TokenType:    token.TokenType,
		RefreshToken: token.RefreshToken,
		Expiry:       extendedExpiry,
	}

	// Preserve Extra fields (id_token, scope, expires_in, etc.) using the shared helper
	// This ensures all KnownExtraFields are preserved, not just id_token
	if extra := storage.ExtractTokenExtra(token); extra != nil {
		extendedToken = extendedToken.WithExtra(extra)
	}

	s.Logger.Debug("Extended provider token expiry for storage",
		"original_expiry", token.Expiry,
		"extended_expiry", extendedExpiry,
		"has_refresh_token", token.RefreshToken != "",
		"provider_token_ttl_seconds", s.Config.ProviderTokenTTL)

	return extendedToken
}

// createAndSaveAuthorizationCode creates and saves an authorization code.
func (s *Server) createAndSaveAuthorizationCode(ctx context.Context, authState *storage.AuthorizationState, userInfo *providers.UserInfo, providerToken *oauth2.Token) (*storage.AuthorizationCode, error) {
	ttl := time.Duration(s.Config.AuthorizationCodeTTL) * time.Second
	if authState.IdentityOnly {
		ttl = min(ttl, identityCodeTTL)
	}
	now := time.Now()
	authCodeObj := &storage.AuthorizationCode{
		Code:                generateRandomToken(),
		ClientID:            authState.ClientID,
		RedirectURI:         authState.RedirectURI,
		Scope:               authState.Scope,
		Resource:            authState.Resource,
		Audience:            authState.Resource,
		CodeChallenge:       authState.CodeChallenge,
		CodeChallengeMethod: authState.CodeChallengeMethod,
		UserID:              userInfo.ID,
		ProviderToken:       providerToken,
		IdentityOnly:        authState.IdentityOnly,
		CreatedAt:           now,
		ExpiresAt:           now.Add(ttl),
		Used:                false,
	}

	if err := s.flowStore.SaveAuthorizationCode(ctx, authCodeObj); err != nil {
		if storage.IsTransientError(err) {
			return nil, s.storageUnavailable(ctx, "save authorization code", authState.ClientID, userInfo.ID, err)
		}
		return nil, fmt.Errorf("failed to save authorization code: %w", err)
	}
	return authCodeObj, nil
}

// logAuthorizationCodeIssued logs an authorization code issued event.
func (s *Server) logAuthorizationCodeIssued(ctx context.Context, userID, clientID, scope string) {
	if s.Auditor != nil {
		s.Auditor.LogEvent(ctx, security.Event{
			Type:     security.EventAuthorizationCodeIssued,
			UserID:   userID,
			ClientID: clientID,
			Details: map[string]any{
				paramScope:              scope,
				"client_state_returned": true,
			},
		})
	}
}

// ExchangeAuthorizationCode exchanges an authorization code for tokens.
// dpopJKT is the JWK thumbprint from the DPoP proof header; empty string for
// bearer-only clients. resource is optional per RFC 8707.
func (s *Server) ExchangeAuthorizationCode(ctx context.Context, code, clientID, redirectURI, resource, codeVerifier, dpopJKT string) (*oauth2.Token, string, error) {
	if err := s.requireAuthorizationServer(); err != nil {
		return nil, "", err
	}
	if err := s.checkDeclaredGrant(ctx, clientID, grantTypeAuthorizationCode); err != nil {
		return nil, "", err
	}
	ctx, span := s.startExchangeSpan(ctx, clientID)
	if span != nil {
		defer span.End()
	}

	authCode, err := s.validateAuthorizationCode(ctx, code, clientID, redirectURI, resource, codeVerifier, span)
	if err != nil {
		return nil, "", err
	}

	// Pre-generate familyID so metadata can reference it before the family is persisted
	var familyID string
	if _, ok := s.tokenStore.(storage.RefreshTokenFamilyStore); ok {
		familyID = codeFamilyID(code)
	}

	tokenResponse, err := s.generateAndStoreTokens(ctx, authCode, clientID, familyID, dpopJKT)
	if err != nil {
		return nil, "", err
	}

	if err := s.trackRefreshTokenFamily(ctx, tokenResponse.RefreshToken, authCode.UserID, clientID, familyID); err != nil {
		s.discardTokenPair(ctx, tokenResponse.AccessToken, tokenResponse.RefreshToken)
		return nil, "", err
	}
	if err := s.claimAuthorizationCode(ctx, code, clientID, span); err != nil {
		s.discardTokenPair(ctx, tokenResponse.AccessToken, tokenResponse.RefreshToken)
		return nil, "", err
	}

	if err := s.refuseIfCodeReused(ctx, authCode, clientID, code); err != nil {
		s.discardTokenPair(ctx, tokenResponse.AccessToken, tokenResponse.RefreshToken)
		return nil, "", err
	}
	s.registerTokenPair(tokenResponse.AccessToken, tokenResponse.RefreshToken)

	if s.sessionCreationHandler != nil && familyID != "" {
		s.sessionCreationHandler(ctx, authCode.UserID, familyID, tokenResponse)
	}

	if s.Auditor != nil {
		s.Auditor.LogTokenIssued(ctx, authCode.UserID, clientID, "", authCode.Scope)
	}

	s.recordExchangeSuccess(span, authCode)
	return tokenResponse, authCode.Scope, nil
}

// startExchangeSpan creates a tracing span for the exchange operation.
func (s *Server) startExchangeSpan(ctx context.Context, clientID string) (context.Context, trace.Span) {
	if s.tracer == nil {
		return ctx, nil
	}
	ctx, span := s.tracer.Start(ctx, "oauth.server.exchange_authorization_code")
	span.SetAttributes(attribute.String(instrumentation.AttrClientID, clientID))
	return ctx, span
}

// validateAuthorizationCode reads and validates a code without consuming a
// valid grant. Invalid parameter attempts consume the code to prevent guessing.
func (s *Server) validateAuthorizationCode(ctx context.Context, code, clientID, redirectURI, resource, codeVerifier string, span trace.Span) (*storage.AuthorizationCode, error) {
	client, clientErr := s.GetClient(ctx, clientID)
	if errors.Is(clientErr, ErrStorageUnavailable) {
		return nil, clientErr
	}

	authCode, err := s.authorizationCodeForExchange(ctx, code, clientID, span)
	if err != nil {
		return nil, err
	}
	valid := false
	defer func() {
		if !valid {
			_ = s.claimAuthorizationCode(ctx, code, clientID, span)
		}
	}()
	if err := s.validateCodeParameters(ctx, authCode, clientID, redirectURI, code); err != nil {
		return nil, err
	}
	if err := s.validateResourceConsistency(ctx, resource, authCode, clientID, code); err != nil {
		return nil, err
	}
	if clientErr != nil {
		return nil, s.logAuthCodeValidationFailure(ctx, "client_not_found", clientID, "", helpers.SafeTruncate(code, 8))
	}
	if err := s.validateScopesAndPKCE(ctx, authCode, client, clientID, code, codeVerifier, span); err != nil {
		return nil, err
	}
	valid = true
	return authCode, nil
}

func (s *Server) authorizationCodeForExchange(ctx context.Context, code, clientID string, span trace.Span) (*storage.AuthorizationCode, error) {
	authCode, err := s.flowStore.GetAuthorizationCode(ctx, code)
	// An identity code is issued to no client and grants nothing: it is
	// refused used or not, and its reuse has no tokens to revoke.
	if authCode != nil && authCode.IdentityOnly {
		_, _ = s.flowStore.AtomicCheckAndMarkAuthCodeUsed(ctx, code)
		return nil, s.logAuthCodeValidationFailure(ctx, "identity_code_not_exchangeable", clientID, "", helpers.SafeTruncate(code, 8))
	}
	if err != nil {
		// A store that cannot decode the used code returns none; that is
		// refused below as an invalid code.
		if storage.IsCodeReuseError(err) && authCode != nil {
			return nil, s.handleCodeReuseDetection(ctx, authCode, clientID, code, span)
		}
		if storage.IsTransientError(err) {
			return nil, s.storageUnavailable(ctx, "check authorization code", clientID, "", err)
		}
		return nil, s.logAuthCodeValidationFailure(ctx, "invalid_authorization_code: "+err.Error(), clientID, "", helpers.SafeTruncate(code, 8))
	}
	if authCode.Used {
		if err := s.claimAuthorizationCode(ctx, code, clientID, span); err != nil {
			return nil, err
		}
		return nil, errInvalidGrant
	}
	return authCode, nil
}

// claimAuthorizationCode is the atomic gate after all required token writes.
func (s *Server) claimAuthorizationCode(ctx context.Context, code, clientID string, span trace.Span) error {
	authCode, err := s.flowStore.AtomicCheckAndMarkAuthCodeUsed(ctx, code)
	if err == nil {
		return nil
	}
	if storage.IsCodeReuseError(err) && authCode != nil {
		return s.handleCodeReuseDetection(ctx, authCode, clientID, code, span)
	}
	if storage.IsTransientError(err) {
		return s.storageUnavailable(ctx, "consume authorization code", clientID, "", err)
	}
	return errInvalidGrant
}

// validateCodeParameters validates basic authorization code parameters.
func (s *Server) validateCodeParameters(ctx context.Context, authCode *storage.AuthorizationCode, clientID, redirectURI, code string) error {
	if authCode.ClientID != clientID {
		return s.logAuthCodeValidationFailure(ctx, "client_id_mismatch", clientID, "", helpers.SafeTruncate(code, 8))
	}
	if authCode.RedirectURI != redirectURI {
		return s.logAuthCodeValidationFailure(ctx, "redirect_uri_mismatch", clientID, "", helpers.SafeTruncate(code, 8))
	}
	return nil
}

// validateScopesAndPKCE validates scopes against client and PKCE.
func (s *Server) validateScopesAndPKCE(ctx context.Context, authCode *storage.AuthorizationCode, client *storage.Client, clientID, code, codeVerifier string, span trace.Span) error {
	if err := s.validateClientScopes(authCode.Scope, client.Scopes); err != nil {
		s.logScopeValidationFailure(ctx, authCode, clientID, code, err)
		return errInvalidGrant
	}

	if err := s.validatePublicClientPKCE(ctx, client, authCode, code); err != nil {
		return err
	}

	return s.validatePKCEWithAudit(ctx, authCode, clientID, codeVerifier, span)
}

// logScopeValidationFailure logs a scope validation failure event.
func (s *Server) logScopeValidationFailure(ctx context.Context, authCode *storage.AuthorizationCode, clientID, code string, err error) {
	s.Logger.Debug("Client scope validation failed during token exchange",
		logKeyReason, err.Error(), paramClientID, clientID, "user_id", authCode.UserID,
		"requested_scope", authCode.Scope, "code_prefix", helpers.SafeTruncate(code, 8))

	if s.Auditor != nil {
		s.Auditor.LogEvent(ctx, security.Event{
			Type: security.EventScopeEscalationAttempt, UserID: authCode.UserID, ClientID: clientID,
			Details: map[string]any{logKeySeverity: severityHigh, "requested_scope": authCode.Scope},
		})
		s.Auditor.LogAuthFailure(ctx, authCode.UserID, clientID, "", fmt.Sprintf("scope_validation_failed: %v", err))
	}
}

// generateAndStoreTokens generates and stores access and refresh tokens.
func (s *Server) generateAndStoreTokens(ctx context.Context, authCode *storage.AuthorizationCode, clientID, familyID, dpopJKT string) (*oauth2.Token, error) {
	now := time.Now()
	var providerExpiry time.Time
	if authCode.ProviderToken != nil {
		providerExpiry = authCode.ProviderToken.Expiry
	}
	expiry := s.capTokenExpiry(now, providerExpiry)
	refreshExpiry := s.refreshTokenExpiry(now)

	tokenScopes := helpers.SplitScopes(authCode.Scope)
	accessToken, err := s.issueAccessToken(ctx, accessTokenIssueParams{
		UserID:    authCode.UserID,
		ClientID:  clientID,
		Audience:  authCode.Audience,
		Scopes:    tokenScopes,
		ExpiresAt: expiry,
		FamilyID:  familyID,
		JKT:       dpopJKT,
	})
	if err != nil {
		return nil, fmt.Errorf("issue access token: %w", err)
	}
	refreshToken := generateRandomToken()
	persisted := false
	defer func() {
		if !persisted {
			s.discardTokenPair(ctx, accessToken, refreshToken)
		}
	}()

	tokenResponse := &oauth2.Token{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		Expiry:       expiry,
		TokenType:    tokenTypeForKeyBinding(dpopJKT),
	}

	// Forward the upstream provider's id_token to the client. The upstream
	// token's aud is this server's upstream client, not the MCP client;
	// OmitIDTokenInTokenResponse keeps it server-side.
	idToken := ExtractIDToken(authCode.ProviderToken)
	if idToken != "" && !s.Config.OmitIDTokenInTokenResponse {
		tokenResponse = tokenResponse.WithExtra(map[string]any{
			"id_token": idToken,
		})
	}

	// Store token mappings. Unified layout: the issued tokens hold
	// references to the user's shared provider-token entry (written at
	// provider-callback time) rather than private copies of it — the code's
	// captured ProviderToken is NOT written back, since a concurrent session
	// may have rotated the shared entry after this code was issued and a
	// write-back would clobber the fresh credential with a stale one.
	if err := s.storeRefreshedProviderToken(ctx, authCode.UserID, accessToken, refreshToken, authCode.ProviderToken, refreshExpiry); err != nil {
		return nil, err
	}

	baseMetadata := storage.TokenMetadata{
		UserID:    authCode.UserID,
		ClientID:  clientID,
		IssuedAt:  now,
		ExpiresAt: expiry,
		Audience:  authCode.Audience,
		FamilyID:  familyID,
		Scopes:    tokenScopes,
		JKT:       dpopJKT,
	}
	if err := s.saveTokenPairMetadata(ctx, accessToken, refreshToken, baseMetadata, baseMetadata.Scopes, refreshExpiry); err != nil {
		return nil, err
	}
	if idToken != "" {
		s.saveIDTokenMetadata(ctx, idToken, baseMetadata)
	}

	persisted = true
	return tokenResponse, nil
}

// accessTokenIssueParams bundles the inputs to Server.issueAccessToken so
// the call sites read clearly and so adding a new claim later is a one-place
// change. All fields except UserID, ClientID, and ExpiresAt are optional —
// the issuer drops empty values rather than emitting empty claims.
type accessTokenIssueParams struct {
	UserID    string
	ClientID  string
	Audience  string
	Scopes    []string
	ExpiresAt time.Time
	FamilyID  string
	JKT       string
}

// issueAccessToken builds AccessTokenClaims from the issuance context and
// delegates to the configured AccessTokenIssuer. Email/groups are looked up
// from the TokenStore in JWT mode only — opaque issuance ignores them so
// the lookup is skipped to avoid an unnecessary storage round-trip.
func (s *Server) issueAccessToken(ctx context.Context, p accessTokenIssueParams) (string, error) {
	// RFC 9068 §2.2 requires the aud claim in JWT access tokens. Clients
	// that omit the RFC 8707 resource parameter (e.g. generic OAuth
	// libraries that predate resource indicators) would otherwise receive
	// a token without audience binding, which downstream JWT validators
	// (such as gateways in front of the resource server) rightly reject.
	// Default to this server's own resource identifier — the only audience
	// such a token could legitimately be used for. This also applies on
	// refresh grants, so grants created before this default self-heal.
	audience := p.Audience
	if audience == "" {
		audience = s.Config.GetResourceIdentifier()
	}
	claims := AccessTokenClaims{
		Subject:   p.UserID,
		ClientID:  p.ClientID,
		Audience:  audience,
		Scopes:    p.Scopes,
		IssuedAt:  time.Now().UTC(),
		ExpiresAt: p.ExpiresAt,
		FamilyID:  p.FamilyID,
		JKT:       p.JKT,
	}
	if s.Config.IsJWTAccessTokenFormat() {
		s.fillUserInfoClaims(ctx, p.UserID, &claims)
	}
	return s.accessTokenIssuer.Issue(ctx, claims)
}

// fillUserInfoClaims is a best-effort lookup of UserInfo from the token
// store to populate email and groups for JWT claims. A missing or errored
// UserInfo only causes the optional claims to be omitted; access-token
// issuance still succeeds.
func (s *Server) fillUserInfoClaims(ctx context.Context, userID string, c *AccessTokenClaims) {
	info, err := s.tokenStore.GetUserInfo(ctx, userID)
	if err != nil {
		s.Logger.Debug("UserInfo lookup failed during JWT access token issuance — email/groups claims omitted",
			logKeyError, err,
			"user_id", userID)
		return
	}
	if info == nil {
		return
	}
	c.Email = info.Email
	c.EmailVerified = info.EmailVerified
	c.Name = info.Name
	c.Groups = info.Groups
}

// trackRefreshTokenFamily tracks the refresh token with family support if available.
// If familyID is provided it is used; otherwise a new one is generated.
func (s *Server) trackRefreshTokenFamily(ctx context.Context, refreshToken, userID, clientID, familyID string) error {
	refreshTokenExpiry := s.refreshTokenExpiry(time.Now())

	if familyStore, ok := s.tokenStore.(storage.RefreshTokenFamilyStore); ok {
		if familyID == "" {
			familyID = generateRandomToken()
		}
		if err := familyStore.SaveRefreshTokenWithFamily(ctx, refreshToken, userID, clientID, familyID, 0, refreshTokenExpiry); err != nil {
			if errors.Is(err, storage.ErrRefreshTokenFamilyRevoked) {
				return errInvalidGrant
			}
			return s.storageUnavailable(ctx, "save refresh token family", clientID, userID, err)
		} else {
			s.Logger.Debug("Created new refresh token family", "user_id", userID, logKeyFamilyID, helpers.SafeTruncate(familyID, 8))
		}
		return nil
	}

	if err := s.tokenStore.SaveRefreshToken(ctx, refreshToken, userID, refreshTokenExpiry); err != nil {
		return s.storageUnavailable(ctx, "save refresh token", clientID, userID, err)
	}
	return nil
}

// recordExchangeSuccess records success in the tracing span.
func (s *Server) recordExchangeSuccess(span trace.Span, authCode *storage.AuthorizationCode) {
	if span != nil {
		span.SetAttributes(
			attribute.String("oauth.user_id", authCode.UserID),
			attribute.String("oauth.scope", authCode.Scope),
		)
		span.SetStatus(codes.Ok, "code exchanged successfully")
	}
}

// logAuthorizationFlowStarted logs the authorization flow start event with all relevant details.
// This helper reduces cyclomatic complexity in StartAuthorizationFlow.
func (s *Server) logAuthorizationFlowStarted(ctx context.Context, clientID, redirectURI, scope, codeChallengeMethod, resource string, authOpts *providers.AuthorizationURLOptions) {
	if s.Auditor == nil {
		return
	}

	details := map[string]any{
		"redirect_uri":          redirectURI,
		paramScope:              scope,
		"code_challenge_method": codeChallengeMethod,
	}

	// RFC 8707: Include resource parameter in audit log if provided
	if resource != "" {
		details["resource"] = resource
	}

	// OIDC: Include forwarded parameters in audit log for security visibility
	if authOpts != nil {
		if authOpts.Prompt != "" {
			details["prompt"] = authOpts.Prompt
		}
		if authOpts.LoginHint != "" {
			// Mask email for privacy in audit logs
			details["login_hint_provided"] = true
		}
		if authOpts.IDTokenHint != "" {
			// Don't log the actual token, just that it was provided
			details["id_token_hint_provided"] = true
		}
		if authOpts.Nonce != "" {
			// presence only — value is sensitive
			details["nonce_bound"] = true
		}
	}

	s.Auditor.LogEvent(ctx, security.Event{
		Type:     security.EventAuthorizationFlowStarted,
		ClientID: clientID,
		Details:  details,
	})
}
