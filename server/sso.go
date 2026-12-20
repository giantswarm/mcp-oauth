package server

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
)

// SSO Token Forwarding
//
// This file contains the logic for SSO (Single Sign-On) token forwarding, where
// ID tokens from trusted upstream MCP servers are validated via JWKS signature
// verification instead of calling the userinfo endpoint.
//
// Flow:
// 1. When TrustedAudiences is configured and token looks like a JWT
// 2. Parse claims without verification to check audience
// 3. If audience matches, validate JWT signature using provider's JWKS
// 4. Extract user info from validated claims
// 5. Return the verified identity or a validation error

// validateAndParseForwardedIDToken verifies a JWT ID token whose audience
// matches Config.TrustedAudiences and returns its claims.
//
// Validation steps:
// 1. Parse the JWT claims without verification to check audience
// 2. Check if any audience matches TrustedAudiences
// 3. If matched, validate the JWT signature using the provider's JWKS
// 4. Return the verified claims
//
// Returns (nil, "", nil) if the token doesn't match any trusted audience.
// Returns (nil, "", error) if the token matches but validation fails.
// Returns (claims, matchedAudience, nil) if validation succeeds.
func (s *Server) validateAndParseForwardedIDToken(ctx context.Context, tokenString string) (*oidc.IDTokenClaims, string, error) {
	claims, err := oidc.ParseUnverifiedClaims(tokenString)
	if err != nil {
		// Wrap with errForwardedTokenParseFailed so AcceptForwardedIDToken's
		// classifier can distinguish parse errors from later validation
		// failures via errors.Is, without a second parse pass.
		return nil, "", fmt.Errorf("%w: %w", errForwardedTokenParseFailed, err)
	}

	tokenAudiences := oidc.GetAudienceFromClaims(claims)
	matchedAudience := s.findMatchingTrustedAudience(tokenAudiences)
	if matchedAudience == "" {
		return nil, "", nil
	}

	s.Logger.Debug("JWT audience matches TrustedAudiences, validating via JWKS",
		"matched_audience", matchedAudience,
		"token_hash", helpers.HashForLogging(tokenString))

	jwksProvider, ok := s.provider.(providers.JWKSProvider)
	if !ok {
		return nil, "", fmt.Errorf("%w: provider %s does not support JWKS validation", errForwardedTokenNoJWKS, s.provider.Name())
	}

	jwksURI, err := jwksProvider.JWKSURI(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("%w: failed to get JWKS URI: %w", errForwardedTokenNoJWKS, err)
	}

	expectedIssuer := jwksProvider.IssuerURL()
	if expectedIssuer != "" {
		s.Logger.Debug("Validating JWT issuer against provider",
			"expected_issuer", expectedIssuer,
			"token_hash", helpers.HashForLogging(tokenString))
	}

	idTokenClaims, err := oidc.ValidateIDToken(
		ctx,
		tokenString,
		s.getJWKSClient(),
		jwksURI,
		expectedIssuer,
		s.Config.TrustedAudiences,
	)
	if err != nil {
		return nil, "", fmt.Errorf("ID token validation failed: %w", err)
	}

	if idTokenClaims == nil {
		return nil, "", fmt.Errorf("ID token validation returned nil claims")
	}

	// Actor policy applies only to the current actor; history is depth-bounded.
	var actorPolicy *ActorPolicy
	if s.trustedIssuerValidator != nil {
		actorPolicy = s.trustedIssuerValidator.actorPolicy(idTokenClaims.Issuer)
	}
	if err := checkActor(actorPolicy, idTokenClaims.Act); err != nil {
		return nil, "", err
	}

	return idTokenClaims, matchedAudience, nil
}

// validateForwardedIDTokenBearer accepts an upstream ID token as a
// ValidateToken bearer. Returns (nil, nil) when the token does not parse,
// names no TrustedAudiences entry, or carries act or cnf, so the caller falls
// through: a delegated token is left to the trusted issuer's actor policy,
// and a sender-constrained one to the branches whose DPoP binding the handler
// middleware enforces.
func (s *Server) validateForwardedIDTokenBearer(ctx context.Context, bearer string) (*providers.UserInfo, error) {
	rawClaims, err := oidc.ParseUnverifiedClaims(bearer)
	if err != nil {
		return nil, nil
	}
	if _, delegated := rawClaims["act"]; delegated {
		return nil, nil
	}
	if _, bound := rawClaims["cnf"]; bound {
		return nil, nil
	}

	providerName := s.provider.Name()
	expectedIssuer := providers.IssuerOf(s.provider)
	claims, matchedAudience, err := s.validateAndParseForwardedIDToken(ctx, bearer)
	switch {
	case err == nil && claims == nil, errors.Is(err, errForwardedTokenParseFailed):
		return nil, nil
	case err != nil && isTransientProviderError(err):
		return nil, s.providerUnavailable(ctx, "forwarded ID token validation", "", "", err)
	case err != nil:
		s.Auditor.LogAuthFailure(ctx, "", "", "", auditReasonForwardedIDTokenInvalid)
		s.Logger.Warn("Forwarded ID token refused", logKeyError, helpers.SafeTruncate(err.Error(), maxLoggedErrorBytes))
		s.recordForwardedIDTokenAccepted(ctx, providerName, expectedIssuer, "", classifyForwardedTokenError(err))
		return nil, fmt.Errorf("forwarded ID token refused: %w", err)
	}

	userInfo := s.idTokenClaimsToUserInfo(claims)
	s.logForwardedIDTokenAccepted(ctx, bearer, s.deriveForwardedSessionID(bearer), matchedAudience, expectedIssuer, userInfo)
	s.recordForwardedIDTokenAccepted(ctx, providerName, claims.Issuer, matchedAudience, instrumentation.ForwardedIDTokenResultOK)
	return userInfo, nil
}

const auditReasonForwardedIDTokenInvalid = "forwarded_id_token_invalid"

// findMatchingTrustedAudience checks if any of the token's audiences match our trusted audiences.
// Uses the shared helpers.FindMatchingAudience for consistent URL normalization
// and constant-time comparison across the codebase.
// Returns the matched audience or empty string if no match.
func (s *Server) findMatchingTrustedAudience(tokenAudiences []string) string {
	return helpers.FindMatchingAudience(tokenAudiences, s.Config.TrustedAudiences)
}

// getJWKSClient returns or creates a JWKS client for JWT validation.
// Thread-safe: uses sync.Once to ensure initialization happens only once.
//
// The configured provider's issuer host and the hosts in
// AllowPrivateIPJWKSHosts may resolve to RFC 1918, RFC 4193 and RFC 6598 addresses;
// every other host keeps the SSRF guard. The deprecated AllowPrivateIPJWKS
// lifts it for every host.
func (s *Server) getJWKSClient() *oidc.JWKSClient {
	s.jwksClientOnce.Do(func() {
		// The private-IP settings select the dial posture; JWKSRootCAs pins the
		// trust anchor and applies on either one (nil = system pool). An
		// internal-CA Dex is trusted without relaxing the SSRF guard.
		s.jwksClient = oidc.NewJWKSClientWithOptions(oidc.JWKSClientOptions{
			Logger:              s.Logger,
			AllowPrivateIP:      s.Config.AllowPrivateIPJWKS,
			AllowPrivateIPHosts: providerJWKSPrivateIPHosts(s.provider, s.Config.AllowPrivateIPJWKSHosts),
			RootCAs:             s.Config.JWKSRootCAs,
		})
	})
	return s.jwksClient
}

// providerJWKSPrivateIPHosts returns listed plus the host of the provider's
// issuer URL. The server already calls that host for discovery and tokens, so
// a JWKS URL on it may resolve privately too. A jwks_uri on any other host
// needs its own entry in listed: the discovery document does not choose
// which hosts are trusted.
func providerJWKSPrivateIPHosts(provider providers.Provider, listed []string) []string {
	issuer, err := url.Parse(providers.IssuerOf(provider))
	if err != nil || issuer.Hostname() == "" {
		return listed
	}
	return append(slices.Clone(listed), issuer.Hostname())
}

// trustedIssuerUserInfo converts an identity a trusted issuer vouched for to
// UserInfo. Its Username is the identity's subject, which the entry's
// SubjectClaim maps; its ID stays the token's sub.
func (s *Server) trustedIssuerUserInfo(identity *SubjectIdentity) *providers.UserInfo {
	userInfo := s.idTokenClaimsToUserInfo(identity.Claims)
	userInfo.Username = identity.Subject
	userInfo.ClientID = trustedIssuerClientID(identity.Claims, s.IsOpenIDProviderIssuer(identity.Issuer))
	userInfo.Issuer = identity.Issuer
	userInfo.TokenSource = providers.TokenSourceTrustedIssuer
	return userInfo
}

// trustedIssuerClientID is the client a trusted issuer's token was issued
// to: its client_id (RFC 9068 section 2.2), else its azp (OIDC Core section
// 2), else, for an ID token of the OpenID Provider (idToken), its sole
// audience, which OIDC Core section 2 makes the Relying Party's client ID.
// Any other token's audience names a resource, not a client.
func trustedIssuerClientID(claims *oidc.IDTokenClaims, idToken bool) string {
	switch {
	case claims.ClientID != "":
		return claims.ClientID
	case claims.AuthorizedParty != "":
		return claims.AuthorizedParty
	case idToken && len(claims.Audience) == 1:
		return claims.Audience[0]
	}
	return ""
}

// idTokenClaimsToUserInfo converts validated ID token claims to UserInfo.
// Sets TokenSource to TokenSourceSSO since this is called for SSO-forwarded tokens.
// ActorIssuer, ActorSubject and ActorChain are populated from claims.Act when
// the token carries an RFC 8693 §4.1 act claim.
func (s *Server) idTokenClaimsToUserInfo(claims *oidc.IDTokenClaims) *providers.UserInfo {
	clientID := claims.AuthorizedParty
	if clientID == "" && len(claims.Audience) == 1 {
		clientID = claims.Audience[0]
	}
	info := &providers.UserInfo{
		ClientID:      clientID,
		ID:            claims.Subject,
		Username:      claims.Subject,
		Issuer:        claims.Issuer,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Name:          claims.Name,
		GivenName:     claims.GivenName,
		FamilyName:    claims.FamilyName,
		Picture:       claims.Picture,
		Locale:        claims.Locale,
		Groups:        claims.Groups,
		Scopes:        claims.Scope,
		TokenSource:   providers.TokenSourceSSO,
	}
	if claims.Act != nil {
		info.ActorIssuer = claims.Act.Issuer
		info.ActorSubject = claims.Act.Subject
		info.ActorChain = claims.Act.Chain()
	}
	return info
}

// logForwardedIDTokenAccepted logs a security event when a forwarded ID token is accepted.
func (s *Server) logForwardedIDTokenAccepted(ctx context.Context, tokenString, sessionID, matchedAudience, validatedIssuer string, userInfo *providers.UserInfo) {
	s.Logger.Debug("Forwarded ID token accepted via TrustedAudiences (SSO)",
		"user_id_hash", helpers.HashForLogging(userInfo.ID),
		"email_hash", helpers.HashForLogging(userInfo.Email),
		"matched_audience", matchedAudience,
		"issuer_validated", validatedIssuer != "",
		"token_hash", helpers.HashForLogging(tokenString))

	details := map[string]any{
		"matched_audience":     matchedAudience,
		"email_hash":           helpers.HashForLogging(userInfo.Email),
		logKeyValidationMethod: "jwks",
		"sso_token_forwarded":  true,
		"issuer_validated":     validatedIssuer != "",
		logKeySessionID:        sessionID,
	}
	if validatedIssuer != "" {
		details["validated_issuer"] = validatedIssuer
	}
	s.Auditor.LogEvent(ctx, security.Event{
		Type:    security.EventForwardedIDTokenAccepted,
		UserID:  userInfo.ID,
		Details: details,
	})
}
