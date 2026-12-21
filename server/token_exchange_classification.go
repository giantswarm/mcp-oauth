package server

import (
	"context"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

func (s *Server) classifyExchangeSubject(ctx context.Context, token string, identity *SubjectIdentity) *providers.UserInfo {
	if identity.bearerUserInfo != nil {
		return identity.bearerUserInfo
	}
	if identity.oidcValidator == nil || identity.oidcValidator != s.trustedIssuerValidator || identity.Claims == nil {
		return nil
	}
	if !s.Config.RequireResourceAccessTokens && len(s.Config.TrustedAudiences) > 0 {
		if userInfo, matched := s.classifyForwardedExchangeSubject(ctx, token, identity); matched {
			return userInfo
		}
	}
	return s.classifyTrustedIssuerExchangeSubject(ctx, token, identity)
}

func (s *Server) classifyForwardedExchangeSubject(ctx context.Context, token string, identity *SubjectIdentity) (*providers.UserInfo, bool) {
	rawClaims, err := oidc.ParseUnverifiedClaims(token)
	if err != nil {
		return nil, false
	}
	_, delegated := rawClaims["act"]
	_, bound := rawClaims["cnf"]
	claims := identity.Claims
	audience := s.findMatchingTrustedAudience(claims.Audience)
	if delegated || bound || audience == "" {
		return nil, false
	}
	provider, ok := s.provider.(providers.JWKSProvider)
	if !ok || provider.IssuerURL() != claims.Issuer {
		return nil, true
	}
	jwksURI, err := provider.JWKSURI(ctx)
	entry, exists := identity.oidcValidator.entry(claims.Issuer)
	// Reusing a signature requires the same issuer and key source on both paths.
	if err != nil || !exists || jwksURI != entry.JwksURL {
		return nil, true
	}
	userInfo := s.idTokenClaimsToUserInfo(claims)
	s.logForwardedIDTokenAccepted(ctx, token, s.deriveForwardedSessionID(token), audience, claims.Issuer, userInfo)
	s.recordForwardedIDTokenAccepted(ctx, s.provider.Name(), claims.Issuer, audience, instrumentation.ForwardedIDTokenResultOK)
	return userInfo, true
}

func (s *Server) classifyTrustedIssuerExchangeSubject(ctx context.Context, token string, identity *SubjectIdentity) *providers.UserInfo {
	claims := identity.Claims
	entry, ok := identity.oidcValidator.entry(claims.Issuer)
	if !ok {
		return nil
	}
	if len(entry.AllowedAudiences) == 0 && !s.namesAcceptedResource(ctx, claims.Audience) {
		return nil
	}
	if err := checkTypeHeader(token, identity.oidcValidator.BearerTypHeaders(identity.Issuer)); err != nil {
		return nil
	}
	resourceAudience := s.namesAcceptedResource(ctx, claims.Audience)
	if s.Config.RequireResourceAccessTokens && !resourceAudience {
		return nil
	}
	userInfo := s.trustedIssuerUserInfo(identity, false)
	s.logTrustedIssuerJWTAccepted(ctx, token, s.deriveForwardedSessionID(token), identity.Issuer, userInfo)
	s.Instrumentation.Metrics().RecordTrustedIssuerTokenAccepted(ctx, identity.Issuer, resourceAudience)
	return userInfo
}
