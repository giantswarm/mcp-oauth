package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/security"
)

// localIssuance is an access token this server signs for a verified identity,
// on a token exchange or an ID-JAG exchange.
type localIssuance struct {
	identity *SubjectIdentity
	clientID string
	audience string
	scope    string
	act      *Actor
	dpopJKT  string
	options  ExchangeOptions
	// auditDetails is added to the issuance audit event.
	auditDetails map[string]any
}

// localAccessToken is a signed access token and its expiry.
type localAccessToken struct {
	value     string
	expiresAt time.Time
}

// issueLocalAccessToken signs and audits an access token.
// ctx must carry the exchange audit context.
func (s *Server) issueLocalAccessToken(ctx context.Context, issuance localIssuance) (*localAccessToken, error) {
	now := time.Now().UTC()
	ttl := time.Duration(s.Config.AccessTokenTTL) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	expiresAt := now.Add(ttl)
	jti := generateRandomToken()

	exchange, _ := ctx.Value(exchangeAuditContextKey{}).(exchangeAuditContext)
	auditDetails := issuance.auditDetails
	auditDetails[paramGrantType] = exchange.grantType
	auditDetails[logKeySessionID] = exchange.sessionID
	auditDetails[paramAudience] = issuance.audience
	auditDetails[paramScope] = issuance.scope
	auditDetails[claimJTI] = jti
	auditDetails[paramClientID] = issuance.clientID
	if issuance.act != nil {
		auditDetails["actor_iss"] = issuance.act.Iss
		auditDetails["actor_sub_hash"] = helpers.HashForLogging(issuance.act.Sub)
	}

	value, err := s.accessTokenIssuer.Issue(ctx, AccessTokenClaims{
		Subject:       issuance.identity.Subject,
		ClientID:      issuance.clientID,
		Audience:      issuance.audience,
		Scopes:        strings.Fields(issuance.scope),
		IssuedAt:      now,
		ExpiresAt:     expiresAt,
		JTI:           jti,
		Act:           issuance.act,
		JKT:           issuance.dpopJKT,
		Email:         issuance.options.Email,
		EmailVerified: issuance.options.EmailVerified,
		Name:          issuance.options.Name,
		Groups:        issuance.options.Groups,
		Extra:         issuance.options.Extra,
	})
	if err != nil {
		auditDetails[logKeyReason] = "access_token_issue_failed"
		auditDetails[logKeySeverity] = severityWarning
		s.Auditor.LogEvent(ctx, security.Event{
			Type: security.EventAuthFailure, UserID: issuance.identity.Subject, ClientID: issuance.clientID, Details: auditDetails,
		})
		return nil, fmt.Errorf("failed to issue access token: %w", err)
	}

	s.Logger.Debug("issued access token", paramGrantType, exchange.grantType,
		"aud", issuance.audience, paramScope, issuance.scope, "exp", expiresAt, "delegated", issuance.act != nil)
	s.Auditor.LogEvent(ctx, security.Event{
		Type: security.EventTokenIssued, UserID: issuance.identity.Subject, ClientID: issuance.clientID, Details: auditDetails,
	})
	return &localAccessToken{value: value, expiresAt: expiresAt}, nil
}
