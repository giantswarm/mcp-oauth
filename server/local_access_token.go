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

// issueLocalAccessToken signs the access token in describes and audits its
// issuance. ctx must carry the exchange audit context.
func (s *Server) issueLocalAccessToken(ctx context.Context, in localIssuance) (*localAccessToken, error) {
	now := time.Now().UTC()
	ttl := time.Duration(s.Config.AccessTokenTTL) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	expiresAt := now.Add(ttl)
	jti := generateRandomToken()

	exchange, _ := ctx.Value(exchangeAuditContextKey{}).(exchangeAuditContext)
	auditDetails := in.auditDetails
	auditDetails[paramGrantType] = exchange.grantType
	auditDetails[logKeySessionID] = exchange.sessionID
	auditDetails[paramAudience] = in.audience
	auditDetails[paramScope] = in.scope
	auditDetails[claimJTI] = jti
	auditDetails[paramClientID] = in.clientID
	if in.act != nil {
		auditDetails["actor_iss"] = in.act.Iss
		auditDetails["actor_sub_hash"] = helpers.HashForLogging(in.act.Sub)
	}

	value, err := s.accessTokenIssuer.Issue(ctx, AccessTokenClaims{
		Subject:       in.identity.Subject,
		ClientID:      in.clientID,
		Audience:      in.audience,
		Scopes:        strings.Fields(in.scope),
		IssuedAt:      now,
		ExpiresAt:     expiresAt,
		JTI:           jti,
		Act:           in.act,
		JKT:           in.dpopJKT,
		Email:         in.options.Email,
		EmailVerified: in.options.EmailVerified,
		Name:          in.options.Name,
		Groups:        in.options.Groups,
		Extra:         in.options.Extra,
	})
	if err != nil {
		auditDetails[logKeyReason] = "access_token_issue_failed"
		auditDetails[logKeySeverity] = severityWarning
		s.Auditor.LogEvent(ctx, security.Event{
			Type: security.EventAuthFailure, UserID: in.identity.Subject, ClientID: in.clientID, Details: auditDetails,
		})
		return nil, fmt.Errorf("failed to issue access token: %w", err)
	}

	s.Logger.Debug("issued access token", paramGrantType, exchange.grantType,
		"aud", in.audience, paramScope, in.scope, "exp", expiresAt, "delegated", in.act != nil)
	s.Auditor.LogEvent(ctx, security.Event{
		Type: security.EventTokenIssued, UserID: in.identity.Subject, ClientID: in.clientID, Details: auditDetails,
	})
	return &localAccessToken{value: value, expiresAt: expiresAt}, nil
}
