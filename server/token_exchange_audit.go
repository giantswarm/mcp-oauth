package server

import (
	"context"

	"github.com/giantswarm/mcp-oauth/security"
)

type exchangeAuditContextKey struct{}

type exchangeAuditContext struct {
	grantType string
	clientID  string
	sessionID string
}

// withExchangeAuditContext records the grant, requesting client and session so
// that every audit emitted while serving the exchange, including those from
// shared storage, provider and revocation helpers, correlates with it.
func withExchangeAuditContext(ctx context.Context, grantType, clientID, sessionID string) context.Context {
	return context.WithValue(ctx, exchangeAuditContextKey{}, exchangeAuditContext{grantType: grantType, clientID: clientID, sessionID: sessionID})
}

func exchangeFailureAuditDetails(ctx context.Context, details map[string]any) map[string]any {
	exchange, ok := ctx.Value(exchangeAuditContextKey{}).(exchangeAuditContext)
	if !ok {
		return details
	}
	details[paramClientID] = exchange.clientID
	details[logKeySessionID] = exchange.sessionID
	details[paramGrantType] = exchange.grantType
	details[logKeySeverity] = severityWarning
	return details
}

// auditLocalExchangeFailure audits a refused local issuance. ctx must carry the
// exchange audit context set by SelfIssuedExchange.
func (s *Server) auditLocalExchangeFailure(ctx context.Context, subject string, details map[string]any) {
	exchange, _ := ctx.Value(exchangeAuditContextKey{}).(exchangeAuditContext)
	s.Auditor.LogEvent(ctx, security.Event{
		Type: security.EventAuthFailure, ClientID: exchange.clientID, UserID: subject,
		Details: exchangeFailureAuditDetails(ctx, details),
	})
}

func exchangeFailureReason(reason string) map[string]any {
	return map[string]any{logKeyReason: reason}
}
