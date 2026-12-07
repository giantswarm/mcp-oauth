package handler

import (
	"context"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	oauth "github.com/giantswarm/mcp-oauth"
	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/internal/constants"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage"
)

// grantAuditReasonPrefix keeps the audit reasons of the grants that require a
// confidential client apart.
func grantAuditReasonPrefix(grant string) string {
	switch grant {
	case server.GrantTypeTokenExchange:
		return "token_exchange_"
	case server.GrantTypeJWTBearer:
		return "jwt_bearer_"
	default:
		return ""
	}
}

// grantName names a grant that requires a confidential client in an error
// description.
func grantName(grant string) string {
	if grant == server.GrantTypeJWTBearer {
		return "the JWT bearer grant"
	}
	return "token exchange"
}

// authenticateConfidentialClient authenticates a client for a grant that requires
// a confidential client and returns its ID, resolving the client as
// server.GetGrantClient does.
func (h *Handler) authenticateConfidentialClient(w http.ResponseWriter, r *http.Request, grant, clientIP string, startTime time.Time, span trace.Span) (string, bool) {
	reasonPrefix := grantAuditReasonPrefix(grant)
	if !hasClientIdentificationOrCredentials(r) {
		h.server.Auditor.LogEvent(r.Context(), security.Event{
			Type: security.EventAuthFailure, IPAddress: clientIP,
			Details: map[string]any{
				"reason": reasonPrefix + "client_required", auditDetailSeverity: "warning", "grant_type": grant,
			},
		})
		h.writeClientAuthenticationError(w, r, grant, span, startTime,
			oauth.NewError(constants.ErrorCodeInvalidClient, "client authentication is required for "+grantName(grant), http.StatusBadRequest))
		return "", false
	}
	client, err := h.authenticateClientWithLookup(r, r.Form.Get("client_id"), clientIP, func(ctx context.Context, clientID string) (*storage.Client, error) {
		return h.server.GetGrantClient(ctx, clientID, grant)
	})
	if err != nil {
		h.writeClientAuthenticationError(w, r, grant, span, startTime, err)
		return "", false
	}
	instrumentation.SetSpanAttributes(span,
		attribute.String(instrumentation.AttrClientID, client.ClientID),
		attribute.String(instrumentation.AttrGrantType, grant),
	)
	if !client.IsConfidential() {
		reason := reasonPrefix + "public_client"
		if grant == server.GrantTypeTokenExchange && r.Form.Get("audience") != "" {
			reason += "_audience"
		}
		h.server.Auditor.LogEvent(r.Context(), security.Event{
			Type: security.EventAuthFailure, ClientID: client.ClientID, IPAddress: clientIP,
			Details: map[string]any{
				"reason": reason, auditDetailSeverity: "warning", "grant_type": grant,
			},
		})
		if grant == server.GrantTypeJWTBearer {
			h.writeClientAuthenticationError(w, r, grant, span, startTime,
				oauth.NewError(constants.ErrorCodeInvalidClient, "client authentication is required for "+grantName(grant), http.StatusBadRequest))
			return "", false
		}
		h.recordTokenFailure(r.Context(), grant, constants.ErrorCodeUnauthorizedClient)
		h.recordHTTPMetrics(r.Context(), endpointToken, http.MethodPost, http.StatusBadRequest, startTime)
		instrumentation.SetSpanError(span, "public client not allowed")
		h.writeError(w, constants.ErrorCodeUnauthorizedClient,
			grantName(grant)+" requires a confidential client", http.StatusBadRequest)
		return "", false
	}
	return client.ClientID, true
}
