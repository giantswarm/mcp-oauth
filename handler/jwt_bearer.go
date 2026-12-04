package handler

import (
	"errors"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/internal/constants"
	"github.com/giantswarm/mcp-oauth/server"
)

// handleJWTBearerGrant serves an Access Token Request presenting an Identity
// Assertion JWT Authorization Grant as a JWT bearer assertion
// (draft-ietf-oauth-identity-assertion-authz-grant-06 §4.4, RFC 7523 §2.1).
// The response is a standard token response without a refresh token (§4.4.2).
func (h *Handler) handleJWTBearerGrant(w http.ResponseWriter, r *http.Request, clientIP string) {
	startTime := time.Now()
	r, span, endSpan := h.startHandlerSpan(r, "oauth.http.jwt_bearer")
	defer endSpan()

	invalidRequest := func(reason, description string) {
		h.logAuthFailure(r.Context(), "", clientIP, reason, "JWT bearer grant: "+description)
		h.recordTokenFailure(r.Context(), server.GrantTypeJWTBearer, constants.ErrorCodeInvalidRequest)
		h.recordHTTPMetrics(r.Context(), endpointToken, http.MethodPost, http.StatusBadRequest, startTime)
		instrumentation.SetSpanError(span, description)
		h.writeError(w, constants.ErrorCodeInvalidRequest, description, http.StatusBadRequest)
	}
	if r.PostForm.Get("assertion") == "" {
		invalidRequest("jwt_bearer_assertion_missing", "assertion is required")
		return
	}
	for _, parameter := range []string{"assertion", paramScope} {
		if r.URL.Query().Has(parameter) {
			invalidRequest("jwt_bearer_query_parameter", parameter+" must be in the form body")
			return
		}
		if len(r.Form[parameter]) > 1 {
			invalidRequest("jwt_bearer_duplicate_parameter", parameter+" must not be repeated")
			return
		}
	}

	clientID, ok := h.authenticateConfidentialClient(w, r, server.GrantTypeJWTBearer, clientIP, startTime, span)
	if !ok {
		return
	}
	dpopJKT, err := h.extractDPoPJKT(r)
	if err != nil {
		h.writeTokenDPoPError(w, r, server.GrantTypeJWTBearer, clientID, span, startTime, err)
		return
	}

	token, scope, err := h.server.ExchangeIDJAG(r.Context(), server.IDJAGAccessTokenRequest{
		Assertion: r.Form.Get("assertion"),
		ClientID:  clientID,
		Scope:     r.Form.Get(paramScope),
		DPoPJKT:   dpopJKT,
	})
	if err != nil {
		h.writeJWTBearerError(w, r, err, startTime, span)
		return
	}

	h.recordHTTPMetrics(r.Context(), endpointToken, http.MethodPost, http.StatusOK, startTime)
	instrumentation.SetSpanSuccess(span)
	h.writeTokenResponse(w, token, scope)
}

// writeJWTBearerError answers a refused ID-JAG exchange with the error codes
// of draft-ietf-oauth-identity-assertion-authz-grant-06 §4.4.3.
func (h *Handler) writeJWTBearerError(w http.ResponseWriter, r *http.Request, err error, startTime time.Time, span trace.Span) {
	switch {
	case errors.Is(err, server.ErrStorageUnavailable):
		h.writeTokenStorageUnavailable(w, r, server.GrantTypeJWTBearer, span, startTime, err)
		return
	case errors.Is(err, server.ErrProviderUnavailable):
		h.writeTokenProviderUnavailable(w, r, server.GrantTypeJWTBearer, span, startTime, server.ErrProviderUnavailable)
		return
	case errors.Is(err, server.ErrJWTBearerClientRequired):
		h.writeClientAuthenticationError(w, r, server.GrantTypeJWTBearer, span, startTime, err)
		return
	}

	code, description, status := constants.ErrorCodeServerError, "the access token could not be issued", http.StatusInternalServerError
	switch {
	case errors.Is(err, server.ErrJWTBearerGrantNotRegistered):
		code, description, status = constants.ErrorCodeUnauthorizedClient, "client is not registered for the JWT bearer grant", http.StatusBadRequest
	case errors.Is(err, server.ErrInvalidGrant):
		code, description, status = constants.ErrorCodeInvalidGrant, "the assertion is not a valid ID-JAG for this client and server", http.StatusBadRequest
	case errors.Is(err, server.ErrInvalidScope):
		code, description, status = constants.ErrorCodeInvalidScope, "the requested scope exceeds the scope the assertion grants, or the assertion grants none", http.StatusBadRequest
	}
	h.recordTokenFailure(r.Context(), server.GrantTypeJWTBearer, code)
	h.recordHTTPMetrics(r.Context(), endpointToken, http.MethodPost, status, startTime)
	instrumentation.SetSpanError(span, code)
	h.writeError(w, code, description, status)
}
