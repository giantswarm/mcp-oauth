package handler

import (
	"net/http"

	"github.com/felixge/httpsnoop"

	"github.com/giantswarm/mcp-oauth/internal/constants"
)

// protectedResponseWriter adds mcp-oauth's challenge to a 401 the protected
// handler writes without one, as RFC 9110 requires of every 401. The request
// carried a validated bearer, so the 401 declines that access token and the
// challenge names invalid_token (RFC 6750 Section 3).
func (h *Handler) protectedResponseWriter(writer http.ResponseWriter, request *http.Request) http.ResponseWriter {
	return httpsnoop.Wrap(writer, httpsnoop.Hooks{WriteHeader: func(writeHeader httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
		return func(status int) {
			if status == http.StatusUnauthorized && writer.Header().Get("WWW-Authenticate") == "" {
				h.setUnauthorizedChallenge(writer, request, constants.ErrorCodeInvalidToken, "The access token was rejected by the protected resource")
			}
			writeHeader(status)
		}
	}})
}
