package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/security"
)

// ErrStorageUnavailable marks a request that failed because the token store did
// not answer: the backend was unreachable, refused the connection, or did not
// reply within its per-operation deadline (see storage.DefaultOperationTimeout).
// Token and revocation requests can be retried. Browser callbacks may already
// have consumed their state or upstream code and require a new sign-in.
// HTTP handlers answer it as 503 with a Retry-After
// header — never as invalid_grant, which clients read as "the token is dead"
// and answer by discarding the token and forcing a new sign-in.
//
// Match it with errors.Is; it wraps the underlying storage error.
var ErrStorageUnavailable = errors.New("storage temporarily unavailable")

// storageUnavailable classifies a transient storage failure met on a request
// path: it logs the failure, audits it under the reason
// transient_storage_error and returns err wrapped in ErrStorageUnavailable.
// operation names the store call that failed; userID may be empty when the
// grant's subject is not yet known. No credential material is logged: the
// operation identifies the failing store call without recording error payloads.
func (s *Server) storageUnavailable(ctx context.Context, operation, clientID, userID string, err error) error {
	attrs := []any{"operation", operation, paramClientID, clientID}
	if userID != "" {
		attrs = append(attrs, "user_id_hash", helpers.HashForLogging(userID))
	}
	s.Logger.Warn("Storage temporarily unavailable", attrs...)

	s.Auditor.LogEvent(ctx, security.Event{
		Type: security.EventAuthFailure, UserID: userID, ClientID: clientID,
		Details: exchangeFailureAuditDetails(ctx, map[string]any{logKeyReason: "transient_storage_error", "operation": operation}),
	})
	return fmt.Errorf("%w: %s: %w", ErrStorageUnavailable, operation, err)
}
