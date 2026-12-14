// Package grantaudit records the audit events of third-party grants, so
// package thirdparty and the connect flow log them in one shape.
package grantaudit

import (
	"context"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/security"
)

// Log records event for the grant of owner at the client registration named
// client. A nil auditor records nothing.
func Log(ctx context.Context, auditor *security.Auditor, event string, owner providers.SubjectIdentifier, client string) {
	if auditor == nil {
		return
	}
	auditor.LogEvent(ctx, security.Event{
		Type:    event,
		UserID:  helpers.EncodeStringTuple(owner.Issuer, owner.Subject),
		Details: map[string]any{"client_registration": client},
	})
}
