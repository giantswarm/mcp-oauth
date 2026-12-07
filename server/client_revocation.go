package server

import (
	"context"
	"errors"

	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
)

// checkClientRegistered requires the client an issued token names to be
// registered: pre-registered in the configuration, stored, or identified by a
// Client ID Metadata Document URL that the configuration still accepts and
// that is not retired. A deprovisioned client's tokens are invalid (RFC 7592
// section 2.3). A token that names no client passes.
func (s *Server) checkClientRegistered(ctx context.Context, clientID string) error {
	if clientID == "" {
		return nil
	}
	if _, configured := s.preRegisteredClients[clientID]; configured {
		return nil
	}
	if isClientIDMetadataDocumentURL(clientID) {
		if !s.Config.EnableClientIDMetadataDocuments || s.checkClientMetadataAllowed(clientID) != nil {
			s.auditClientTokenRefused(ctx, clientID, clientRefusalUnknown)
			return errInvalidAccessToken
		}
		return s.checkClientRevocation(ctx, clientID)
	}
	// A store never returns a retired client (storage.ClientRevocationStore),
	// so retirement is read only to name the refusal.
	_, err := s.clientStore.GetClient(ctx, clientID)
	if errors.Is(err, storage.ErrClientNotFound) {
		if err := s.checkClientRevocation(ctx, clientID); err != nil {
			return err
		}
		s.auditClientTokenRefused(ctx, clientID, clientRefusalUnknown)
		return errInvalidAccessToken
	}
	if err != nil {
		return s.storageUnavailable(ctx, "read client registration", clientID, "", err)
	}
	return nil
}

func (s *Server) checkClientRevocation(ctx context.Context, clientID string) error {
	store, ok := s.clientStore.(storage.ClientRevocationStore)
	if !ok {
		return nil
	}
	revoked, err := store.IsClientRevoked(ctx, clientID)
	if err != nil {
		return s.storageUnavailable(ctx, "read client revocation", clientID, "", err)
	}
	if revoked {
		s.auditClientTokenRefused(ctx, clientID, clientRefusalRevoked)
		return errInvalidAccessToken
	}
	return nil
}

func (s *Server) auditClientTokenRefused(ctx context.Context, clientID string, reason clientRefusal) {
	s.Auditor.LogEvent(ctx, security.Event{
		Type: security.EventAuthFailure, ClientID: clientID,
		Details: exchangeFailureAuditDetails(ctx, map[string]any{logKeyReason: string(reason), logKeySeverity: severityWarning}),
	})
}
