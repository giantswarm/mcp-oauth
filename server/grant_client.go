package server

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/giantswarm/mcp-oauth/storage"
)

// clientRefusal is why a client may not use a grant.
type clientRefusal string

const (
	clientRefusalMissing       clientRefusal = "client_required"
	clientRefusalUnknown       clientRefusal = "client_unknown"
	clientRefusalPublic        clientRefusal = "public_client"
	clientRefusalNotRegistered clientRefusal = "grant_not_registered"
	clientRefusalRevoked       clientRefusal = "client_revoked"
)

// checkClientGrant enforces declared grants for configured clients and
// confidential clients identified by a Client ID Metadata Document URL.
func (s *Server) checkClientGrant(ctx context.Context, clientID, grantType string) error {
	client, configured := s.preRegisteredClients[clientID]
	reason := "pre_registered_client_grant_not_registered"
	if isClientIDMetadataDocumentURL(clientID) {
		var err error
		client, err = s.GetClient(ctx, clientID)
		if err != nil {
			return err
		}
		if !client.IsConfidential() {
			return nil
		}
		reason = "client_metadata_grant_not_registered"
	} else if !configured {
		return nil
	}
	if slices.Contains(client.GrantTypes, grantType) {
		return nil
	}
	s.logAuthFailure(ctx, "", clientID, reason)
	return ErrClientGrantNotRegistered
}

// grantClientError refuses a client a grant. errors.Is matches it against
// the exported errors of its grant: ErrExchangeGrantNotRegistered or
// ErrJWTBearerGrantNotRegistered for a client not registered for the grant,
// ErrExchangeClientRequired or ErrJWTBearerClientRequired otherwise.
type grantClientError struct {
	grantType string
	refusal   clientRefusal
}

func (e *grantClientError) Error() string {
	return fmt.Sprintf("client refused for grant %s: %s", e.grantType, e.refusal)
}

func (e *grantClientError) Is(target error) bool {
	notRegistered := e.refusal == clientRefusalNotRegistered
	switch e.grantType {
	case GrantTypeTokenExchange:
		return target == ErrExchangeGrantNotRegistered && notRegistered ||
			target == ErrExchangeClientRequired && !notRegistered
	case GrantTypeJWTBearer:
		return target == ErrJWTBearerGrantNotRegistered && notRegistered ||
			target == ErrJWTBearerClientRequired && !notRegistered
	default:
		return false
	}
}

// auditReason is the reason audited for the refusal.
func (e *grantClientError) auditReason() string {
	switch e.grantType {
	case GrantTypeTokenExchange:
		return "token_exchange_" + string(e.refusal)
	case GrantTypeJWTBearer:
		return "jwt_bearer_" + string(e.refusal)
	default:
		return string(e.refusal)
	}
}

// checkGrantClient requires a non-retired confidential client whose grant_types
// (RFC 7591 section 2) include grantType. JWT bearer clients may use discovered
// metadata; token exchange requires a configured or stored client.
// The caller authenticates the client.
// A refusal is audited and returned as a grantClientError.
func (s *Server) checkGrantClient(ctx context.Context, clientID, grantType string) (*storage.Client, error) {
	refuse := func(reason clientRefusal) (*storage.Client, error) {
		refused := &grantClientError{grantType: grantType, refusal: reason}
		s.auditLocalExchangeFailure(ctx, "", exchangeFailureReason(refused.auditReason()))
		return nil, refused
	}
	if clientID == "" {
		return refuse(clientRefusalMissing)
	}
	lookup := s.GetRegisteredClient
	if grantType == GrantTypeJWTBearer {
		lookup = s.GetClient
	}
	client, err := lookup(ctx, clientID)
	if errors.Is(err, ErrStorageUnavailable) {
		return nil, err
	}
	if err != nil || client == nil {
		return refuse(clientRefusalUnknown)
	}
	if !client.IsConfidential() {
		return refuse(clientRefusalPublic)
	}
	if !slices.Contains(client.GrantTypes, grantType) {
		return refuse(clientRefusalNotRegistered)
	}
	if err := s.checkClientRevocation(ctx, clientID); err != nil {
		if errors.Is(err, ErrStorageUnavailable) {
			return nil, err
		}
		return refuse(clientRefusalRevoked)
	}
	return client, nil
}
