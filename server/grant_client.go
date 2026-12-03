package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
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

// checkGrantClient requires a registered, non-retired confidential client
// whose registered grant_types (RFC 7591 §2) include grantType. The caller
// authenticates the client. A refusal is audited and returned as a
// grantClientError.
func (s *Server) checkGrantClient(ctx context.Context, clientID, grantType string) error {
	refusal, err := s.grantClientRefusal(ctx, clientID, grantType)
	if err != nil || refusal == "" {
		return err
	}
	refused := &grantClientError{grantType: grantType, refusal: refusal}
	s.auditLocalExchangeFailure(ctx, "", exchangeFailureReason(refused.auditReason()))
	return refused
}

// grantClientRefusal returns why clientID may not use grantType, or "" when it
// may. Only a storage outage is returned as an error.
func (s *Server) grantClientRefusal(ctx context.Context, clientID, grantType string) (clientRefusal, error) {
	if clientID == "" {
		return clientRefusalMissing, nil
	}
	client, err := s.GetRegisteredClient(ctx, clientID)
	if errors.Is(err, ErrStorageUnavailable) {
		return "", err
	}
	if err != nil || client == nil {
		return clientRefusalUnknown, nil
	}
	if !client.IsConfidential() {
		return clientRefusalPublic, nil
	}
	if !slices.Contains(client.GrantTypes, grantType) {
		return clientRefusalNotRegistered, nil
	}
	if err := s.checkClientRevocation(ctx, clientID); err != nil {
		if errors.Is(err, ErrStorageUnavailable) {
			return "", err
		}
		return clientRefusalRevoked, nil
	}
	return "", nil
}
