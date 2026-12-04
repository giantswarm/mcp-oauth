package server

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/storage"
)

// ErrClientGrantNotRegistered identifies an unauthorized_client refusal when
// configuration does not permit the requested grant (RFC 6749 §5.2).
var ErrClientGrantNotRegistered = errors.New("client is not registered for the requested grant")

func (s *Server) checkConfiguredClientGrant(ctx context.Context, clientID, grantType string) error {
	client, configured := s.preRegisteredClients[clientID]
	if !configured || isClientIDMetadataDocumentURL(clientID) || slices.Contains(client.GrantTypes, grantType) {
		return nil
	}
	s.logAuthFailure(ctx, "", clientID, "pre_registered_client_grant_not_registered")
	return ErrClientGrantNotRegistered
}

// preRegisteredClientGrantTypes are the grant_types a pre-registered
// confidential client may register.
var preRegisteredClientGrantTypes = []string{grantTypeAuthorizationCode, "refresh_token", GrantTypeTokenExchange, GrantTypeJWTBearer}

func validatePreRegisteredClients(configuration *Config) error {
	seen := make(map[string]bool, len(configuration.PreRegisteredClients))
	for i, metadata := range configuration.PreRegisteredClients {
		if err := validatePreRegisteredClient(&metadata); err != nil {
			return fmt.Errorf("PreRegisteredClients[%d]: %w", i, err)
		}
		if seen[metadata.ClientID] {
			return fmt.Errorf("PreRegisteredClients[%d]: duplicate client_id", i)
		}
		seen[metadata.ClientID] = true
	}
	return nil
}

func validatePreRegisteredClient(metadata *ClientMetadata) error {
	clientURL, _ := url.Parse(metadata.ClientID)
	if metadata.ClientID == "" || clientURL != nil && clientURL.IsAbs() && clientURL.Host != "" {
		return fmt.Errorf("client_id must be set and not a URL; pre-register CIMD clients in PreRegisteredClientIDMetadataDocuments")
	}
	if metadata.TokenEndpointAuthMethod != TokenEndpointAuthMethodPrivateKeyJWT {
		return fmt.Errorf("token_endpoint_auth_method must be %s", TokenEndpointAuthMethodPrivateKeyJWT)
	}
	if err := ValidateClientKeyMetadata(metadata.TokenEndpointAuthMethod, metadata.JWKS, metadata.TokenEndpointAuthSigningAlg, metadata.JWKSURI); err != nil {
		return err
	}
	if err := validatePreRegisteredClientGrants(metadata); err != nil {
		return err
	}
	if metadata.Scope != "" {
		for scope := range strings.SplitSeq(metadata.Scope, " ") {
			if err := validateScopeFormat(scope); err != nil {
				return fmt.Errorf("scope: %w", err)
			}
		}
	}
	if metadata.ClientName != "" {
		return helpers.ValidateClientName(metadata.ClientName)
	}
	return nil
}

func validatePreRegisteredClientGrants(metadata *ClientMetadata) error {
	if len(metadata.GrantTypes) == 0 {
		return fmt.Errorf("grant_types is required")
	}
	for _, grantType := range metadata.GrantTypes {
		if !slices.Contains(preRegisteredClientGrantTypes, grantType) {
			return fmt.Errorf("unsupported grant_type %q", grantType)
		}
	}
	if slices.Contains(metadata.GrantTypes, grantTypeAuthorizationCode) != slices.Contains(metadata.GrantTypes, "refresh_token") {
		return fmt.Errorf("authorization_code and refresh_token must be registered together")
	}
	for _, responseType := range metadata.ResponseTypes {
		if responseType != responseTypeCode || !slices.Contains(metadata.GrantTypes, grantTypeAuthorizationCode) {
			return fmt.Errorf("response_types must contain only code and require the authorization_code grant")
		}
	}
	if slices.Contains(metadata.GrantTypes, grantTypeAuthorizationCode) || len(metadata.RedirectURIs) > 0 {
		if err := validateClientMetadataRedirectURIs(metadata.RedirectURIs); err != nil {
			return err
		}
	}
	return nil
}

// buildPreRegisteredClients snapshots the validated configuration. Neither mutation of
// the caller's configuration nor a returned Client may change the pinned policy.
func buildPreRegisteredClients(documents []ClientMetadata) map[string]*storage.Client {
	clients := make(map[string]*storage.Client, len(documents))
	for _, metadata := range documents {
		setClientMetadataDefaults(&metadata)
		clients[metadata.ClientID] = clonePreRegisteredClient(metadataToClient(&metadata))
	}
	return clients
}

func clonePreRegisteredClient(client *storage.Client) *storage.Client {
	copy := *client
	copy.RedirectURIs = slices.Clone(client.RedirectURIs)
	copy.GrantTypes = slices.Clone(client.GrantTypes)
	copy.ResponseTypes = slices.Clone(client.ResponseTypes)
	copy.Scopes = slices.Clone(client.Scopes)
	copy.JWKS = slices.Clone(client.JWKS)
	return &copy
}
