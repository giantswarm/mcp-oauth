package server

import (
	"fmt"
	"slices"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/storage"
)

func validatePreRegisteredClientMetadata(cfg *Config) error {
	if len(cfg.PreRegisteredClientMetadata) > 0 && !cfg.EnableClientIDMetadataDocuments {
		return fmt.Errorf("PreRegisteredClientMetadata requires EnableClientIDMetadataDocuments")
	}
	seen := make(map[string]bool, len(cfg.PreRegisteredClientMetadata))
	for i, metadata := range cfg.PreRegisteredClientMetadata {
		if !isClientIDMetadataDocumentURL(metadata.ClientID) {
			return fmt.Errorf("PreRegisteredClientMetadata[%d]: invalid CIMD client_id", i)
		}
		if seen[metadata.ClientID] {
			return fmt.Errorf("PreRegisteredClientMetadata[%d]: duplicate client_id", i)
		}
		seen[metadata.ClientID] = true
		if err := validateClientMetadata(&metadata); err != nil {
			return fmt.Errorf("PreRegisteredClientMetadata[%d]: %w", i, err)
		}
	}
	return nil
}

// preRegisteredClientGrantTypes are the grant_types a pre-registered
// confidential client may register.
var preRegisteredClientGrantTypes = []string{grantTypeAuthorizationCode, "refresh_token", GrantTypeTokenExchange}

func validatePreRegisteredClients(cfg *Config) error {
	seen := make(map[string]bool, len(cfg.PreRegisteredClients))
	for i, metadata := range cfg.PreRegisteredClients {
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
	if metadata.ClientID == "" || isClientIDMetadataDocumentURL(metadata.ClientID) {
		return fmt.Errorf("client_id must be set and not a URL; pre-register CIMD clients in PreRegisteredClientMetadata")
	}
	if metadata.TokenEndpointAuthMethod != TokenEndpointAuthMethodPrivateKeyJWT {
		return fmt.Errorf("token_endpoint_auth_method must be %s", TokenEndpointAuthMethodPrivateKeyJWT)
	}
	if err := ValidateClientKeyMetadata(metadata.TokenEndpointAuthMethod, metadata.JWKS, metadata.TokenEndpointAuthSigningAlg, metadata.JWKSURI); err != nil {
		return err
	}
	if len(metadata.GrantTypes) == 0 {
		return fmt.Errorf("grant_types is required")
	}
	for _, grantType := range metadata.GrantTypes {
		if !slices.Contains(preRegisteredClientGrantTypes, grantType) {
			return fmt.Errorf("unsupported grant_type %q", grantType)
		}
	}
	if slices.Contains(metadata.GrantTypes, grantTypeAuthorizationCode) || len(metadata.RedirectURIs) > 0 {
		if err := validateClientMetadataRedirectURIs(metadata.RedirectURIs); err != nil {
			return err
		}
	}
	if metadata.ClientName != "" {
		if err := helpers.ValidateClientName(metadata.ClientName); err != nil {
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
