package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/storage"
)

// ClientMetadata contains OAuth client metadata for configured registrations
// (RFC 7591 §2) and Client ID Metadata Documents.
type ClientMetadata struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	// TokenEndpointAuthMethodsSupported advertises client authentication choices
	// in a Client ID Metadata Document (CIMD draft 03 section 5).
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	Scope                             string   `json:"scope,omitempty"`
	Contacts                          []string `json:"contacts,omitempty"`
	JWKSURI                           string   `json:"jwks_uri,omitempty"`
	// JWKS and TokenEndpointAuthSigningAlg are the inline public keys and the
	// pinned alg of a private_key_jwt client (RFC 7591 §2, OIDC Registration §2).
	JWKS                        json.RawMessage `json:"jwks,omitempty"`
	TokenEndpointAuthSigningAlg string          `json:"token_endpoint_auth_signing_alg,omitempty"`
}

func validateClientMetadataRedirectURIs(redirectURIs []string) error {
	if len(redirectURIs) == 0 {
		return fmt.Errorf("metadata must contain at least one redirect_uri")
	}
	for _, redirectURI := range redirectURIs {
		parsed, err := url.Parse(redirectURI)
		if err != nil {
			return fmt.Errorf("invalid redirect_uri %q: %w", redirectURI, err)
		}
		if parsed.Scheme != SchemeHTTPS && parsed.Scheme != SchemeHTTP {
			return fmt.Errorf("redirect_uri must use http or https scheme, got %s: %s", parsed.Scheme, redirectURI)
		}
		hostname := parsed.Hostname()
		if hostname == "" || parsed.User != nil || strings.Contains(redirectURI, "#") {
			return fmt.Errorf("redirect_uri must name a host and must not contain userinfo or a fragment")
		}
		if parsed.Scheme == SchemeHTTP && hostname != localhostHostname && hostname != localhostIPv4Loopback && hostname != localhostIPv6Loopback {
			return fmt.Errorf("http redirect_uri only allowed for localhost, got %s: %s", hostname, redirectURI)
		}
	}
	return nil
}

func metadataToClient(metadata *ClientMetadata) *storage.Client {
	clientType := ClientTypePublic
	if metadata.TokenEndpointAuthMethod != "" && metadata.TokenEndpointAuthMethod != TokenEndpointAuthMethodNone {
		clientType = ClientTypeConfidential
	}
	return &storage.Client{
		ClientID:                    metadata.ClientID,
		ClientType:                  clientType,
		RedirectURIs:                metadata.RedirectURIs,
		TokenEndpointAuthMethod:     metadata.TokenEndpointAuthMethod,
		GrantTypes:                  metadata.GrantTypes,
		ResponseTypes:               metadata.ResponseTypes,
		ClientName:                  metadata.ClientName,
		Scopes:                      helpers.SplitScopes(metadata.Scope),
		JWKS:                        metadata.JWKS,
		TokenEndpointAuthSigningAlg: metadata.TokenEndpointAuthSigningAlg,
		CreatedAt:                   time.Now(),
	}
}
