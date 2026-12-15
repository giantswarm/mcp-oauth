package providers

import (
	"errors"
	"net/url"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

// AuthorizationServerMetadataProvider is an optional interface for a provider
// that knows the metadata (RFC 8414) of the authorization server it sends
// authorization requests to.
type AuthorizationServerMetadataProvider interface {
	Provider

	// AuthorizationServerMetadata returns the authorization server's
	// metadata. Callers must not modify it.
	AuthorizationServerMetadata() oidc.DiscoveryDocument
}

// AuthorizationServerMetadataOf returns the authorization server metadata of
// a provider that implements AuthorizationServerMetadataProvider, or the zero
// value otherwise.
func AuthorizationServerMetadataOf(p Provider) oidc.DiscoveryDocument {
	if m, ok := p.(AuthorizationServerMetadataProvider); ok {
		return m.AuthorizationServerMetadata()
	}
	return oidc.DiscoveryDocument{}
}

// ErrIssuerMismatch is the refusal of an authorization response whose iss
// parameter is not the issuer identifier of the authorization server the
// request was sent to (RFC 9207 section 2.4).
var ErrIssuerMismatch = errors.New("the authorization response's iss is not the authorization server's issuer")

// VerifyAuthorizationResponseIssuer checks the iss parameter of an
// authorization response, error responses included, against the metadata of
// the authorization server the request was sent to, before anything else of
// the response is used (RFC 9207 section 2.4). It is ErrIssuerMismatch when:
//
//   - iss is repeated (RFC 6749 section 3.1);
//   - iss is present and is not metadata.Issuer, by simple string comparison;
//   - iss is missing and the metadata sets
//     authorization_response_iss_parameter_supported.
//
// Metadata without an Issuer checks nothing: the authorization server is not
// known.
func VerifyAuthorizationResponseIssuer(metadata oidc.DiscoveryDocument, response url.Values) error {
	if metadata.Issuer == "" {
		return nil
	}
	iss, present := response["iss"]
	switch {
	case len(iss) > 1:
		return ErrIssuerMismatch
	case present:
		if iss[0] != metadata.Issuer {
			return ErrIssuerMismatch
		}
	case metadata.AuthorizationResponseIssParameterSupported:
		return ErrIssuerMismatch
	}
	return nil
}
