package providers

import (
	"errors"
	"net/url"
)

// IssuerIdentificationProvider is an optional interface for a provider whose
// authorization server identifies itself in its authorization responses: it
// returns its issuer identifier in the iss parameter (RFC 9207), as its
// metadata announces with authorization_response_iss_parameter_supported.
// A client of such a server must check iss (RFC 9207 section 2.4), which
// VerifyAuthorizationResponseIssuer does.
type IssuerIdentificationProvider interface {
	Provider

	// AuthorizationResponseIssuer returns the issuer identifier the iss
	// parameter of the authorization server's responses carries.
	AuthorizationResponseIssuer() string
}

// ErrAuthorizationResponseIssuer is the refusal of an authorization response
// whose iss parameter is missing or is not the expected issuer identifier.
var ErrAuthorizationResponseIssuer = errors.New("the authorization response does not identify the expected authorization server")

// AuthorizationResponseIssuerOf returns the issuer identifier p's
// authorization responses carry, or "" when p's authorization server does not
// return one. It is not the OIDC issuer of IssuerOf: GitHub's authorization
// server has no OIDC issuer but identifies itself in its responses, and Dex
// has an OIDC issuer but does not.
func AuthorizationResponseIssuerOf(p Provider) string {
	if identified, ok := p.(IssuerIdentificationProvider); ok {
		return identified.AuthorizationResponseIssuer()
	}
	return ""
}

// VerifyAuthorizationResponseIssuer checks the iss parameter of an
// authorization response, its error responses included, against expected
// before anything else of it is used (RFC 9207 section 2.4): a missing or
// different iss is ErrAuthorizationResponseIssuer. An empty expected checks
// nothing, for an authorization server that does not return iss.
func VerifyAuthorizationResponseIssuer(expected string, response url.Values) error {
	if expected == "" || response.Get("iss") == expected {
		return nil
	}
	return ErrAuthorizationResponseIssuer
}
