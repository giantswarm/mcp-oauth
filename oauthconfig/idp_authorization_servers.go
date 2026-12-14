package oauthconfig

import (
	"fmt"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/server"
)

// idPAuthorizationServer is the library's configuration for an IdP
// Authorization Server.
type idPAuthorizationServer struct {
	Issuer                  string            `json:"issuer"`
	JWKSURI                 string            `json:"jwksURI,omitempty"`
	AllowedClaims           map[string]string `json:"allowedClaims,omitempty"`
	SubjectClaim            string            `json:"subjectClaim,omitempty"`
	CAFile                  string            `json:"caFile,omitempty"`
	AllowPrivateIPJWKSHosts []string          `json:"allowPrivateIPJWKSHosts,omitempty"`
}

// IdPAuthorizationServersFromEnv reads OAUTH_IDP_AUTHORIZATION_SERVERS, the
// IdP Authorization Servers whose Identity Assertion JWT Authorization Grants
// a client may exchange for an access token of this server
// (draft-ietf-oauth-identity-assertion-authz-grant), for
// [server.WithIdPAuthorizationServers] or [Settings.IdPAuthorizationServers].
// An unset variable or empty list returns nil.
//
// The value is a JSON array of library configuration objects, not an OAuth
// metadata document. Unknown keys and trailing JSON values are refused:
//
//   - issuer                   (required) https issuer identifier, no query or fragment
//   - jwksURI                  https JWKS endpoint; empty reads jwks_uri from the issuer's metadata
//   - allowedClaims            claim name to exact value or glob pattern
//   - subjectClaim             "" or "sub" (the default), or "email" with email_verified: true
//   - caFile                   PEM bundle verifying the metadata and JWKS endpoints
//   - allowPrivateIPJWKSHosts  hostnames whose JWKS endpoint may resolve to a private address
//
// The servers are never advertised. They need JWT access tokens and the
// authorization server. The list is a trust anchor: load it only from
// configuration that installation administrators control.
func IdPAuthorizationServersFromEnv() ([]server.IdPAuthorizationServer, error) {
	return IdPAuthorizationServersFromEnvWithPrefix("OAUTH_")
}

// IdPAuthorizationServersFromEnvWithPrefix is [IdPAuthorizationServersFromEnv]
// with a caller-supplied prefix. See [FromEnvWithPrefix] for the convention.
func IdPAuthorizationServersFromEnvWithPrefix(prefix string) ([]server.IdPAuthorizationServer, error) {
	return processEnvironment.idPAuthorizationServers(prefix)
}

func (env environment) idPAuthorizationServers(prefix string) ([]server.IdPAuthorizationServer, error) {
	return issuerList(env, prefix+"IDP_AUTHORIZATION_SERVERS", idPAuthorizationServer.resolve,
		func(idp server.IdPAuthorizationServer) string { return idp.Issuer })
}

func (entry idPAuthorizationServer) resolve() (server.IdPAuthorizationServer, error) {
	if entry.Issuer == "" {
		return server.IdPAuthorizationServer{}, fmt.Errorf("issuer is required")
	}
	if err := oidc.ValidateIssuerURL(entry.Issuer); err != nil {
		return server.IdPAuthorizationServer{}, err
	}
	if entry.JWKSURI != "" {
		if err := oidc.ValidateJWKSURI(entry.JWKSURI); err != nil {
			return server.IdPAuthorizationServer{}, fmt.Errorf("jwksURI: %w", err)
		}
	}
	if err := validateSubjectClaim(entry.SubjectClaim); err != nil {
		return server.IdPAuthorizationServer{}, err
	}
	roots, err := LoadRootCAs(entry.CAFile)
	if err != nil {
		return server.IdPAuthorizationServer{}, fmt.Errorf("caFile: %w", err)
	}
	return server.IdPAuthorizationServer{
		Issuer:                  entry.Issuer,
		JwksURL:                 entry.JWKSURI,
		AllowedClaims:           entry.AllowedClaims,
		SubjectClaim:            entry.SubjectClaim,
		AllowPrivateIPJWKSHosts: entry.AllowPrivateIPJWKSHosts,
		RootCAs:                 roots,
	}, nil
}
