package oauthconfig

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/giantswarm/mcp-oauth/server"
)

// trustedIssuer is the library's configuration for an external JWT issuer.
type trustedIssuer struct {
	Issuer                  string            `json:"issuer"`
	JWKSURI                 string            `json:"jwksURI"`
	Audiences               []string          `json:"audiences"`
	SubjectClaim            string            `json:"subjectClaim,omitempty"`
	AcceptedTypHeaders      []string          `json:"acceptedTypHeaders,omitempty"`
	AllowedClaims           map[string]string `json:"allowedClaims,omitempty"`
	CAFile                  string            `json:"caFile,omitempty"`
	AllowPrivateIPJWKSHosts []string          `json:"allowPrivateIPJWKSHosts,omitempty"`
	OpenIDProvider          bool              `json:"openIDProvider,omitempty"`
	IdPAuthorizationServer  bool              `json:"idPAuthorizationServer,omitempty"`
}

// TrustedIssuersFromEnv reads OAUTH_TRUSTED_ISSUERS, the issuers whose JWTs
// the server accepts, for [server.WithTrustedIssuers] or
// [Settings.TrustedIssuers]. An unset variable or empty list returns nil.
//
// The value is a JSON array of library configuration objects, not an OAuth
// metadata document. Unknown keys and trailing JSON values are refused:
//
//   - issuer                   (required) https issuer identifier, no query or fragment
//   - jwksURI                  (required) https JWKS endpoint
//   - audiences                (required, non-empty) accepted aud values: strings or absolute URIs
//   - subjectClaim             "" or "sub" (the default), or "email", accepted only when email_verified is true
//   - acceptedTypHeaders       JWT typ values; default ["at+jwt"] (RFC 9068 §4)
//   - allowedClaims            claim name to exact value or glob pattern
//   - caFile                   PEM bundle added to the system roots for the JWKS endpoint
//   - allowPrivateIPJWKSHosts  hostnames whose JWKS endpoint may resolve to a private address
//   - openIDProvider           true for the OpenID Provider people sign in with, such as Dex:
//     handler.ProviderIDTokenFromContext returns its bearers as the ID token
//   - idPAuthorizationServer   true for an IdP Authorization Server whose Identity Assertion JWT
//     Authorization Grants a client may exchange for an access token of this server
//     (draft-ietf-oauth-identity-assertion-authz-grant); requires JWT access tokens.
//     Deprecated: it also accepts the issuer's bearer tokens; list the issuer in
//     OAUTH_IDP_AUTHORIZATION_SERVERS instead (see [IdPAuthorizationServersFromEnv])
//
// Trusted issuers are never advertised; OAUTH_AUTHORIZATION_SERVERS names the
// ones a client should use. The list is a trust anchor: load it only from
// configuration that installation administrators control.
func TrustedIssuersFromEnv() ([]server.TrustedIssuer, error) {
	return TrustedIssuersFromEnvWithPrefix("OAUTH_")
}

// TrustedIssuersFromEnvWithPrefix is [TrustedIssuersFromEnv] with a
// caller-supplied prefix. See [FromEnvWithPrefix] for the convention.
func TrustedIssuersFromEnvWithPrefix(prefix string) ([]server.TrustedIssuer, error) {
	return processEnvironment.trustedIssuers(prefix)
}

func (env environment) trustedIssuers(prefix string) ([]server.TrustedIssuer, error) {
	return issuerList(env, prefix+"TRUSTED_ISSUERS", trustedIssuer.resolve,
		func(issuer server.TrustedIssuer) string { return issuer.Issuer })
}

// issuerList decodes the JSON array in the variable name and resolves each
// entry, refusing an issuer listed twice. An unset variable or empty list
// returns nil.
func issuerList[Entry, Resolved any](env environment, name string, resolve func(Entry) (Resolved, error), issuerOf func(Resolved) string) ([]Resolved, error) {
	raw := strings.TrimSpace(env.get(name))
	if raw == "" {
		return nil, nil
	}
	var entries []Entry
	if err := decodeJSON(raw, &entries); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(entries) == 0 {
		return nil, nil
	}
	resolved := make([]Resolved, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for i, entry := range entries {
		item, err := resolve(entry)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", name, i, err)
		}
		issuer := issuerOf(item)
		if seen[issuer] {
			return nil, fmt.Errorf("%s[%d]: issuer %q is listed twice", name, i, issuer)
		}
		seen[issuer] = true
		resolved = append(resolved, item)
	}
	return resolved, nil
}

func (entry trustedIssuer) resolve() (server.TrustedIssuer, error) {
	if entry.Issuer == "" {
		return server.TrustedIssuer{}, fmt.Errorf("issuer is required")
	}
	if err := validateIssuerIdentifier(entry.Issuer, false); err != nil {
		return server.TrustedIssuer{}, err
	}
	jwks, err := url.Parse(entry.JWKSURI)
	if entry.JWKSURI == "" || err != nil || !strings.EqualFold(jwks.Scheme, "https") || jwks.Host == "" {
		return server.TrustedIssuer{}, fmt.Errorf("jwksURI %q must be an https URL", entry.JWKSURI)
	}
	if len(entry.Audiences) == 0 {
		return server.TrustedIssuer{}, fmt.Errorf("audiences is required (RFC 9068 §4)")
	}
	for _, audience := range entry.Audiences {
		if err := validateAudience(audience); err != nil {
			return server.TrustedIssuer{}, err
		}
	}
	if err := validateSubjectClaim(entry.SubjectClaim); err != nil {
		return server.TrustedIssuer{}, err
	}
	roots, err := LoadRootCAs(entry.CAFile)
	if err != nil {
		return server.TrustedIssuer{}, fmt.Errorf("caFile: %w", err)
	}
	return server.TrustedIssuer{
		Issuer:                  entry.Issuer,
		JwksURL:                 entry.JWKSURI,
		AllowedAudiences:        entry.Audiences,
		AllowedClaims:           entry.AllowedClaims,
		SubjectClaim:            entry.SubjectClaim,
		AcceptedTypHeaders:      entry.AcceptedTypHeaders,
		AllowPrivateIPJWKSHosts: entry.AllowPrivateIPJWKSHosts,
		RootCAs:                 roots,
		OpenIDProvider:          entry.OpenIDProvider,
		IdPAuthorizationServer:  entry.IdPAuthorizationServer, //nolint:staticcheck // the deprecated key still loads
	}, nil
}

func validateSubjectClaim(claim string) error {
	switch claim {
	case "", "sub", "email":
		return nil
	default:
		return fmt.Errorf("subjectClaim %q: want sub or email", claim)
	}
}

// validateAudience accepts an RFC 7519 StringOrURI: any non-empty string, and
// an absolute URI when it contains a colon.
func validateAudience(audience string) error {
	if strings.TrimSpace(audience) == "" {
		return fmt.Errorf("audiences: empty value")
	}
	if !strings.Contains(audience, ":") {
		return nil
	}
	u, err := url.Parse(audience)
	if err != nil || !u.IsAbs() {
		return fmt.Errorf("audiences: %q contains a colon but is not an absolute URI", audience)
	}
	return nil
}
