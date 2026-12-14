package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

// IdPAuthorizationServer is an IdP Authorization Server
// (draft-ietf-oauth-identity-assertion-authz-grant §1) whose Identity
// Assertion JWT Authorization Grants (ID-JAGs) a client may exchange for an
// access token of this server (§4.4, [Server.ExchangeIDJAG]).
//
// Trusting it accepts its ID-JAGs only. Its other JWTs are bearer tokens
// only when the issuer is also listed in [WithTrustedIssuers]. An ID-JAG
// names this server's issuer as aud and carries typ oauth-id-jag+jwt (§3), so
// neither is configured. The issuer is taken as single-tenant: iss alone
// identifies the tenant (§6.1), and grants carrying tenant or aud_tenant are
// refused.
type IdPAuthorizationServer struct {
	// Issuer is the issuer identifier of the IdP Authorization Server, the
	// iss of its ID-JAGs.
	Issuer string
	// JwksURL is the JWKS endpoint of the issuer. Empty reads jwks_uri from
	// the issuer's metadata (§4.4.1, §7.1), its OpenID Connect discovery
	// document (RFC 8414 §5), cached for an hour.
	JwksURL string
	// AllowedScopes caps the scopes granted for its ID-JAGs, as
	// [TrustedIssuer.AllowedScopes] does. Nil means no per-issuer restriction.
	AllowedScopes []string
	// AllowedClaims requires each named claim of an ID-JAG to match its
	// pattern, with the syntax of [TrustedIssuer.AllowedClaims].
	AllowedClaims map[string]string
	// Actors restricts the acting parties an ID-JAG may name in its act
	// claim, as [TrustedIssuer.Actors] does.
	Actors *ActorPolicy
	// AllowPrivateIPJWKSHosts lists the hostnames whose JWKS URL may resolve
	// to a private address, as [TrustedIssuer.AllowPrivateIPJWKSHosts] does.
	// The metadata is fetched from the configured Issuer, whose address may
	// be private, as for the OpenID Provider's discovery.
	AllowPrivateIPJWKSHosts []string
	// RootCAs is the CA pool verifying the TLS certificates of the issuer's
	// metadata and JWKS endpoints. It replaces the system roots. nil uses the
	// system pool.
	RootCAs *x509.CertPool
}

func (a IdPAuthorizationServer) trustedIssuer() TrustedIssuer {
	return TrustedIssuer{
		Issuer:                  a.Issuer,
		JwksURL:                 a.JwksURL,
		AllowedScopes:           a.AllowedScopes,
		AllowedClaims:           a.AllowedClaims,
		Actors:                  a.Actors,
		AllowPrivateIPJWKSHosts: a.AllowPrivateIPJWKSHosts,
		RootCAs:                 a.RootCAs,
		IdPAuthorizationServer:  true,
		discoverJWKS:            a.JwksURL == "",
	}
}

// WithIdPAuthorizationServers trusts the given IdP Authorization Servers for
// ID-JAGs. It requires the authorization server and JWT access tokens
// (AccessTokenFormat=jwt), and enables the JWT bearer grant and the ID-JAG
// grant profile in the authorization server metadata. Invalid configuration
// makes the server constructor return an error.
//
// Empty slice is a no-op.
func WithIdPAuthorizationServers(servers []IdPAuthorizationServer) Option {
	return func(s *Server) {
		if len(servers) == 0 {
			return
		}
		issuers := make([]TrustedIssuer, 0, len(servers))
		for _, server := range servers {
			issuers = append(issuers, server.trustedIssuer())
		}
		validator, err := NewOIDCValidator(issuers)
		if err != nil {
			s.initializationError = fmt.Errorf("IdP Authorization Servers: %w", err)
			return
		}
		s.idPAuthorizationServerValidator = validator
	}
}

// newMetadataClient returns the client reading the metadata of an issuer
// whose JWKS URL is discovered. The issuer is operator configuration, so its
// own address may be private; the TLS roots are the issuer's.
func newMetadataClient(ti TrustedIssuer) *oidc.DiscoveryClient {
	return oidc.NewDiscoveryClient(oidc.NewDefaultDialHTTPClient(oidc.DefaultHTTPTimeout, ti.RootCAs), 0, nil)
}

// jwksURL returns the configured JWKS URL of ti, or the jwks_uri of its
// metadata when it is discovered.
func (v *OIDCValidator) jwksURL(ctx context.Context, ti TrustedIssuer) (string, error) {
	if !ti.discoverJWKS {
		return ti.JwksURL, nil
	}
	document, err := v.metadataClients[ti.Issuer].Discover(ctx, ti.Issuer)
	if err != nil {
		return "", fmt.Errorf("metadata of %q: %w", ti.Issuer, err)
	}
	return document.JWKSUri, nil
}

// verifyIDJAG verifies an ID-JAG against the IdP Authorization Servers, then
// against the trusted issuers marked IdPAuthorizationServer.
func (s *Server) verifyIDJAG(ctx context.Context, assertion string) (*idJAGIdentity, error) {
	err := fmt.Errorf("%w: no IdP Authorization Server", ErrIssuerNotTrusted)
	for _, validator := range []*OIDCValidator{s.idPAuthorizationServerValidator, s.trustedIssuerValidator} {
		if validator == nil {
			continue
		}
		var identity *idJAGIdentity
		identity, err = validator.verifyIDJAG(ctx, assertion, s.Config.Issuer)
		if !errors.Is(err, ErrIssuerNotTrusted) {
			return identity, err
		}
	}
	return nil, err
}

// validateIdPAuthorizationServers refuses an IdP Authorization Server without
// the authorization server or JWT access tokens, where ExchangeIDJAG could
// issue no access token, and an issuer configured both ways.
func (s *Server) validateIdPAuthorizationServers() error {
	if !s.AcceptsIDJAGs() {
		return nil
	}
	if s.Config.DisableAuthorizationServer {
		return fmt.Errorf("an IdP Authorization Server requires the authorization server")
	}
	if !s.Config.IsJWTAccessTokenFormat() {
		return fmt.Errorf("an IdP Authorization Server requires AccessTokenFormat=jwt")
	}
	if s.idPAuthorizationServerValidator == nil || s.trustedIssuerValidator == nil {
		return nil
	}
	for issuer := range s.idPAuthorizationServerValidator.issuers {
		if entry, ok := s.trustedIssuerValidator.entry(issuer); ok && entry.IdPAuthorizationServer {
			return fmt.Errorf("IdP Authorization Server %q is also a trusted issuer marked IdPAuthorizationServer: remove the flag", issuer)
		}
	}
	return nil
}

func logTrustedIssuerIdPDeprecations(issuers []TrustedIssuer, logger *slog.Logger) {
	for _, issuer := range issuers {
		if issuer.IdPAuthorizationServer {
			logger.Warn("DEPRECATED: TrustedIssuer.IdPAuthorizationServer also accepts the issuer's bearer tokens; list it in WithIdPAuthorizationServers instead",
				"issuer", issuer.Issuer)
		}
	}
}
