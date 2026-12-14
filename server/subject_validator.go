package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

// SubjectTokenValidator verifies a JWT against a set of trusted issuers and
// returns the verified identity. defaultAudiences applies when the matched
// issuer's AllowedAudiences is empty; pass nil to accept any audience.
type SubjectTokenValidator interface {
	Validate(ctx context.Context, tokenString string, defaultAudiences []string) (*SubjectIdentity, error)
}

// selfIssuedSubjectValidator accepts subject tokens this server issued itself
// (iss == Config.Issuer, at+jwt, signed by the server key), verified through the
// same self-issued JWT pipeline used for bearer authentication (signature, typ,
// iss, exp, audience, revocation, family). The server signs its own tokens, so it
// trusts them as exchange subjects without a self-referential trustedIssuers
// entry. This is what lets a multi-hop A2A delegation re-exchange an OBO token
// that already carries an act chain to nest the next actor beneath it (RFC 8693
// §4.1). A trusted issuer's token may carry act too (a Dex delegated token);
// TrustedIssuer.Actors bounds it there, and the exchange nests either chain
// the same way. Any other token is delegated to next (the trusted-issuer
// validator), preserving external-issuer behaviour.
type selfIssuedSubjectValidator struct {
	srv  *Server
	next SubjectTokenValidator
}

func (v *selfIssuedSubjectValidator) Validate(ctx context.Context, tokenString string, defaultAudiences []string) (*SubjectIdentity, error) {
	if !v.srv.looksLikeSelfIssuedJWT(tokenString) {
		if v.next != nil {
			return v.next.Validate(ctx, tokenString, defaultAudiences)
		}
		return nil, fmt.Errorf("%w: not self-issued and no trusted-issuer validator configured", ErrIssuerNotTrusted)
	}
	userInfo, claims, err := v.srv.validateSelfIssuedJWT(ctx, tokenString)
	if err != nil {
		return nil, err
	}
	identity, err := subjectIdentityFromSelfIssuedClaims(claims)
	if err != nil {
		return nil, err
	}
	identity.bearerUserInfo = userInfo
	return identity, nil
}

// registerSelfIssuedSubjectValidator chains a self-issued validator ahead of any
// trusted-issuer validator for the JWT subject token types, so the server trusts
// its own issued at+jwt tokens as exchange subjects without a self-referential
// WithTrustedIssuers entry. This lets a multi-hop A2A delegation re-exchange an
// OBO token (sub=human, act=prior actor) to add the next actor and extend the
// chain. Only meaningful in JWT access-token mode, where the server can verify
// its own signature.
func (s *Server) registerSelfIssuedSubjectValidator() {
	if !s.Config.IsJWTAccessTokenFormat() {
		return
	}
	if s.subjectValidators == nil {
		s.subjectValidators = make(map[string]SubjectTokenValidator)
	}
	for _, tokenType := range []string{SubjectTokenTypeIDToken, SubjectTokenTypeAccessToken, SubjectTokenTypeJWT} {
		s.subjectValidators[tokenType] = &selfIssuedSubjectValidator{srv: s, next: s.subjectValidators[tokenType]}
	}
}

// subjectIdentityFromSelfIssuedClaims projects the verified claim map of a
// self-issued token into a SubjectIdentity, preserving the act delegation chain
// so a re-exchange carries it forward.
func subjectIdentityFromSelfIssuedClaims(claims map[string]any) (*SubjectIdentity, error) {
	raw, err := json.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("marshal self-issued claims: %w", err)
	}
	var idtc oidc.IDTokenClaims
	if err := json.Unmarshal(raw, &idtc); err != nil {
		return nil, fmt.Errorf("decode self-issued claims: %w", err)
	}
	return &SubjectIdentity{
		Subject:         idtc.Subject,
		Issuer:          idtc.Issuer,
		Claims:          &idtc,
		ConfirmationJKT: confirmationJKTFromClaims(claims),
	}, nil
}

// SubjectIdentity carries the verified identity extracted from a JWT.
// Subject must identify the intended principal uniquely in the local issuer's
// namespace when used for local issuance. Independent issuer namespaces require
// a canonical SubjectClaim or a validator that maps issuer and subject together.
// Claims is the full verified payload; callers that only need the
// canonical fields can use Subject, Issuer, and AllowedScopes directly.
type SubjectIdentity struct {
	Subject       string
	Issuer        string
	AllowedScopes []string
	Claims        *oidc.IDTokenClaims
	// ConfirmationJKT is the RFC 9449 §6.1 cnf.jkt thumbprint the token is bound
	// to, empty when the token carries no proof-of-possession confirmation.
	ConfirmationJKT string

	oidcValidator  *OIDCValidator
	bearerUserInfo *providers.UserInfo
}

// confirmationJKTFromClaims extracts the RFC 9449 §6.1 cnf.jkt thumbprint from a
// verified claim map, returning "" when no confirmation key is present.
func confirmationJKTFromClaims(claims map[string]any) string {
	cnf, ok := claims["cnf"].(map[string]any)
	if !ok {
		return ""
	}
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

// ErrIssuerNotTrusted is returned by Validate when the token is not a JWT,
// has no iss claim, or its iss is not in the configured issuer set.
// Resource-server callers may use errors.Is to fall through to other
// validation paths.
var ErrIssuerNotTrusted = errors.New("untrusted issuer")

// TrustedIssuer configures a trusted external token issuer for OIDCValidator.
// The JwksURL and Issuer are intentionally independent: the JWKS location is
// not derived from Issuer via OIDC discovery, so callers can point at an
// in-cluster proxy without changing the Issuer value.
type TrustedIssuer struct {
	// Issuer is the expected iss claim value. Only tokens whose iss equals this
	// value will be routed to this entry.
	Issuer string
	// JwksURL is the JWKS endpoint used to fetch the public key set.
	JwksURL string
	// AllowedAudiences is the list of accepted aud values. An empty list accepts
	// any audience (not recommended for production).
	AllowedAudiences []string
	// AllowedScopes caps the scopes that can be issued for tokens from this issuer.
	// Nil means no per-issuer restriction.
	AllowedScopes []string
	// AllowedClaims constrains which tokens are accepted by requiring each named
	// claim to match its pattern. Keys are JWT claim names; values are exact
	// strings or glob patterns where '*' matches any sequence of characters
	// (including '/') and '?' matches any single character. Use '*' freely
	// across path segments, e.g. "system:serviceaccount:ns:*" or
	// "repo:org/repo:*". Absent claims and claims with non-string values
	// (numbers, arrays, objects) are rejected. Nil or empty means no claim
	// restrictions.
	AllowedClaims map[string]string
	// SubjectClaim names the verified claim whose value becomes
	// SubjectIdentity.Subject (and thus the sub of any token issued from this
	// identity). Empty keeps the standard sub claim. Use this when the issuer's sub is an opaque identifier
	// but a different claim (e.g. "email") carries the canonical subject the
	// downstream relies on. Fail-closed: if set and the claim is absent or not a
	// non-empty string, the token is rejected.
	SubjectClaim string
	// AllowPrivateIPJWKS lets JwksURL resolve to any private, loopback or
	// link-local address.
	//
	// Deprecated: list the host in AllowPrivateIPJWKSHosts. It still lifts the
	// guard for this issuer, and WithTrustedIssuers logs a deprecation warning.
	AllowPrivateIPJWKS bool

	// AllowPrivateIPJWKSHosts lists the hostnames whose JWKS URL may resolve to
	// an RFC 1918, RFC 4193 or RFC 6598 address (e.g. an in-cluster service such as
	// muster.agent-platform.svc.cluster.local). Loopback, link-local and
	// unspecified addresses stay refused for a listed host. Every other
	// host keeps the SSRF guard at connection time. Entries match the hostname
	// case-insensitively, ignoring one trailing dot (no port, no wildcard).
	// The issuer's host is not implied: list it here. Ignored when
	// AllowPrivateIPJWKS is true.
	AllowPrivateIPJWKSHosts []string

	// RootCAs is the CA pool used to verify this issuer's JWKS endpoint TLS
	// certificate (e.g. an internal-CA Dex). It applies with or without
	// AllowPrivateIPJWKS / AllowPrivateIPJWKSHosts. The pool replaces the system
	// roots rather than extending them. nil uses the system pool.
	RootCAs *x509.CertPool
	// AcceptedTypHeaders lists the JWT typ header values accepted when a
	// Bearer token from this issuer is presented to the resource server.
	// Empty defaults to ["at+jwt"] (RFC 9068 §4). Issuers that issue plain
	// JWTs need an explicit list: Kubernetes ServiceAccount tokens carry no
	// typ header at all, so use [""] to accept them. Signature, audience,
	// and claim checks still apply unchanged.
	AcceptedTypHeaders []string
	// OpenIDProvider marks the issuer people sign in with, whose bearers are
	// their ID tokens: handler.ProviderIDTokenFromContext returns a bearer
	// accepted through this entry, as it returns the provider's ID token with
	// the authorization server on. AcceptedTypHeaders must then be set and
	// must not accept RFC 9068 access tokens (at+jwt), which are not ID
	// tokens.
	OpenIDProvider bool
	// Actors restricts which acting parties this issuer may name in the act
	// claim (RFC 8693 §4.1). Nil imposes no actor identity restrictions.
	// When set, the current actor must have a non-empty sub and an iss listed
	// in Actors.Issuers; Actors.Subjects further restricts sub for that issuer.
	// An empty policy refuses every token carrying act. Prior actors are
	// informational and are not matched against this policy. All chains are
	// bounded by maxActorChainDepth.
	Actors *ActorPolicy
	// IdPAuthorizationServer marks this issuer as an IdP Authorization Server:
	// a Client may exchange the Identity Assertion JWT Authorization Grants
	// (ID-JAGs) it issues for an access token of this server
	// (draft-ietf-oauth-identity-assertion-authz-grant §4.4, Server.ExchangeIDJAG).
	// An ID-JAG names this server's issuer as aud, so AllowedAudiences does not
	// apply to it. The issuer is taken as single-tenant: iss alone identifies
	// the tenant (§6.1). It requires JWT access tokens and the authorization
	// server. Grants carrying tenant or aud_tenant are refused because this
	// server does not resolve multi-tenant identities.
	//
	// Deprecated: list the issuer in [WithIdPAuthorizationServers], which
	// trusts its ID-JAGs without accepting its bearer tokens. The flag still
	// works, and WithTrustedIssuers logs a deprecation warning.
	IdPAuthorizationServer bool

	// discoverJWKS reads JwksURL from the issuer's metadata. Only
	// [IdPAuthorizationServer] entries set it.
	discoverJWKS bool
}

// ActorPolicy lists the acting parties a trusted issuer may name as the
// current actor of a delegated token.
type ActorPolicy struct {
	// Issuers lists the accepted iss values of the current actor.
	Issuers []string
	// Subjects maps an issuer of Issuers to a glob pattern (AllowedClaims
	// syntax, '*' spans '/') the current actor's sub must match. An issuer
	// without an entry accepts any sub, so a broad issuer such as a
	// Kubernetes cluster's ServiceAccount issuer needs one.
	Subjects map[string]string
}

// validate refuses a Subjects entry for an issuer not in Issuers, which could
// never apply, and a malformed pattern.
func (p *ActorPolicy) validate() error {
	for iss, pattern := range p.Subjects {
		if !slices.Contains(p.Issuers, iss) {
			return fmt.Errorf("actor subject pattern for %q: issuer not in Issuers", iss)
		}
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("actor subject pattern for %q: invalid pattern %q: %w", iss, pattern, err)
		}
	}
	return nil
}

// ErrActorNotTrusted is returned by Validate when a token's act claim names a
// current actor the trusted issuer's ActorPolicy does not accept.
var ErrActorNotTrusted = errors.New("act claim names an actor that is not trusted")

// auditReasonTrustedIssuerActorNotTrusted is the audit reason of a bearer
// refused with ErrActorNotTrusted.
const auditReasonTrustedIssuerActorNotTrusted = "trusted_issuer_actor_not_trusted"

// OIDCValidator validates JWTs from statically configured trusted issuers.
// The unverified iss claim routes the token to its TrustedIssuer entry;
// signature, audience, and AllowedClaims checks against that entry are
// the security boundary.
type OIDCValidator struct {
	issuers       map[string]TrustedIssuer
	safeClient    *oidc.JWKSClient
	issuerClients map[string]*oidc.JWKSClient // per-issuer permissive clients (AllowPrivateIPJWKS / AllowPrivateIPJWKSHosts)
	// metadataClients read the metadata of the issuers whose JWKS URL is
	// discovered.
	metadataClients map[string]*oidc.DiscoveryClient
}

// NewOIDCValidator constructs an OIDCValidator for the given trusted issuers.
// SSRF-safe JWKS fetches are the default; set AllowPrivateIPJWKSHosts on an
// issuer to allow private-IP JWKS only for the listed hostnames, or
// AllowPrivateIPJWKS to disable SSRF protection entirely for that issuer.
//
// An issuer gets its own JWKS client whenever it sets either of those flags or
// a RootCAs pool. Reachability and trust anchor are independent settings.
func NewOIDCValidator(issuers []TrustedIssuer) (*OIDCValidator, error) {
	safe := oidc.NewJWKSClient(nil, 0, nil)
	issuerClients := map[string]*oidc.JWKSClient{}
	for _, ti := range issuers {
		if !ti.AllowPrivateIPJWKS && len(ti.AllowPrivateIPJWKSHosts) == 0 && ti.RootCAs == nil {
			continue
		}
		// NewJWKSClientWithOptions applies the same precedence: AllowPrivateIP,
		// then AllowPrivateIPHosts, then the SSRF-safe default. A pool alone
		// therefore yields an SSRF-safe client pinned to that pool.
		issuerClients[ti.Issuer] = oidc.NewJWKSClientWithOptions(oidc.JWKSClientOptions{
			AllowPrivateIP:      ti.AllowPrivateIPJWKS,
			AllowPrivateIPHosts: ti.AllowPrivateIPJWKSHosts,
			RootCAs:             ti.RootCAs,
		})
	}
	validator, err := newOIDCValidatorWithClients(issuers, safe, issuerClients)
	if err != nil {
		return nil, err
	}
	for _, ti := range issuers {
		if ti.discoverJWKS {
			validator.metadataClients[ti.Issuer] = newMetadataClient(ti)
		}
	}
	return validator, nil
}

// newOIDCValidatorWithClient is the internal constructor used by tests to inject
// a custom JWKS client used for every issuer.
func newOIDCValidatorWithClient(issuers []TrustedIssuer, client *oidc.JWKSClient) (*OIDCValidator, error) {
	return newOIDCValidatorWithClients(issuers, client, nil)
}

// validate refuses an entry that could not verify a token, or whose bearers
// would be misclassified.
func (ti TrustedIssuer) validate() error {
	if ti.Issuer == "" {
		return fmt.Errorf("trusted issuer must have a non-empty Issuer field")
	}
	if ti.JwksURL == "" && !ti.discoverJWKS {
		return fmt.Errorf("trusted issuer %q must have a non-empty JwksURL", ti.Issuer)
	}
	if ti.OpenIDProvider && acceptsAccessTokenTyp(ti.AcceptedTypHeaders) {
		return fmt.Errorf("trusted issuer %q: OpenIDProvider needs AcceptedTypHeaders without %q, since its bearers are returned as ID tokens", ti.Issuer, rfc9068TokenType)
	}
	if slices.Contains(ti.AcceptedTypHeaders, idJAGType) {
		return fmt.Errorf("trusted issuer %q: AcceptedTypHeaders must not accept %q: an ID-JAG is an authorization grant, not a bearer", ti.Issuer, idJAGType)
	}
	if ti.Actors != nil {
		if err := ti.Actors.validate(); err != nil {
			return fmt.Errorf("trusted issuer %q: %w", ti.Issuer, err)
		}
	}
	return nil
}

func newOIDCValidatorWithClients(issuers []TrustedIssuer, safeClient *oidc.JWKSClient, issuerClients map[string]*oidc.JWKSClient) (*OIDCValidator, error) {
	if len(issuers) == 0 {
		return nil, fmt.Errorf("at least one trusted issuer is required")
	}
	m := make(map[string]TrustedIssuer, len(issuers))
	for _, ti := range issuers {
		if err := ti.validate(); err != nil {
			return nil, err
		}
		m[ti.Issuer] = ti
	}
	return &OIDCValidator{issuers: m, safeClient: safeClient, issuerClients: issuerClients, metadataClients: map[string]*oidc.DiscoveryClient{}}, nil
}

// BearerTypHeaders returns the JWT typ header values accepted for Bearer
// tokens from the given issuer, defaulting to ["at+jwt"] (RFC 9068 §4) when
// the issuer is unknown or has no AcceptedTypHeaders configured.
func (v *OIDCValidator) BearerTypHeaders(issuer string) []string {
	if ti, ok := v.issuers[issuer]; ok && len(ti.AcceptedTypHeaders) > 0 {
		return ti.AcceptedTypHeaders
	}
	return []string{rfc9068TokenType}
}

// acceptsAccessTokenTyp reports whether a bearer typ list admits RFC 9068
// access tokens; an empty list defaults to at+jwt.
func acceptsAccessTokenTyp(accepted []string) bool {
	if len(accepted) == 0 {
		return true
	}
	return slices.ContainsFunc(accepted, func(typ string) bool {
		return strings.TrimPrefix(strings.ToLower(typ), "application/") == rfc9068TokenType
	})
}

// entry returns the configuration of a trusted issuer.
func (v *OIDCValidator) entry(issuer string) (TrustedIssuer, bool) {
	ti, ok := v.issuers[issuer]
	return ti, ok
}

// ErrSubjectEmailUnverified is returned by Validate when a trusted issuer maps
// the subject from the email claim and the token does not assert
// email_verified: true. That email becomes the sub every token issued from the
// identity carries and every resource server authorizes on, so an unproven
// one is refused.
var ErrSubjectEmailUnverified = errors.New("subjectClaim email: email_verified is not true")

// Validate verifies a JWT against the configured trusted issuers. The
// unverified iss claim routes to the matching TrustedIssuer entry; the
// signature, audience, and AllowedClaims checks that follow are the
// security boundary. defaultAudiences applies when the matched entry's
// AllowedAudiences is empty.
//
// Returns ErrIssuerNotTrusted (wrapped) when the token cannot be routed
// to a configured issuer (not a JWT, missing iss, or iss not in the set).
func (v *OIDCValidator) Validate(ctx context.Context, tokenString string, defaultAudiences []string) (*SubjectIdentity, error) {
	if !oidc.IsJWT(tokenString) {
		return nil, fmt.Errorf("%w: not a JWT", ErrIssuerNotTrusted)
	}
	rawClaims, err := oidc.ParseUnverifiedClaims(tokenString)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIssuerNotTrusted, err)
	}
	iss, _ := rawClaims[claimIss].(string)
	if iss == "" {
		return nil, fmt.Errorf("%w: missing iss claim", ErrIssuerNotTrusted)
	}
	ti, ok := v.issuers[iss]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrIssuerNotTrusted, iss)
	}
	audiences := ti.AllowedAudiences
	if len(audiences) == 0 {
		audiences = defaultAudiences
	}
	return v.verify(ctx, tokenString, ti, rawClaims, audiences)
}

// verify checks the signature, issuer, time, audience, AllowedClaims and actor
// policy of a token routed to ti, and maps its subject. rawClaims is the
// token's unverified payload; it is authentic once the signature verifies.
func (v *OIDCValidator) verify(ctx context.Context, tokenString string, ti TrustedIssuer, rawClaims map[string]any, audiences []string) (*SubjectIdentity, error) {
	jwksClient := v.safeClient
	if client, ok := v.issuerClients[ti.Issuer]; ok {
		jwksClient = client
	}

	jwksURL, err := v.jwksURL(ctx, ti)
	if err != nil {
		return nil, err
	}
	claims, err := oidc.ValidateIDToken(ctx, tokenString, jwksClient, jwksURL, ti.Issuer, audiences)
	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}
	if err := checkAllowedClaims(ti.AllowedClaims, rawClaims); err != nil {
		return nil, err
	}
	if err := checkActor(ti.Actors, claims.Act); err != nil {
		return nil, err
	}

	subject := claims.Subject
	if ti.SubjectClaim != "" {
		mapped, ok := rawClaims[ti.SubjectClaim].(string)
		if !ok || mapped == "" {
			return nil, fmt.Errorf("subjectClaim %q: not present as a non-empty string", ti.SubjectClaim)
		}
		subject = mapped
	}
	if ti.SubjectClaim == claimEmail && !claims.EmailVerified {
		return nil, ErrSubjectEmailUnverified
	}

	return &SubjectIdentity{
		Subject:         subject,
		Issuer:          claims.Issuer,
		AllowedScopes:   ti.AllowedScopes,
		oidcValidator:   v,
		Claims:          claims,
		ConfirmationJKT: confirmationJKTFromClaims(rawClaims),
	}, nil
}

// actorPolicy returns the ActorPolicy of the trusted issuer iss, nil when iss
// is not a trusted issuer or has none.
func (v *OIDCValidator) actorPolicy(iss string) *ActorPolicy {
	return v.issuers[iss].Actors
}

// checkActor bounds the verified chain, then applies the configured policy
// only to its current actor (RFC 8693 §4.1).
func checkActor(policy *ActorPolicy, act *oidc.ActorClaim) error {
	if act == nil {
		return nil
	}
	if err := checkActorChain(act); err != nil {
		return fmt.Errorf("%w: %w", ErrActorNotTrusted, err)
	}
	if policy == nil {
		return nil
	}
	if act.Issuer == "" || !slices.Contains(policy.Issuers, act.Issuer) {
		return fmt.Errorf("%w: issuer %q", ErrActorNotTrusted, act.Issuer)
	}
	if act.Subject == "" {
		return fmt.Errorf("%w: missing current actor subject", ErrActorNotTrusted)
	}
	if pattern, ok := policy.Subjects[act.Issuer]; ok {
		if err := matchClaimPattern(pattern, act.Subject); err != nil {
			return fmt.Errorf("%w: subject: %w", ErrActorNotTrusted, err)
		}
	}
	return nil
}

// checkAllowedClaims verifies that every claim in allowed is present in raw and
// matches its pattern. raw is the unverified JWT payload map.
func checkAllowedClaims(allowed map[string]string, raw map[string]any) error {
	for claimName, pattern := range allowed {
		rawVal, present := raw[claimName]
		if !present {
			return fmt.Errorf("claim %q: not present in token", claimName)
		}
		claimValue, ok := rawVal.(string)
		if !ok {
			return fmt.Errorf("claim %q: value has non-string type %T", claimName, rawVal)
		}
		if err := matchClaimPattern(pattern, claimValue); err != nil {
			return fmt.Errorf("claim %q: %w", claimName, err)
		}
	}
	return nil
}

// matchClaimPattern matches value against a glob pattern using path.Match
// semantics, but with '/' stripped of its separator role so '*' spans the
// whole string (including slashes). This lets patterns like
// "repo:org/repo:*" match GHA subjects that contain '/'.
func matchClaimPattern(pattern, value string) error {
	// Replace '/' with '\x01' in both sides so path.Match never sees a
	// separator; any other path.Match feature (?, [...]) is preserved.
	// \x01 is safe: JWT claims are printable Unicode, so it cannot appear
	// in a real claim value or operator-supplied pattern.
	const sep, placeholder = "/", "\x01"
	matched, err := path.Match(
		strings.ReplaceAll(pattern, sep, placeholder),
		strings.ReplaceAll(value, sep, placeholder),
	)
	if err != nil {
		return fmt.Errorf("invalid pattern %q: %w", pattern, err)
	}
	if !matched {
		return fmt.Errorf("value %q does not match allowed pattern %q", value, pattern)
	}
	return nil
}

// Token-type URN constants shared between OIDCValidator and the token-exchange handler.
const (
	SubjectTokenTypeIDToken     = "urn:ietf:params:oauth:token-type:id_token"     // #nosec G101 -- RFC 8693 token-type URN identifier, not a credential
	SubjectTokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token" // #nosec G101 -- RFC 8693 token-type URN identifier, not a credential
	SubjectTokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"          // #nosec G101 -- RFC 8693 token-type URN identifier, not a credential
)
