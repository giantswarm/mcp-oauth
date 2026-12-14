package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

// Identity Assertion JWT Authorization Grant (ID-JAG) identifiers,
// draft-ietf-oauth-identity-assertion-authz-grant-06.
const (
	// GrantTypeJWTBearer is the RFC 7523 §2.1 grant a Client presents an ID-JAG
	// with (§4.4).
	GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer" // #nosec G101 -- grant type URN, not a credential
	// GrantProfileIDJAG is the authorization_grant_profiles_supported value of a
	// Resource Authorization Server that accepts ID-JAGs (§7.2).
	GrantProfileIDJAG = "urn:ietf:params:oauth:grant-profile:id-jag"
	// idJAGType is the typ header an ID-JAG must carry (§3).
	idJAGType = "oauth-id-jag+jwt"
)

// ErrInvalidGrant is returned by ExchangeIDJAG when the ID-JAG fails a
// processing rule of draft-ietf-oauth-identity-assertion-authz-grant §4.4.1,
// or was already presented. The token endpoint answers invalid_grant (§4.4.3).
var ErrInvalidGrant = errors.New("ID-JAG is not a valid authorization grant for this client and server")

// ErrJWTBearerClientRequired is returned by ExchangeIDJAG when ClientID does not
// name a registered, non-retired confidential client.
var ErrJWTBearerClientRequired = errors.New("the JWT bearer grant requires an authenticated confidential client")

// ErrJWTBearerGrantNotRegistered is returned by ExchangeIDJAG when the client is
// not registered for the JWT bearer grant. The token endpoint answers
// unauthorized_client (RFC 6749 §5.2).
var ErrJWTBearerGrantNotRegistered = errors.New("client is not registered for the JWT bearer grant")

// IDJAGAccessTokenRequest is an Access Token Request presenting an ID-JAG
// (draft-ietf-oauth-identity-assertion-authz-grant §4.4).
type IDJAGAccessTokenRequest struct {
	// Assertion is the ID-JAG.
	Assertion string
	// ClientID is the client the token endpoint authenticated. The ID-JAG's
	// client_id claim must identify it.
	ClientID string
	// Scope is the optional scope parameter (RFC 7521 §4.1). It may only
	// narrow the scope the ID-JAG grants.
	Scope string
	// DPoPJKT is the JWK thumbprint of a validated DPoP proof (RFC 9449 §6.1),
	// written to the issued access token's cnf.jkt. Empty without a proof.
	DPoPJKT string
}

// AcceptsIDJAGs reports whether an IdP Authorization Server is configured,
// which enables the JWT bearer grant and the ID-JAG grant profile.
func (s *Server) AcceptsIDJAGs() bool {
	if s.idPAuthorizationServerValidator != nil {
		return true
	}
	if s.trustedIssuerValidator == nil {
		return false
	}
	for _, ti := range s.trustedIssuerValidator.issuers {
		if ti.IdPAuthorizationServer {
			return true
		}
	}
	return false
}

// ExchangeIDJAG exchanges an ID-JAG for an access token this server signs
// (draft-ietf-oauth-identity-assertion-authz-grant §4.4), and returns the token
// and its granted scope.
//
// The ID-JAG must carry typ oauth-id-jag+jwt, be signed by an IdP
// Authorization Server ([WithIdPAuthorizationServers], or a trusted issuer
// marked IdPAuthorizationServer), name this server's issuer as its only aud and
// the authenticated client as client_id, and carry sub, iat, exp and jti. This
// server requires the optional resource claim and refuses a resource it does
// not serve. It accepts each jti once (§4.4.4) through the shared replay store,
// so replicas must share that store. It refuses an ID-JAG carrying cnf, as it
// does not support sender-constrained ID-JAGs (§9.11).
//
// The access token's aud is that resource. Its scope is the requested scope,
// or else the ID-JAG's scope claim bounded by the issuer's AllowedScopes. Its email is carried only when
// the ID-JAG asserts email_verified. No refresh token is issued (§4.4.4).
func (s *Server) ExchangeIDJAG(ctx context.Context, request IDJAGAccessTokenRequest) (*oauth2.Token, string, error) {
	ctx = withExchangeAuditContext(ctx, GrantTypeJWTBearer, request.ClientID, "")
	refuse := func(reason string) error {
		s.auditLocalExchangeFailure(ctx, "", exchangeFailureReason(reason))
		return ErrInvalidGrant
	}
	if !s.AcceptsIDJAGs() {
		return nil, "", refuse("id_jag_not_accepted")
	}
	client, err := s.checkGrantClient(ctx, request.ClientID, GrantTypeJWTBearer)
	if err != nil {
		return nil, "", err
	}

	identity, err := s.verifyIDJAG(ctx, request.Assertion)
	if errors.Is(err, ErrProviderUnavailable) || isTransientProviderError(err) {
		return nil, "", s.providerUnavailable(ctx, "ID-JAG validation", "", request.ClientID, err)
	}
	if err != nil {
		// Validation errors can contain claim values; non-audit logs carry reason codes only.
		s.Logger.Debug("ID-JAG refused", logKeyReason, "id_jag_invalid")
		return nil, "", refuse("id_jag_invalid")
	}
	resource, reason := s.checkIDJAGClaims(identity, request.ClientID)
	if reason != "" {
		return nil, "", refuse(reason)
	}

	grantedScope, err := grantIDJAGScope(request.Scope, s.idJAGScopeEnvelope(identity.SubjectIdentity, client.Scopes))
	if err != nil {
		s.auditLocalExchangeFailure(ctx, identity.Subject, exchangeFailureReason("id_jag_scope_not_granted"))
		return nil, "", err
	}

	if err := s.recordIDJAG(ctx, identity.Issuer, identity.Claims); err != nil {
		if errors.Is(err, ErrStorageUnavailable) {
			return nil, "", err
		}
		return nil, "", refuse("id_jag_replayed")
	}

	options := defaultExchangeOptions(ExchangeOptions{}, identity.SubjectIdentity)
	if !options.EmailVerified {
		options.Email = ""
	}
	token, err := s.issueLocalAccessToken(ctx, localIssuance{
		identity:     identity.SubjectIdentity,
		clientID:     request.ClientID,
		audience:     resource,
		scope:        grantedScope,
		act:          priorActorChain(identity.SubjectIdentity),
		dpopJKT:      request.DPoPJKT,
		options:      options,
		auditDetails: map[string]any{"assertion_iss": identity.Issuer},
	})
	if err != nil {
		return nil, "", err
	}
	return &oauth2.Token{
		AccessToken: token.value,
		TokenType:   tokenTypeForKeyBinding(request.DPoPJKT),
		Expiry:      token.expiresAt,
	}, grantedScope, nil
}

func (s *Server) idJAGScopeEnvelope(identity *SubjectIdentity, clientScopes []string) []string {
	envelope := exchangeScopeEnvelope(identity)
	for _, restriction := range [][]string{s.Config.SupportedScopes, clientScopes} {
		if envelope != nil && len(restriction) > 0 {
			envelope = intersectScopes(envelope, restriction)
			if envelope == nil {
				envelope = []string{}
			}
		}
	}
	return envelope
}

// checkIDJAGClaims applies the claim rules of §4.4.1 to a verified ID-JAG
// presented by clientID, and returns the resource the access token is for, or
// the audit reason of a refusal.
func (s *Server) checkIDJAGClaims(identity *idJAGIdentity, clientID string) (resource, refusal string) {
	claims := identity.Claims
	switch {
	case len(claims.Audience) != 1 || claims.Audience[0] != s.Config.Issuer:
		return "", "id_jag_aud_invalid"
	case claims.ClientID != clientID:
		return "", "id_jag_client_id_mismatch"
	case claims.Subject == "" || identity.Subject == "":
		return "", "id_jag_sub_missing"
	case claims.IssuedAt == nil, claims.Expiry == nil, claims.ID == "":
		return "", "id_jag_registered_claim_missing"
	case identity.hasConfirmation:
		return "", "id_jag_cnf_unsupported"
	case !s.servesResources(identity.resource):
		return "", "id_jag_resource_not_served"
	}
	return identity.resource[0], ""
}

// grantIDJAGScope returns the scope of the access token issued for an ID-JAG
// whose grantable scopes are envelope (nil when unbounded). An empty request
// takes the whole envelope. A requested scope must be equal to or lesser than
// the envelope (RFC 7521 §4.1), so nothing can be requested from an unbounded
// one.
func grantIDJAGScope(requestedScope string, envelope []string) (string, error) {
	if requestedScope == "" {
		return grantedExchangeScope("", envelope)
	}
	if err := validateIDJAGScope(requestedScope); err != nil {
		return "", ErrInvalidScope
	}
	requested := strings.Split(requestedScope, " ")
	for _, scope := range requested {
		if !slices.Contains(envelope, scope) {
			return "", ErrInvalidScope
		}
	}
	return strings.Join(requested, " "), nil
}

func validateIDJAGScope(scope string) error {
	for scopeToken := range strings.SplitSeq(scope, " ") {
		if err := validateScopeFormat(scopeToken); err != nil {
			return err
		}
	}
	return nil
}

// servesResources requires exact identifiers of resources this server governs
// (draft-ietf-oauth-identity-assertion-authz-grant-06 §4.4.1).
func (s *Server) servesResources(resources []string) bool {
	served := s.Config.resourceIdentifiers()
	for _, resource := range resources {
		if _, err := parseResourceURI(resource); err != nil || !slices.Contains(served, resource) {
			return false
		}
	}
	return len(resources) > 0
}

// idJAGReplayNamespace keeps ID-JAG replay records apart from client assertion
// records in the shared replay store.
const idJAGReplayNamespace = "id-jag"

// recordIDJAG records the ID-JAG's issuer and jti until it expires, and fails
// when they were already recorded.
func (s *Server) recordIDJAG(ctx context.Context, issuer string, claims *oidc.IDTokenClaims) error {
	key, err := json.Marshal([]string{idJAGReplayNamespace, issuer, claims.ID})
	if err != nil {
		return fmt.Errorf("encode ID-JAG replay key: %w", err)
	}
	digest := sha256.Sum256(key)
	ttl := time.Until(claims.Expiry.Time()) + oidc.DefaultClockSkewLeeway
	seen, err := s.assertionReplayStore.Seen(ctx, hex.EncodeToString(digest[:]), ttl)
	if err != nil {
		return s.storageUnavailable(ctx, "record ID-JAG", claims.ClientID, "", err)
	}
	if seen {
		return errors.New("ID-JAG already presented")
	}
	return nil
}

// idJAGIdentity is a verified ID-JAG.
type idJAGIdentity struct {
	*SubjectIdentity
	// resource holds the identifiers of the resource claim, a string or an
	// array (§3.1).
	resource []string
	// hasConfirmation reports a cnf claim of any method.
	hasConfirmation bool
}

// verifyIDJAG checks the typ, issuer, signature, time and aud of an ID-JAG
// addressed to the authorization server issuer, and the issuer's
// AllowedClaims and Actors.
func (v *OIDCValidator) verifyIDJAG(ctx context.Context, assertion, issuer string) (*idJAGIdentity, error) {
	if err := checkTypeHeader(assertion, []string{idJAGType}); err != nil {
		return nil, err
	}
	raw, err := oidc.ParseUnverifiedClaims(assertion)
	if err != nil {
		return nil, err
	}
	iss, _ := raw[claimIss].(string)
	ti, ok := v.issuers[iss]
	if !ok || !ti.IdPAuthorizationServer {
		return nil, fmt.Errorf("%w: %q is not an IdP Authorization Server", ErrIssuerNotTrusted, iss)
	}
	identity, err := v.verify(ctx, assertion, ti, raw, []string{issuer})
	if err != nil {
		return nil, err
	}
	if err := checkIDJAGAuthorizationClaims(raw); err != nil {
		return nil, err
	}
	resource, err := resourceClaim(raw["resource"])
	if err != nil {
		return nil, err
	}
	_, hasConfirmation := raw["cnf"]
	return &idJAGIdentity{SubjectIdentity: identity, resource: resource, hasConfirmation: hasConfirmation}, nil
}

func checkIDJAGAuthorizationClaims(claims map[string]any) error {
	// This server has no tenant resolution or rich authorization policy.
	// Dropping either context could change the authorized principal or access.
	for _, unsupportedClaim := range []string{"tenant", "aud_tenant", "authorization_details"} {
		if _, present := claims[unsupportedClaim]; present {
			return fmt.Errorf("unsupported ID-JAG claim %q", unsupportedClaim)
		}
	}
	if scope, present := claims["scope"]; present {
		scopeString, ok := scope.(string)
		if !ok {
			return errors.New("ID-JAG scope must be a string")
		}
		return validateIDJAGScope(scopeString)
	}
	return nil
}

// resourceClaim decodes a resource claim: a string, or a non-empty array of
// strings (§3.1). An absent claim decodes to nil.
func resourceClaim(value any) ([]string, error) {
	switch v := value.(type) {
	case nil:
		return nil, nil
	case string:
		return []string{v}, nil
	case []any:
		resources := make([]string, 0, len(v))
		for _, element := range v {
			resource, ok := element.(string)
			if !ok {
				return nil, errors.New("resource claim: array element is not a string")
			}
			if slices.Contains(resources, resource) {
				return nil, errors.New("resource claim: duplicate identifier")
			}
			resources = append(resources, resource)
		}
		if len(resources) == 0 {
			return nil, errors.New("resource claim: empty array")
		}
		return resources, nil
	default:
		return nil, fmt.Errorf("resource claim: unexpected type %T", value)
	}
}
