package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// TokenTypeIDJAG is the Identity Assertion JWT Authorization Grant token type.
const TokenTypeIDJAG = "urn:ietf:params:oauth:token-type:id-jag" //nolint:gosec // G101: IETF token-type identifier.

// The values of [IDJAGError.Stage]: the protocol leg that failed, named as in
// draft-ietf-oauth-identity-assertion-authz-grant.
const (
	// IDJAGStageIssuance is the Token Exchange (section 4.3) in which the IdP
	// Authorization Server issues the ID-JAG.
	IDJAGStageIssuance = "issuance"
	// IDJAGStageClientAuthentication is signing the private_key_jwt client
	// assertion for the Access Token Request.
	IDJAGStageClientAuthentication = "client_authentication"
	// IDJAGStageAccessTokenRequest is the Access Token Request (section 4.4)
	// in which the Resource Authorization Server exchanges the ID-JAG for an
	// access token.
	IDJAGStageAccessTokenRequest = "access_token_request"
)

const idJAGCodeInvalidResponse = "invalid_response"

// IDJAGRequest obtains a resource token from an IdP-issued identity assertion grant.
type IDJAGRequest struct {
	// TokenExchange authenticates the client at the IdP and supplies its subject token.
	TokenExchange TokenExchangeRequest
	// Issuer is the exact resource authorization server identifier, including trailing slashes.
	Issuer string
	// TokenEndpoint is the resource authorization server's discovered token endpoint.
	TokenEndpoint string
	// Resource is the RFC 8707 identifier, sent on both protocol legs.
	Resource string
	// ClientID identifies the pre-registered client at the resource authorization server.
	ClientID string
	// ClientAssertionSigner signs the ES256 private_key_jwt client assertion
	// (RFC 7523 section 2.2), for example the key of
	// [github.com/giantswarm/mcp-oauth/security.Encryptor.ClientAssertionSigningKey].
	ClientAssertionSigner crypto.Signer
	// ClientAssertionKeyID identifies the signing key in the client's registered
	// JWKS. Empty means the key's RFC 7638 thumbprint, the kid
	// [ClientAssertionPublicJWK] publishes.
	ClientAssertionKeyID string
	// ClientAssertionSigningKey is ClientAssertionSigner as a private key.
	//
	// Deprecated: set ClientAssertionSigner.
	ClientAssertionSigningKey *ecdsa.PrivateKey
}

// clientAssertionKey returns the signer and kid of the request's client assertion.
func (request IDJAGRequest) clientAssertionKey() (crypto.Signer, string, error) {
	signer := request.ClientAssertionSigner
	if signer == nil && request.ClientAssertionSigningKey != nil {
		signer = request.ClientAssertionSigningKey
	}
	public, err := ClientAssertionPublicJWK(signer)
	if err != nil {
		return nil, "", err
	}
	if request.ClientAssertionKeyID != "" {
		return signer, request.ClientAssertionKeyID, nil
	}
	return signer, public.KeyID, nil
}

// IDJAGClient implements the two legs of the ID-JAG flow: the Token Exchange
// (RFC 8693) that obtains the ID-JAG from the IdP and the Access Token Request
// (RFC 7523 JWT bearer grant) that exchanges it for an access token.
// The caller owns discovery, subject-token refresh, key loading and resource-token caching.
// Token requests never follow redirects, including when a custom HTTP client is supplied.
type IDJAGClient struct {
	exchange *TokenExchangeClient
}

// NewIDJAGClient uses the token-exchange client's TLS, proxy and address policies for both legs.
func NewIDJAGClient(options TokenExchangeClientOptions) *IDJAGClient {
	exchange := NewTokenExchangeClientWithOptions(options)
	client := *exchange.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	exchange.httpClient = &client
	return &IDJAGClient{exchange: exchange}
}

// IDJAGError names the failing protocol leg without exposing response bodies or tokens.
type IDJAGError struct {
	// Stage is one of IDJAGStageIssuance, IDJAGStageClientAuthentication
	// and IDJAGStageAccessTokenRequest.
	Stage      string
	StatusCode int
	Code       string
	cause      error
}

func (failure *IDJAGError) Error() string {
	return fmt.Sprintf("ID-JAG %s failed (HTTP %d, %s)", failure.Stage, failure.StatusCode, failure.Code)
}

// Unwrap preserves cancellation and transport causes without including them in Error.
func (failure *IDJAGError) Unwrap() error { return failure.cause }

// Exchange requests a fresh ID-JAG and exchanges it once for an access token
// with a fresh client assertion.
// It returns an expiring resource bearer token and never a refresh token.
func (client *IDJAGClient) Exchange(ctx context.Context, request IDJAGRequest) (*TokenExchangeResponse, error) {
	if err := client.validate(request); err != nil {
		return nil, err
	}
	exchange := request.TokenExchange
	exchange.RequestedTokenType = TokenTypeIDJAG
	exchange.Audience, exchange.Resource = request.Issuer, request.Resource
	grant, err := client.exchange.Exchange(ctx, exchange)
	if err != nil {
		failure := &IDJAGError{Stage: IDJAGStageIssuance, cause: err}
		var refused *TokenExchangeError
		if errors.As(err, &refused) {
			failure.StatusCode, failure.Code = refused.StatusCode, idJAGErrorCode(refused.Code)
		}
		return nil, failure
	}
	if grant.IssuedTokenType != TokenTypeIDJAG {
		return nil, &IDJAGError{Stage: IDJAGStageIssuance, Code: "unexpected_token_type"}
	}
	return client.RequestAccessToken(ctx, request, grant.AccessToken)
}

// RequestAccessToken sends the Access Token Request
// (draft-ietf-oauth-identity-assertion-authz-grant section 4.4): it exchanges
// an existing ID-JAG once for an access token, authenticating with a fresh
// client assertion.
func (client *IDJAGClient) RequestAccessToken(ctx context.Context, request IDJAGRequest, grant string) (*TokenExchangeResponse, error) {
	if err := client.validate(request); err != nil {
		return nil, err
	}
	if grant == "" {
		return nil, fmt.Errorf("ID-JAG grant is required")
	}
	signer, keyID, err := request.clientAssertionKey()
	if err != nil {
		return nil, &IDJAGError{Stage: IDJAGStageClientAuthentication, cause: err}
	}
	assertion, err := signClientAssertion(signer, keyID, request.ClientID, request.Issuer)
	if err != nil {
		return nil, &IDJAGError{Stage: IDJAGStageClientAuthentication, cause: err}
	}
	return client.requestAccessToken(ctx, request, grant, assertion)
}

// Redeem is RequestAccessToken.
//
// Deprecated: use RequestAccessToken, the draft's name for this leg.
func (client *IDJAGClient) Redeem(ctx context.Context, request IDJAGRequest, grant string) (*TokenExchangeResponse, error) {
	return client.RequestAccessToken(ctx, request, grant)
}

func (client *IDJAGClient) validate(request IDJAGRequest) error {
	if err := ValidateIssuerURL(request.Issuer); err != nil {
		return fmt.Errorf("invalid ID-JAG resource authorization server issuer")
	}
	resource, err := url.Parse(request.Resource)
	if err != nil || resource.Scheme != "https" || resource.Hostname() == "" || resource.User != nil || strings.Contains(request.Resource, "#") {
		return fmt.Errorf("ID-JAG requires an absolute HTTPS resource")
	}
	endpoint, err := url.Parse(request.TokenEndpoint)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || strings.Contains(request.TokenEndpoint, "#") {
		return fmt.Errorf("invalid ID-JAG token endpoint")
	}
	if err := client.exchange.validateTokenEndpoint(request.TokenEndpoint); err != nil {
		return fmt.Errorf("invalid ID-JAG token endpoint")
	}
	if _, _, err := request.clientAssertionKey(); request.ClientID == "" || err != nil {
		return fmt.Errorf("ID-JAG requires a client ID and an ES256 P-256 client assertion signing key")
	}
	return nil
}

func (client *IDJAGClient) requestAccessToken(ctx context.Context, configuration IDJAGRequest, grant, assertion string) (*TokenExchangeResponse, error) {
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {grant},
		"client_id": {configuration.ClientID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion": {assertion}, "resource": {configuration.Resource},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, configuration.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, &IDJAGError{Stage: IDJAGStageAccessTokenRequest, cause: err}
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.exchange.httpClient.Do(request)
	if err != nil {
		return nil, &IDJAGError{Stage: IDJAGStageAccessTokenRequest, cause: err}
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		var refusal TokenExchangeErrorResponse
		_ = json.NewDecoder(io.LimitReader(response.Body, maxTokenExchangeResponseSize)).Decode(&refusal)
		return nil, &IDJAGError{Stage: IDJAGStageAccessTokenRequest, StatusCode: response.StatusCode, Code: idJAGErrorCode(refusal.Error)}
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, response.Body, maxTokenExchangeResponseSize))
	if err != nil {
		return nil, &IDJAGError{Stage: IDJAGStageAccessTokenRequest, Code: idJAGCodeInvalidResponse, cause: err}
	}
	var token TokenExchangeResponse
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, &IDJAGError{Stage: IDJAGStageAccessTokenRequest, Code: idJAGCodeInvalidResponse}
	}
	if token.AccessToken == "" || !strings.EqualFold(token.TokenType, "Bearer") || token.ExpiresIn <= 0 || token.RefreshToken != "" {
		return nil, &IDJAGError{Stage: IDJAGStageAccessTokenRequest, Code: idJAGCodeInvalidResponse}
	}
	token.IssuedTokenType = TokenTypeAccessToken
	return &token, nil
}

func idJAGErrorCode(code string) string {
	switch code {
	case "invalid_request", "invalid_client", "invalid_grant", "invalid_scope", "access_denied", "unauthorized_client", "unsupported_grant_type", "invalid_target", "server_error", "temporarily_unavailable":
		return code
	default:
		return "refused"
	}
}
