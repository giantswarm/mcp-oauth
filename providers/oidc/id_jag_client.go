package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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

const (
	idJAGStageRedemption     = "redemption"
	idJAGCodeInvalidResponse = "invalid_response"
)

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
	// ClientAssertionSigningKey authenticates the client with ES256 private_key_jwt.
	ClientAssertionSigningKey *ecdsa.PrivateKey
	// ClientAssertionKeyID identifies that key in the client's registered JWKS.
	ClientAssertionKeyID string
}

// IDJAGClient implements ID-JAG issuance (RFC 8693) and redemption (RFC 7523).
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

// Exchange requests a fresh ID-JAG and redeems it once with a fresh client assertion.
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
		failure := &IDJAGError{Stage: "issuance", cause: err}
		var refused *TokenExchangeError
		if errors.As(err, &refused) {
			failure.StatusCode, failure.Code = refused.StatusCode, idJAGErrorCode(refused.Code)
		}
		return nil, failure
	}
	if grant.IssuedTokenType != TokenTypeIDJAG {
		return nil, &IDJAGError{Stage: "issuance", Code: "unexpected_token_type"}
	}
	return client.Redeem(ctx, request, grant.AccessToken)
}

// Redeem exchanges an existing ID-JAG once, authenticating with a fresh client assertion.
func (client *IDJAGClient) Redeem(ctx context.Context, request IDJAGRequest, grant string) (*TokenExchangeResponse, error) {
	if err := client.validate(request); err != nil {
		return nil, err
	}
	if grant == "" {
		return nil, fmt.Errorf("ID-JAG grant is required")
	}
	assertion, err := signClientAssertion(request.ClientAssertionSigningKey, request.ClientAssertionKeyID, request.ClientID, request.Issuer)
	if err != nil {
		return nil, &IDJAGError{Stage: "client_authentication", cause: err}
	}
	return client.redeem(ctx, request, grant, assertion)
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
		return fmt.Errorf("invalid ID-JAG redemption endpoint")
	}
	if err := client.exchange.validateTokenEndpoint(request.TokenEndpoint); err != nil {
		return fmt.Errorf("invalid ID-JAG redemption endpoint")
	}
	if request.ClientID == "" || request.ClientAssertionKeyID == "" || request.ClientAssertionSigningKey == nil || request.ClientAssertionSigningKey.Curve != elliptic.P256() {
		return fmt.Errorf("ID-JAG requires a client ID, key ID and ES256 P-256 private key")
	}
	return nil
}

func (client *IDJAGClient) redeem(ctx context.Context, configuration IDJAGRequest, grant, assertion string) (*TokenExchangeResponse, error) {
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {grant},
		"client_id": {configuration.ClientID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion": {assertion}, "resource": {configuration.Resource},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, configuration.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, &IDJAGError{Stage: idJAGStageRedemption, cause: err}
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.exchange.httpClient.Do(request)
	if err != nil {
		return nil, &IDJAGError{Stage: idJAGStageRedemption, cause: err}
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		var refusal TokenExchangeErrorResponse
		_ = json.NewDecoder(io.LimitReader(response.Body, maxTokenExchangeResponseSize)).Decode(&refusal)
		return nil, &IDJAGError{Stage: idJAGStageRedemption, StatusCode: response.StatusCode, Code: idJAGErrorCode(refusal.Error)}
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, response.Body, maxTokenExchangeResponseSize))
	if err != nil {
		return nil, &IDJAGError{Stage: idJAGStageRedemption, Code: idJAGCodeInvalidResponse, cause: err}
	}
	var token TokenExchangeResponse
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, &IDJAGError{Stage: idJAGStageRedemption, Code: idJAGCodeInvalidResponse}
	}
	if token.AccessToken == "" || !strings.EqualFold(token.TokenType, "Bearer") || token.ExpiresIn <= 0 || token.RefreshToken != "" {
		return nil, &IDJAGError{Stage: idJAGStageRedemption, Code: idJAGCodeInvalidResponse}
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
