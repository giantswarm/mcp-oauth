package gitlab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

var (
	_ providers.AuthorizationServerMetadataProvider = (*Provider)(nil)
	_ providers.AuthorizationScopeResolver          = (*Provider)(nil)
	_ providers.OAuthClientProvider                 = (*Provider)(nil)
)

// providerName is the name returned by Provider.Name().
const providerName = "gitlab"

// ScopeReadUser lets the token identify its user; ScopeReadAPI lets it read
// everything the user can read through the API, repositories included.
const (
	ScopeReadUser = "read_user"
	ScopeReadAPI  = "read_api"
)

const (
	defaultRequestTimeout = 30 * time.Second
	// maxResponseBodySize bounds an API answer read into memory.
	maxResponseBodySize = 1 << 20
)

// Config configures an OAuth application registered at a GitLab instance.
type Config struct {
	// URL is the instance's web URL, such as https://gitlab.example.com,
	// with its port and base path if it has them. Required, https.
	URL string
	// ClientID is the application's ID. Required.
	ClientID string
	// ClientSecret is the application's secret. Required.
	ClientSecret string
	// RedirectURL is the application's callback URL.
	RedirectURL string
	// Scopes the authorization request asks for; [ScopeReadUser] when empty.
	Scopes []string
	// HTTPClient calls the instance; nil trusts the system's certificate
	// authorities. Its redirect policy is replaced: no redirect is followed.
	HTTPClient *http.Client
	// RequestTimeout bounds a call whose context has no deadline (default
	// 30s).
	RequestTimeout time.Duration
}

// Provider implements providers.Provider for one GitLab instance.
type Provider struct {
	oauth          oauth2.Config
	baseURL        string
	httpClient     *http.Client
	requestTimeout time.Duration
}

// NewProvider builds the provider. It sends no request.
func NewProvider(cfg *Config) (*Provider, error) {
	if cfg == nil {
		return nil, errors.New("gitlab: a configuration is required")
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("gitlab: the application's client ID and secret are required")
	}
	baseURL, err := parseURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	scopes := providers.CloneScopes(cfg.Scopes)
	if len(scopes) == 0 {
		scopes = []string{ScopeReadUser}
	}
	if err := oidc.ValidateScopes(scopes); err != nil {
		return nil, fmt.Errorf("gitlab: invalid scopes: %w", err)
	}
	timeout := cfg.RequestTimeout
	if timeout == 0 {
		timeout = defaultRequestTimeout
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = oidc.NewDefaultDialHTTPClient(timeout, nil)
	}
	// A redirected token request would repeat the client secret and the
	// refresh token at the new location.
	pinned := *httpClient
	pinned.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Provider{
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Scopes:       scopes,
			Endpoint: oauth2.Endpoint{
				AuthURL:  baseURL + "/oauth/authorize",
				TokenURL: baseURL + "/oauth/token",
				// An unset style makes x/oauth2 repeat a failed request
				// with the other one, which sends a single-use refresh
				// token twice.
				AuthStyle: oauth2.AuthStyleInParams,
			},
		},
		baseURL:        baseURL,
		httpClient:     &pinned,
		requestTimeout: timeout,
	}, nil
}

// parseURL is raw without a trailing slash, once it is an https URL of a host
// with an optional port and path.
func parseURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(raw, "#") {
		return "", errors.New("gitlab: the instance URL must be an absolute https URL without user information, query or fragment")
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

// Name returns the provider name.
func (p *Provider) Name() string { return providerName }

// OAuthClientID returns the client_id the provider sends to GitLab.
func (p *Provider) OAuthClientID() string { return p.oauth.ClientID }

// AuthorizationServerMetadata returns the metadata GitLab publishes for its
// authorization server, with the endpoints the provider sends requests to.
func (p *Provider) AuthorizationServerMetadata() oidc.DiscoveryDocument {
	return oidc.DiscoveryDocument{
		Issuer:                        p.baseURL,
		AuthorizationEndpoint:         p.oauth.Endpoint.AuthURL,
		TokenEndpoint:                 p.oauth.Endpoint.TokenURL,
		ResponseTypesSupported:        []string{"code"},
		CodeChallengeMethodsSupported: []string{"S256"},
	}
}

// DefaultScopes returns a copy of the configured scopes.
func (p *Provider) DefaultScopes() []string { return providers.CloneScopes(p.oauth.Scopes) }

// AuthorizationURL is the URL that asks the person to authorize the
// application, with a PKCE challenge when one is given. Empty scopes ask for
// the configured ones.
func (p *Provider) AuthorizationURL(state, codeChallenge, codeChallengeMethod string, scopes []string, authOpts *providers.AuthorizationURLOptions) string {
	var opts []oauth2.AuthCodeOption
	if codeChallenge != "" && codeChallengeMethod != "" {
		opts = append(opts,
			oauth2.SetAuthURLParam("code_challenge", codeChallenge),
			oauth2.SetAuthURLParam("code_challenge_method", codeChallengeMethod),
		)
	}
	opts = append(opts, providers.ApplyAuthorizationURLOptions(authOpts)...)
	config := p.oauth
	config.Scopes = p.AuthorizationScopes(scopes, authOpts)
	return config.AuthCodeURL(state, opts...)
}

// AuthorizationScopes is the scope set AuthorizationURL asks for.
func (p *Provider) AuthorizationScopes(scopes []string, opts *providers.AuthorizationURLOptions) []string {
	switch {
	case opts != nil && opts.IdentityOnly:
		return []string{ScopeReadUser}
	case opts != nil && opts.ResolvedScopes != nil:
		return providers.CloneScopes(opts.ResolvedScopes)
	}
	return providers.CopyScopes(scopes, p.oauth.Scopes)
}

// ExchangeCode exchanges an authorization code for an access token and a
// refresh token.
func (p *Provider) ExchangeCode(ctx context.Context, code, verifier string) (*oauth2.Token, error) {
	ctx, cancel := providers.EnsureTimeout(ctx, p.requestTimeout)
	defer cancel()
	return providers.ExchangeCodeWithPKCE(ctx, &p.oauth, p.httpClient, code, verifier)
}

// RefreshToken exchanges a refresh token for a new pair. GitLab accepts a
// refresh token once, so the caller has to store the returned pair. A
// rejected refresh token matches providers.ErrRefreshTokenRejected.
func (p *Provider) RefreshToken(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	if refreshToken == "" {
		return nil, errors.New("gitlab: a refresh token is required")
	}
	ctx, cancel := providers.EnsureTimeout(ctx, p.requestTimeout)
	defer cancel()
	ctx = context.WithValue(ctx, oauth2.HTTPClient, p.httpClient)
	token, err := p.oauth.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		return nil, fmt.Errorf("failed to refresh token: %w", providers.ClassifyRefreshError(err))
	}
	return token, nil
}

// RevokeToken revokes an access or refresh token (RFC 7009). GitLab keeps the
// two as one record, so revoking either ends both.
func (p *Provider) RevokeToken(ctx context.Context, token string) error {
	if token == "" {
		return errors.New("gitlab: a token is required for revocation")
	}
	ctx, cancel := providers.EnsureTimeout(ctx, p.requestTimeout)
	defer cancel()
	return oidc.RevokeAtEndpoint(ctx, p.httpClient, p.baseURL+"/oauth/revoke", token, p.oauth.ClientID, p.oauth.ClientSecret)
}

// ValidateToken reads the user accessToken belongs to. It needs the
// read_user, read_api or api scope.
func (p *Provider) ValidateToken(ctx context.Context, accessToken string) (*providers.UserInfo, error) {
	ctx, cancel := providers.EnsureTimeout(ctx, p.requestTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/api/v4/user", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := p.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch user info: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch user info: %w", &providers.UserInfoStatusError{StatusCode: response.StatusCode})
	}
	var user struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		Email     string `json:"email"`
		AvatarURL string `json:"avatar_url"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxResponseBodySize)).Decode(&user); err != nil {
		return nil, fmt.Errorf("failed to decode user info: %w", err)
	}
	if user.ID <= 0 {
		return nil, errors.New("gitlab: the user has no ID")
	}
	return &providers.UserInfo{
		ID:      strconv.FormatInt(user.ID, 10),
		Email:   user.Email,
		Name:    user.Name,
		Picture: user.AvatarURL,
	}, nil
}

// HealthCheck verifies that the instance answers: it reads its public OpenID
// configuration. Do not show its errors to untrusted clients.
func (p *Provider) HealthCheck(ctx context.Context) error {
	ctx, cancel := providers.EnsureTimeout(ctx, p.requestTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/.well-known/openid-configuration", nil)
	if err != nil {
		return fmt.Errorf("failed to create health check request: %w", err)
	}
	response, err := p.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("gitlab unreachable: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("gitlab health check failed with status %d", response.StatusCode)
	}
	return nil
}
