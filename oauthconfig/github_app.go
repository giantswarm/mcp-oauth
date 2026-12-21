package oauthconfig

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/github"
)

// GitHubAppClientSettings configure the server's OAuth client for a GitHub App.
type GitHubAppClientSettings struct {
	// Name is the client registration's name (ThirdPartyClient.Name), such
	// as "github". Required.
	Name string
	// ClientID is the App's client ID (RFC 6749 section 2.2). Required.
	ClientID string
	// ClientSecretFile holds the App's client secret (RFC 6749 section
	// 2.3.1), held to the same file permissions as OAUTH_*_FILE secrets.
	// Required.
	ClientSecretFile string
	// HTTPClient calls GitHub's token endpoint and API; nil is the
	// provider's own.
	HTTPClient *http.Client
}

// NewGitHubAppClient builds a GitHub App OAuth client for RegisterThirdPartyGrants.
// The App registration determines its permissions. The client secret is read once.
func NewGitHubAppClient(settings GitHubAppClientSettings) (ThirdPartyClient, error) {
	if settings.Name == "" || settings.ClientID == "" || settings.ClientSecretFile == "" {
		return ThirdPartyClient{}, errors.New("oauthconfig: a GitHub third-party client needs a name, a client ID and a client secret file")
	}
	secret, err := processEnvironment.readSecretFile(slog.String("setting", "GitHub App client secret file"), settings.ClientSecretFile)
	if err != nil {
		return ThirdPartyClient{}, fmt.Errorf("oauthconfig: GitHub client %q: %w", settings.Name, err)
	}
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return ThirdPartyClient{}, errors.New("oauthconfig: GitHub App client secret file is empty")
	}
	return ThirdPartyClient{
		Name:        settings.Name,
		DisplayName: "GitHub",
		NewProvider: func(redirectURL string) (providers.Provider, error) {
			provider, err := github.NewProvider(&github.Config{
				ClientID:     settings.ClientID,
				ClientSecret: secret,
				RedirectURL:  redirectURL,
				HTTPClient:   settings.HTTPClient,
			})
			if err != nil {
				return nil, err
			}
			// GitHub App permissions are configured at registration.
			provider.Scopes = nil
			return provider, nil
		},
	}, nil
}
