package oauthconfig

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/gitlab"
)

// GitLabClientSettings configure the server's OAuth client for an application
// registered at one GitLab instance.
type GitLabClientSettings struct {
	// Name is the client registration's name (ThirdPartyClient.Name). A
	// server with several instances gives each its own. Required.
	Name string
	// DisplayName names the instance to people; "GitLab" when empty.
	DisplayName string
	// URL is the instance's web URL (gitlab.Config.URL). Required, https.
	URL string
	// ClientID is the application's ID (RFC 6749 section 2.2). Required.
	ClientID string
	// ClientSecretFile holds the application's secret (RFC 6749 section
	// 2.3.1), held to the same file permissions as OAUTH_*_FILE secrets.
	// Required.
	ClientSecretFile string
	// Scopes the person is asked for; gitlab.ScopeReadAPI when empty. The
	// application has to be registered with them.
	Scopes []string
	// HTTPClient calls the instance; nil is the provider's own. An instance
	// with a private certificate authority needs one that trusts it, such as
	// oidc.NewDefaultDialHTTPClient with LoadRootCAs.
	HTTPClient *http.Client
}

// NewGitLabClient builds a GitLab OAuth client for RegisterThirdPartyGrants.
// The client secret is read once; no request is sent.
func NewGitLabClient(settings GitLabClientSettings) (ThirdPartyClient, error) {
	if settings.Name == "" || settings.URL == "" || settings.ClientID == "" || settings.ClientSecretFile == "" {
		return ThirdPartyClient{}, errors.New("oauthconfig: a GitLab third-party client needs a name, the instance's URL, a client ID and a client secret file")
	}
	secret, err := processEnvironment.readSecretFile(slog.String("setting", "GitLab client secret file"), settings.ClientSecretFile)
	if err != nil {
		return ThirdPartyClient{}, fmt.Errorf("oauthconfig: GitLab client %q: %w", settings.Name, err)
	}
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return ThirdPartyClient{}, fmt.Errorf("oauthconfig: GitLab client %q: the client secret file is empty", settings.Name)
	}
	displayName := settings.DisplayName
	if displayName == "" {
		displayName = "GitLab"
	}
	scopes := settings.Scopes
	if len(scopes) == 0 {
		scopes = []string{gitlab.ScopeReadAPI}
	}
	return ThirdPartyClient{
		Name:        settings.Name,
		DisplayName: displayName,
		NewProvider: func(redirectURL string) (providers.Provider, error) {
			return gitlab.NewProvider(&gitlab.Config{
				URL:          settings.URL,
				ClientID:     settings.ClientID,
				ClientSecret: secret,
				RedirectURL:  redirectURL,
				Scopes:       scopes,
				HTTPClient:   settings.HTTPClient,
			})
		},
	}, nil
}
