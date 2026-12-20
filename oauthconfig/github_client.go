package oauthconfig

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/github"
)

// GitHubThirdPartyClientSettings configure this server's OAuth client at
// GitHub (RFC 6749 section 2): a GitHub App, or an OAuth App, whose
// user-to-server grants the server holds for each person.
type GitHubThirdPartyClientSettings struct {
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

// NewGitHubThirdPartyClient returns the ThirdPartyClient of settings, for
// RegisterThirdPartyGrants. It reads the client secret once, now.
func NewGitHubThirdPartyClient(settings GitHubThirdPartyClientSettings) (ThirdPartyClient, error) {
	if settings.Name == "" || settings.ClientID == "" || settings.ClientSecretFile == "" {
		return ThirdPartyClient{}, errors.New("oauthconfig: a GitHub third-party client needs a name, a client ID and a client secret file")
	}
	secret, err := readClientSecretFile(settings.ClientSecretFile)
	if err != nil {
		return ThirdPartyClient{}, fmt.Errorf("oauthconfig: GitHub client %q: %w", settings.Name, err)
	}
	return ThirdPartyClient{
		Name:        settings.Name,
		DisplayName: "GitHub",
		NewProvider: func(redirectURL string) (providers.Provider, error) {
			return github.NewProvider(&github.Config{
				ClientID:     settings.ClientID,
				ClientSecret: secret,
				RedirectURL:  redirectURL,
				HTTPClient:   settings.HTTPClient,
			})
		},
	}, nil
}

// readClientSecretFile returns the trimmed secret in path. A file whose mode
// secretFileTooOpen refuses is a warning, or an error under
// OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS (CWE-732).
func readClientSecretFile(path string) (string, error) {
	path = filepath.Clean(path)
	info, err := os.Stat(path) // #nosec G703 -- the operator's mounted client secret, read by design
	if err != nil {
		return "", errors.New("the client secret file is unreadable")
	}
	if perm := info.Mode().Perm(); secretFileTooOpen(perm, fileOwnerOf(info), processCredentials()) {
		if strings.EqualFold(processEnvironment.get("OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS"), "true") {
			return "", fmt.Errorf("the client secret file %q has unsafe permissions (mode %#o)", path, perm)
		}
		slog.Default().Warn("Secret file has unsafe permissions; restrict to owner-only access or trusted group read access without group/other write permissions",
			"path", path, "mode", fmt.Sprintf("%#o", perm), "cwe", "CWE-732")
	}
	raw, err := os.ReadFile(path) // #nosec G703 -- the operator's mounted client secret, read by design
	if err != nil {
		return "", errors.New("the client secret file is unreadable")
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" {
		return "", errors.New("the client secret file is empty")
	}
	return secret, nil
}
