package oauthconfig

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/thirdparty"
	"github.com/giantswarm/mcp-oauth/thirdparty/connect"
)

// NewThirdPartyGrantKeyRingFromEnv derives a grant key ring from
// OAUTH_ENCRYPTION_KEY or OAUTH_ENCRYPTION_KEY_FILE. The key is required.
func NewThirdPartyGrantKeyRingFromEnv() (security.KeyRing, error) {
	return NewThirdPartyGrantKeyRingFromEnvWithPrefix("OAUTH_")
}

// NewThirdPartyGrantKeyRingFromEnvWithPrefix uses the caller's environment prefix.
func NewThirdPartyGrantKeyRingFromEnvWithPrefix(prefix string) (security.KeyRing, error) {
	key, err := processEnvironment.encryptionKey(prefix)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, fmt.Errorf("%sENCRYPTION_KEY or %sENCRYPTION_KEY_FILE is required for third-party grants", prefix, prefix)
	}
	grantKey, err := security.ThirdPartyGrantKey(key)
	if err != nil {
		return nil, fmt.Errorf("%sENCRYPTION_KEY: %w", prefix, err)
	}
	return security.NewKeyRing(grantKey)
}

// NewThirdPartyConnectKeyRingFromEnv derives the key ring of a third-party
// connect flow (connect.Config.KeyRing) from OAUTH_ENCRYPTION_KEY or
// OAUTH_ENCRYPTION_KEY_FILE. The key is required.
func NewThirdPartyConnectKeyRingFromEnv() (security.KeyRing, error) {
	return NewThirdPartyConnectKeyRingFromEnvWithPrefix("OAUTH_")
}

// NewThirdPartyConnectKeyRingFromEnvWithPrefix uses the caller's environment
// prefix.
func NewThirdPartyConnectKeyRingFromEnvWithPrefix(prefix string) (security.KeyRing, error) {
	key, err := processEnvironment.encryptionKey(prefix)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, fmt.Errorf("%sENCRYPTION_KEY or %sENCRYPTION_KEY_FILE is required for third-party connect flows", prefix, prefix)
	}
	connectKey, err := security.ThirdPartyConnectKey(key)
	if err != nil {
		return nil, fmt.Errorf("%sENCRYPTION_KEY: %w", prefix, err)
	}
	return security.NewKeyRing(connectKey)
}

// ThirdPartyClient is an OAuth client of this server at a third-party
// authorization server, such as a GitHub App, whose grants the server holds
// for each person.
type ThirdPartyClient struct {
	// Name is the client registration's name (thirdparty.ClientRegistration):
	// the Client of its grants' keys and one path segment of its connect URL,
	// <issuer>/connect/<Name>, and redirection endpoint,
	// <issuer>/connect/<Name>/callback. It stays when the client ID changes:
	// grants are bound to the client ID their provider reports
	// (providers.OAuthClientProvider), so a grant of the previous client is
	// deleted and the person authorizes again. Use a new name when the
	// authorization server changes. Required.
	Name string
	// DisplayName names the third party to people, such as "GitHub".
	DisplayName string
	// NewProvider builds the client's provider with its redirection endpoint,
	// such as providers/github with github.Config.RedirectURL. Required.
	NewProvider func(redirectURL string) (providers.Provider, error)
}

// ThirdPartyGrantsSettings configures the third-party grants this server
// holds and the connect flow that asks people for them.
type ThirdPartyGrantsSettings struct {
	// ResourceName names this server to people on the connect pages: its
	// protected resource metadata's resource_name (RFC 9728 section 2).
	// Required.
	ResourceName string
	// Clients are the server's OAuth clients at third parties. At least one
	// is required.
	Clients []ThirdPartyClient
	// OnGrantSaved is connect.Config.OnGrantSaved. Optional.
	OnGrantSaved func(ctx context.Context, key thirdparty.GrantKey)
}

// RegisterThirdPartyGrants serves on mux the connect flow (package
// thirdparty/connect) of each of settings' clients below the server's issuer,
// and returns the grants. Grants are kept in the storage of the server's
// tokens (ThirdPartyGrantStore), so every replica reads them. The grant and
// connect key rings are derived from OAUTH_ENCRYPTION_KEY or
// OAUTH_ENCRYPTION_KEY_FILE, which is required.
//
// To use a person's grant, key it by the verified caller:
// thirdparty.GrantKey{Owner: Server.SubjectIdentifier(user), Client: name}.
// Grants.Token returns an *thirdparty.AuthorizationRequiredError with the
// connect URL when the person has not authorized the client, and
// Grants.TokenRejected answers a token the third party refused.
//
// The connect URL signs the person in at the server's own authorization
// server (Server.StartIdentityFlow), so a runtime without one
// (server.Config.DisableAuthorizationServer) is refused with
// server.ErrAuthorizationServerDisabled.
func (r *Runtime) RegisterThirdPartyGrants(mux *http.ServeMux, settings ThirdPartyGrantsSettings) (*thirdparty.Grants, error) {
	if r.Server.Config.DisableAuthorizationServer {
		return nil, fmt.Errorf("oauthconfig: third-party grants sign people in at the server's own authorization server: %w", server.ErrAuthorizationServerDisabled)
	}
	if len(settings.Clients) == 0 {
		return nil, errors.New("oauthconfig: third-party grants need at least one client")
	}
	issuer, err := url.Parse(r.issuer)
	if err != nil {
		return nil, fmt.Errorf("oauthconfig: third-party grants need the server's issuer: %w", err)
	}
	grantRing, err := NewThirdPartyGrantKeyRingFromEnv()
	if err != nil {
		return nil, err
	}
	connectRing, err := NewThirdPartyConnectKeyRingFromEnv()
	if err != nil {
		return nil, err
	}
	auditor := security.NewAuditor(r.logger, true)
	flow, err := connect.New(connect.Config{
		Issuer:       issuer,
		ResourceName: settings.ResourceName,
		Identity:     r.Server,
		KeyRing:      connectRing,
		Auditor:      auditor,
		OnGrantSaved: settings.OnGrantSaved,
		Logger:       r.logger,
	})
	if err != nil {
		return nil, err
	}
	registrations := make([]thirdparty.ClientRegistration, 0, len(settings.Clients))
	for _, client := range settings.Clients {
		if client.NewProvider == nil {
			return nil, fmt.Errorf("oauthconfig: third-party client %q needs a provider", client.Name)
		}
		redirectURL, err := flow.RedirectURL(client.Name)
		if err != nil {
			return nil, err
		}
		provider, err := client.NewProvider(redirectURL)
		if err != nil {
			return nil, fmt.Errorf("oauthconfig: third-party client %q: %w", client.Name, err)
		}
		registrations = append(registrations, thirdparty.ClientRegistration{Name: client.Name, Provider: provider, DisplayName: client.DisplayName})
	}
	grants, err := thirdparty.NewGrants(thirdparty.GrantsConfig{
		Store:               r.ThirdPartyGrantStore(),
		KeyRing:             grantRing,
		ClientRegistrations: registrations,
		Auditor:             auditor,
		ConnectURL:          flow.URL,
	})
	if err != nil {
		return nil, err
	}
	if err := flow.Handle(mux, grants); err != nil {
		return nil, err
	}
	return grants, nil
}
