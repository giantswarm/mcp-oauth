package providers

// OAuthClientProvider is an optional interface for a provider that knows the
// client_id it uses at its authorization server.
type OAuthClientProvider interface {
	Provider

	// OAuthClientID returns the OAuth client_id the provider sends to its
	// authorization server.
	OAuthClientID() string
}

// OAuthClientIDOf returns the client_id of a provider that implements
// OAuthClientProvider, or the empty string otherwise.
func OAuthClientIDOf(p Provider) string {
	if c, ok := p.(OAuthClientProvider); ok {
		return c.OAuthClientID()
	}
	return ""
}
