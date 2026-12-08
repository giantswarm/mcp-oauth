// Package github implements the OAuth provider interface for GitHub OAuth Apps
// and for GitHub Apps acting as the user. It supports user authentication,
// token exchange, refresh, revocation, and access to GitHub APIs.
//
// GitHub OAuth differs from OIDC providers in several key ways:
//   - No OIDC discovery: Endpoints are hardcoded (not dynamically discovered)
//   - Token expiry depends on the application: GitHub Apps with expiring user
//     access tokens issue 8-hour access tokens and a 6-month refresh token,
//     which GitHub accepts once (RefreshToken); OAuth Apps, and GitHub Apps
//     that opt out of expiration, issue access tokens that don't expire and
//     no refresh token
//   - Revocation: RevokeToken deletes one access token; RevokeGrant deletes
//     the user's authorization of the application and all of its tokens
//   - Email privacy: User emails may be private, requiring a separate API call
//
// # Default Scopes
//
// When no custom scopes are provided, the provider uses:
//   - user:email: Read user email addresses (required for UserInfo.Email)
//   - read:user: Read user profile data
//
// # Organization Access Control
//
// The provider supports restricting authentication to members of specific GitHub
// organizations. When AllowedOrganizations is configured:
//   - The "read:org" scope is automatically added if not present
//   - User membership is validated on every token validation
//   - Users not in allowed organizations receive an access denied error
//
// # Security Considerations
//
// GitHub tokens don't expire by default, making secure storage critical.
// Use the library's encryption features (security package) for token storage.
// Consider implementing periodic token rotation or user re-authentication.
//
// RevokeToken deletes a single token through GitHub's app-token API using the
// configured client ID and secret. It preserves the user's application grant,
// refuses redirects, and returns failures without including response bodies.
// See https://docs.github.com/en/rest/apps/oauth-applications#delete-an-app-token.
//
// # Rate Limiting
//
// GitHub API has rate limits (5,000 requests/hour for authenticated requests).
// The provider handles 403 rate limit responses gracefully, but high-volume
// applications should implement their own rate limiting.
//
// # Example Usage
//
//	provider, err := github.NewProvider(&github.Config{
//	    ClientID:     os.Getenv("GITHUB_CLIENT_ID"),
//	    ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET"),
//	    RedirectURL:  "http://localhost:8080/oauth/callback",
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// With organization restriction
//	provider, err := github.NewProvider(&github.Config{
//	    ClientID:             os.Getenv("GITHUB_CLIENT_ID"),
//	    ClientSecret:         os.Getenv("GITHUB_CLIENT_SECRET"),
//	    RedirectURL:          "http://localhost:8080/oauth/callback",
//	    AllowedOrganizations: []string{"giantswarm"},
//	})
package github
