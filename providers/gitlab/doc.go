// Package gitlab implements the OAuth provider interface for one GitLab
// instance, gitlab.com or a self-managed one. An MCP server uses it to hold a
// person's grant at that GitLab and call its API as them
// (oauthconfig.NewGitLabClient).
//
// The endpoints are GitLab's fixed paths below Config.URL, so nothing is
// discovered at start and a GitLab that is down does not keep the server from
// starting. An instance on its own port or below a base path needs only its
// URL; one with a private certificate authority needs an HTTPClient that
// trusts it (oidc.NewDefaultDialHTTPClient).
//
// # Tokens
//
// GitLab issues access tokens that expire after two hours and a refresh token
// it accepts once: refreshing invalidates both, so the caller stores the
// returned pair. RevokeToken with the refresh token ends both.
//
// # Scopes
//
// The default scope is read_user, which identifies the person. An application
// that reads repositories through the API needs read_api. GitLab grants no
// scope the application was not registered with.
//
// # Security considerations
//
// The client secret, authorization codes and tokens are sent to Config.URL
// only: every redirect is refused, since a redirected POST repeats its body at
// the new location.
//
// UserInfo.EmailVerified is always false: an administrator can create
// accounts with any address, and GitLab's API does not tell them apart. Do not
// link accounts by the email of a GitLab user.
package gitlab
