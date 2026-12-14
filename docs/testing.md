# Testing a server with `oauthtest`

`oauthtest` runs a fake OpenID Provider shaped like Dex on a private
management cluster, so a server's tests go through the same validation path
as production: discovery and the JWKS over TLS with the provider's own CA, on
a hostname that resolves to an RFC 1918 address, through mcp-oauth's guarded
dialers.

```go
func TestForwardedIDToken(t *testing.T) {
	idp := oauthtest.New(t)

	env := idp.Env() // OAUTH_* trusting idp as Dex and its ID tokens for oauthtest.ClientID
	runtime, cleanup, err := oauthconfig.Setup(oauthtest.Settings(t, env))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cleanup(context.WithoutCancel(t.Context())) })

	token := idp.IDToken(t, []string{oauthtest.ClientID}, nil)
	// Send token as the bearer to runtime.Handler.ValidateToken(...).
}
```

- `IDToken` issues typ `JWT`, `AccessToken` issues typ `at+jwt` (RFC 9068) and
  `IDJAG` issues an Identity Assertion JWT Authorization Grant (typ
  `oauth-id-jag+jwt`) for a Resource Authorization Server's issuer and a
  client ID, with a fresh `jti`. All carry `oauthtest.Subject` and the
  `Email`, `Name` and `Group` profile; the claims argument replaces any of
  them, registered claims included. A server exchanges an `IDJAG` for an
  access token when `IdPAuthorizationServers` lists the provider in
  `OAUTH_IDP_AUTHORIZATION_SERVERS` (see `TestIDJAG` in `oauthtest_test.go`).
- `WithJWKSOnKeysHost` advertises the JWKS on `oauthtest.KeysHost`, a private
  host other than the issuer's, which the server refuses until it is listed in
  `OAUTH_ALLOW_PRIVATE_IP_JWKS_HOSTS`.
- `TrustedIssuers` returns an `OAUTH_TRUSTED_ISSUERS` value for the provider;
  extra keys such as `openIDProvider` or `allowPrivateIPJWKSHosts` go in its
  last argument.
- `Settings` unsets every inherited `OAUTH_*` variable that the map does not
  set, so the CI environment does not leak into the test.

A test using `New` cannot be parallel: it sets environment variables and
replaces `net.DefaultResolver` until the test ends. `New` skips the test on a
machine without an RFC 1918 IPv4 address, since mcp-oauth never fetches a
JWKS from loopback.
