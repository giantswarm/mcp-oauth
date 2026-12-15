# Browser callback failures

The provider callback is a browser endpoint, separate from the OAuth token endpoint. Its local JSON error codes describe the callback request; an upstream token endpoint's `invalid_grant` is not forwarded as this server's token response.

| Failure | HTTP response | Recovery |
|---------|---------------|----------|
| Missing, expired or consumed state; wrong browser binding | 400 `invalid_request` | Start a new sign-in |
| Missing or different `iss`, for a provider whose authorization server identifies itself ([RFC 9207 §2.4](https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4)) | 400 `invalid_request`, before the response's `error` or `code` is used; the client is not redirected to | Start a new sign-in; repeated failures mean a mix-up attempt or a wrong provider configuration |
| Provider rejects an invalid or expired authorization code | 400 `invalid_request` | Start a new sign-in |
| Provider timeout, network failure, 429 or 5xx; transient state or token storage failure | 503 with `Retry-After` | Wait, then start a new sign-in |
| Provider configuration error or unexpected internal failure | 500 `server_error` | Correct the server or provider configuration |

A provider reports the issuer its authorization responses carry through `providers.IssuerIdentificationProvider`, as `providers/github` does (`https://github.com/login/oauth`, whose metadata sets `authorization_response_iss_parameter_supported`). A provider that does not implement it, such as Dex, gets no `iss` check.

A callback may already have consumed its state or provider code before a dependency fails. Retrying that callback URL is therefore not a supported recovery mechanism. No downstream authorization code is returned on failure.

The same outage handling applies when account consent is needed after the provider callback and when consent approval finishes authorization. HTTP metrics identify the endpoint and method that handled the request.

Error responses, callback audit events and recorded trace errors use fixed descriptions and reason codes. Provider response bodies, error descriptions, browser state and stored credentials are not copied into them.
