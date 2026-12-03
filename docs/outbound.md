# Guarded outbound calls

The `outbound` package is the HTTP transport for calls to destinations that
someone other than the operator chooses: an organization's connector URL, the
authorization server that connector names, its token and JWKS endpoints, or a
client ID metadata document. mcp-oauth's own guarded clients (JWKS, token
exchange, client ID metadata documents) use the same transport.

```go
client, err := outbound.NewClient(outbound.Options{}, 30*time.Second)
if err != nil {
    return err
}
resp, err := client.Do(req)
if errors.Is(err, outbound.ErrRefusedDestination) {
    // An internal address, or plain http to a host that is not listed.
}
```

For a streaming response (SSE), pass a zero timeout and bound the request with
its context.

## What it refuses

- **Internal addresses**, after name resolution and at connect time, so DNS
  rebinding cannot pass: loopback, RFC 1918 and RFC 4193, link-local with the
  cloud metadata address, unspecified, shared address space and every other
  address that is not globally reachable, IPv4-mapped IPv6 forms included
  (an address behind the NAT64 prefix is checked as the IPv4 address it
  carries). The
  transport connects to exactly the addresses it checked. The full list is in
  [SECURITY_ARCHITECTURE.md](../SECURITY_ARCHITECTURE.md#blocked-ip-ranges).
- **Plain http** to a host that is not a listed private destination.
- **Credentials on a redirect to another origin.** Use `NewClient`, or set
  `outbound.CheckRedirect` on your own `http.Client`: net/http keeps custom
  headers such as `X-API-Key` on every redirect. Once the chain leaves the
  first origin (scheme, host and port), only `Accept`, `Accept-Encoding`,
  `Accept-Language`, `Cache-Control`, `Content-Type`, `Mcp-Protocol-Version`
  and `User-Agent` are kept (no `Referer`, whose query may carry a
  credential), and a 307 or 308 that would resend the request body is
  refused. The transport applies the same rule again, so cookie jar cookies
  and a client with its own redirect policy are covered too. A same-origin redirect keeps every header. A
  redirect to an internal address is refused like a direct call.

## Exceptions

`Options.PrivateHosts` is the platform-managed list of private destinations.
Each listed hostname may resolve to RFC 1918, RFC 4193 and RFC 6598 addresses
and may be reached over plain http. Loopback, link-local and unspecified
addresses stay refused. The private/shared exceptions also exclude known cloud
credential endpoints: Alibaba Cloud metadata (`100.100.100.200`), AWS EC2
metadata (`fd00:ec2::254`), EKS Pod Identity (`fd00:ec2::23`), and Google Cloud
metadata (`fd20:ce::254`). The IPv4 metadata address `169.254.169.254` and
IPv4 container credential endpoints in `169.254.0.0/16` are covered by the
link-local restriction. The list is empty by default. Hosts match
case-insensitively and ignore one trailing dot; there are no wildcards.

The endpoint addresses are documented by
[Alibaba Cloud](https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata/),
[AWS EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html),
[Amazon EKS](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-agent-setup.html),
and [Google Cloud](https://docs.cloud.google.com/compute/docs/metadata/overview).

## Proxies

The transport reads `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (and their
lowercase forms) when it is built:

- A proxied connection is a `CONNECT` tunnel to the checked IP, never to the
  hostname, so the proxy does not resolve the host again. The configured
  proxy's own address is the only address reached without a check.
- A host that `NO_PROXY` matches is dialed directly and keeps the full guard.
- The host is resolved locally, so the process needs DNS for its destinations.
- A proxy that admits destinations by domain name only refuses a `CONNECT` to
  an IP address. List such hosts in `NO_PROXY`.
- TLS runs end to end through the tunnel. A TLS-intercepting proxy needs an
  explicit opt-in: set `Options.InterceptingProxyCA` to its PEM-encoded CA.
  That proxy decrypts the traffic and sees every credential sent through it,
  and its CA is trusted for every destination of the transport and for the
  HTTPS proxy's own certificate. Proxy verification adds this CA to system
  roots; `Options.RootCAs` configures destination trust only. Without the
  option the system trust store (or `Options.RootCAs`) is used, and an
  intercepting proxy fails verification.
