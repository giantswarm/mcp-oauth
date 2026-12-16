// Package egress is the guarded outbound transport that the public outbound
// package and mcp-oauth's own guarded clients (JWKS, token exchange, CIMD)
// share, so their address policy, proxy handling and redirect rule cannot
// drift apart.
//
// The dialer resolves the host, refuses every address that is not globally
// reachable, and connects to exactly the addresses it checked: directly, or
// through the proxy the environment names for the host with a CONNECT tunnel
// to the checked IP. The proxy never resolves the host again, so DNS
// rebinding cannot pass, and the only address reached without a check is the
// configured proxy's own.
package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"code.dny.dev/ssrf"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/propagation"

	"github.com/giantswarm/mcp-oauth/internal/privateaddr"
	"github.com/giantswarm/mcp-oauth/internal/proxytunnel"
)

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"

	defaultDialTimeout = 10 * time.Second
	maxRedirects       = 10
)

// ErrRefusedDestination marks a request or connection the guard refused.
var ErrRefusedDestination = errors.New("host resolves to a restricted address")

// guardian refuses every address that is not globally reachable: the IANA
// special-purpose IPv4 ranges (loopback, RFC 1918, link-local with the cloud
// metadata address, unspecified, CGNAT, multicast, ...), everything outside
// the IPv6 global unicast range, and the special-purpose ranges inside it.
var guardian = ssrf.New(ssrf.WithAnyPort())

// nat64 is the well-known NAT64 prefix (RFC 6052), through which an
// IPv6-only cluster with DNS64 reaches every IPv4 destination.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Restricted reports whether ip is an address the guard refuses. An IPv4
// address in IPv6 form, IPv4-mapped or behind the NAT64 prefix, is checked as
// the IPv4 address it carries, so 64:ff9b::808:808 is allowed and
// 64:ff9b::a9fe:a9fe (the metadata address) is refused.
func Restricted(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if nat64.Contains(addr) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	return guardian.SafeAddr(addr) != nil
}

// Policy controls destination access and proxy selection and trust for a guarded dial.
type Policy struct {
	// AllowPrivateAddresses lifts the address check for every host. The
	// proxy handling is unchanged.
	AllowPrivateAddresses bool

	// PrivateHosts are hostnames that may resolve to RFC 1918, RFC 4193 and RFC 6598
	// addresses. Loopback, link-local and unspecified stay refused for them.
	PrivateHosts []string

	// CheckListed decides whether a listed host may be reached at the
	// addresses it resolved to. nil applies privateaddr.CheckListedHost with
	// Restricted. Tests replace it to let loopback stand in for a private
	// address.
	CheckListed func(host string, ips []net.IP) error

	// ProxyFor selects the proxy for a connection. nil reads HTTP_PROXY,
	// HTTPS_PROXY and NO_PROXY from the environment once.
	ProxyFor proxytunnel.Selector

	// ProxyRootCAs verifies an HTTPS proxy's certificate, separately from
	// destination trust. nil uses the system pool.
	ProxyRootCAs *x509.CertPool
}

// DialContext returns a DialContext that applies policy to every connection.
// The proxy is chosen for the request's scheme when the dial comes from a
// Transport, and for https otherwise.
func DialContext(dialer *net.Dialer, policy Policy) func(ctx context.Context, network, addr string) (net.Conn, error) {
	listed := privateaddr.NewHostSet(policy.PrivateHosts)
	checkListed := policy.CheckListed
	if checkListed == nil {
		checkListed = func(host string, ips []net.IP) error {
			return privateaddr.CheckListedHost(host, ips, Restricted)
		}
	}
	proxyFor := policy.ProxyFor
	if proxyFor == nil {
		proxyFor = proxytunnel.FromEnvironment()
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("DNS resolution failed for %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses found for %q", host)
		}

		if err := checkAddresses(policy.AllowPrivateAddresses, listed.Contains(host), checkListed, host, ips); err != nil {
			return nil, err
		}

		proxyURL, err := proxyFor(schemeFrom(ctx), host, port)
		if err != nil {
			return nil, fmt.Errorf("failed to select a proxy for %q: %w", host, err)
		}
		conn, err := proxytunnel.DialEach(ctx, dialer, network, proxyURL, ips, port, policy.ProxyRootCAs)
		if err != nil {
			return nil, fmt.Errorf("failed to connect to %q: %w", host, err)
		}
		return conn, nil
	}
}

// checkAddresses checks every address before the first connection attempt,
// so a host that resolves to one public and one internal address is refused.
func checkAddresses(allowAll, listed bool, checkListed func(string, []net.IP) error, host string, ips []net.IP) error {
	switch {
	case allowAll:
		return nil
	case listed:
		if err := checkListed(host, ips); err != nil {
			return fmt.Errorf("%w: %w", ErrRefusedDestination, err)
		}
		return nil
	}
	for _, ip := range ips {
		if Restricted(ip) {
			return fmt.Errorf("%w: %q resolves to private/internal IP %s", ErrRefusedDestination, host, ip)
		}
	}
	return nil
}

type schemeKey struct{}

// schemeFrom is the scheme of the request a dial serves; https when unknown.
func schemeFrom(ctx context.Context) string {
	if scheme, ok := ctx.Value(schemeKey{}).(string); ok {
		return scheme
	}
	return schemeHTTPS
}

// Options configures a Transport.
type Options struct {
	Policy

	// DisablePropagation disables automatic injection of telemetry headers.
	DisablePropagation bool

	// RootCAs is the pool destination certificates are verified against; nil
	// uses the system pool.
	RootCAs *x509.CertPool

	// DialTimeout bounds each connection set-up; zero means 10 seconds.
	DialTimeout time.Duration

	// ResponseHeaderTimeout, when non-zero, bounds the wait for response
	// headers. Leave it zero for streaming endpoints.
	ResponseHeaderTimeout time.Duration

	// MaxIdleConns caps idle connections across all hosts; zero means 100.
	MaxIdleConns int
}

// Transport is the guarded http.RoundTripper. It sends https requests, and
// plain http only to a listed private host or with AllowPrivateAddresses.
type Transport struct {
	// Base is the underlying transport, whose DialContext applies the policy.
	Base *http.Transport

	initialOriginTransport      http.RoundTripper
	transportWithoutPropagation http.RoundTripper

	plainHTTP         privateaddr.HostSet
	plainHTTPAnywhere bool
}

// NewTransport returns a Transport for opts.
func NewTransport(opts Options) *Transport {
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	maxIdleConns := opts.MaxIdleConns
	if maxIdleConns <= 0 {
		maxIdleConns = 100
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	base := &http.Transport{
		DialContext:           DialContext(dialer, opts.Policy),
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: opts.ResponseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          maxIdleConns,
		IdleConnTimeout:       90 * time.Second,
	}
	if opts.RootCAs != nil {
		base.TLSClientConfig = &tls.Config{RootCAs: opts.RootCAs, MinVersion: tls.VersionTLS12}
	}
	transportWithoutPropagation := otelhttp.NewTransport(base, otelhttp.WithPropagators(propagation.NewCompositeTextMapPropagator()))
	initialOriginTransport := transportWithoutPropagation
	if !opts.DisablePropagation {
		initialOriginTransport = otelhttp.NewTransport(base)
	}
	return &Transport{
		Base:                        base,
		initialOriginTransport:      initialOriginTransport,
		transportWithoutPropagation: transportWithoutPropagation,
		plainHTTP:                   privateaddr.NewHostSet(opts.PrivateHosts),
		plainHTTPAnywhere:           opts.AllowPrivateAddresses,
	}
}

// RoundTrip refuses a scheme the policy does not allow, applies the
// cross-origin redirect rule (see CheckRedirect) and sends the rest through
// the guarded dialer. The redirect rule is applied here as well as in
// CheckRedirect: here it sees the request after the client has added its
// cookie jar's cookies, and it holds for a client whose CheckRedirect is not
// this package's.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch req.URL.Scheme {
	case schemeHTTPS:
	case schemeHTTP:
		if !t.plainHTTPAnywhere && !t.plainHTTP.Contains(req.URL.Hostname()) {
			closeBody(req)
			return nil, fmt.Errorf("%w: plain http to %q: only https is allowed for a host that is not a listed private destination", ErrRefusedDestination, req.URL.Hostname())
		}
	default:
		closeBody(req)
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrRefusedDestination, req.URL.Scheme)
	}
	ctx := context.WithValue(req.Context(), schemeKey{}, req.URL.Scheme)
	if !redirectChainLeftOrigin(req) {
		return t.initialOriginTransport.RoundTrip(req.WithContext(ctx))
	}
	if hasBody(req) {
		closeBody(req)
		return nil, errResendBody(req)
	}
	stripped := req.Clone(ctx)
	stripCrossOriginHeaders(stripped.Header)
	return t.transportWithoutPropagation.RoundTrip(stripped)
}

// redirectChainLeftOrigin reports whether req is a redirect and the chain that led to
// it, req included, left the first request's origin. net/http links each
// redirected request to the response that caused it.
func redirectChainLeftOrigin(req *http.Request) bool {
	urls := []*url.URL{req.URL}
	for r := req; r.Response != nil && r.Response.Request != nil; r = r.Response.Request {
		urls = append(urls, r.Response.Request.URL)
	}
	first := urls[len(urls)-1]
	for _, u := range urls[:len(urls)-1] {
		if !sameOrigin(u, first) {
			return true
		}
	}
	return false
}

func hasBody(req *http.Request) bool {
	return req.Body != nil && req.Body != http.NoBody
}

func errResendBody(req *http.Request) error {
	return fmt.Errorf("refusing to resend a %s request body on a redirect to another origin %q", req.Method, req.URL.Redacted())
}

func stripCrossOriginHeaders(header http.Header) {
	for name := range header {
		if !keptAcrossOrigins[http.CanonicalHeaderKey(name)] {
			delete(header, name)
		}
	}
}

// CloseIdleConnections closes the idle connections of the underlying transport.
func (t *Transport) CloseIdleConnections() { t.Base.CloseIdleConnections() }

func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// keptAcrossOrigins are the request headers a redirect to another origin
// keeps. Every other header, among them Authorization, Cookie,
// Proxy-Authorization, Mcp-Session-Id, any custom credential header such as
// X-API-Key, and Referer (which would carry a credential in the previous
// URL's query), is dropped.
var keptAcrossOrigins = map[string]bool{
	"Accept":               true,
	"Accept-Encoding":      true,
	"Accept-Language":      true,
	"Cache-Control":        true,
	"Content-Type":         true,
	"Mcp-Protocol-Version": true,
	"User-Agent":           true,
}

// CheckRedirect is the http.Client redirect policy of the guarded clients.
// net/http copies the first request's headers onto every redirect and drops
// only Authorization, Cookie and WWW-Authenticate, and only when the host
// leaves the original domain. CheckRedirect instead drops every header but
// keptAcrossOrigins as soon as the chain has left the first request's origin
// (scheme, host and port), and refuses to resend a request body (307, 308)
// to another origin, whatever the method. Same-origin redirects keep all
// headers. The chain stops after 10 redirects. The Transport applies the
// same rule again after the client has added cookie jar cookies. The
// redirect target is dialed through the same guard as the first request, so
// a redirect to an internal address is refused there.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if !redirectChainLeftOrigin(req) {
		return nil
	}
	if hasBody(req) {
		return errResendBody(req)
	}
	stripCrossOriginHeaders(req.Header)
	return nil
}

// sameOrigin compares scheme, host and effective port (RFC 6454).
func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && privateaddr.HostKey(a.Hostname()) == privateaddr.HostKey(b.Hostname()) && effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == schemeHTTP {
		return "80"
	}
	return "443"
}
