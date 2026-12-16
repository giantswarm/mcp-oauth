package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/giantswarm/mcp-oauth/internal/privateaddr/privateaddrtest"
	"github.com/giantswarm/mcp-oauth/internal/proxytunnel"
	"github.com/giantswarm/mcp-oauth/internal/proxytunnel/proxytunneltest"
)

const (
	errPrivateIP  = "private/internal IP"
	errListedHost = "a private-IP host list does not allow"
)

// TestValidateAndSanitizeMetadataURL_AllowedPrivateHosts covers the listed /
// unlisted / global-bool combinations of the CIMD private-IP allowance. Both
// "localhost" and "127.0.0.1" resolve to loopback without a DNS server;
// LoopbackAsPrivate lets loopback stand in for a private address.
func TestValidateAndSanitizeMetadataURL_AllowedPrivateHosts(t *testing.T) {
	tests := []struct {
		name           string
		url            string
		allowPrivateIP bool
		allowedHosts   []string
		checkListed    listedHostCheck
		wantErr        string
	}{
		{"listed private host is accepted", "https://localhost/client.json", false, []string{"localhost"}, privateaddrtest.LoopbackAsPrivate(isPrivateIP), ""},
		{"listed host matches case-insensitively with a trailing dot", "https://LocalHost./client.json", false, []string{"localhost"}, privateaddrtest.LoopbackAsPrivate(isPrivateIP), ""},
		{"listed host resolving to loopback is refused", "https://localhost/client.json", false, []string{"localhost"}, checkListedMetadataHost, errListedHost},
		{"unlisted private host is refused", "https://127.0.0.1/client.json", false, []string{"localhost"}, privateaddrtest.LoopbackAsPrivate(isPrivateIP), errPrivateIP},
		{"no allowance refuses the listed host", "https://localhost/client.json", false, nil, privateaddrtest.LoopbackAsPrivate(isPrivateIP), errPrivateIP},
		{"global bool accepts every private host", "https://127.0.0.1/client.json", true, nil, checkListedMetadataHost, ""},
		{"global bool and list accept an unlisted host", "https://127.0.0.1/client.json", true, []string{"localhost"}, checkListedMetadataHost, ""},
		{"global bool overrides the listed-host policy", "https://localhost/client.json", true, []string{"localhost"}, checkListedMetadataHost, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := validateAndSanitizeMetadataURL(tt.url, tt.allowPrivateIP, tt.allowedHosts, tt.checkListed)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.Empty(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.url, got)
		})
	}
}

// TestSSRFProtectedTransport_AllowedPrivateHosts pins the connection-time
// guard: the dialer lets a listed host reach a private address and still
// refuses an unlisted one, so DNS rebinding of an unlisted host stays covered.
// With the production policy a listed host that resolves to loopback is
// refused too.
func TestSSRFProtectedTransport_AllowedPrivateHosts(t *testing.T) {
	srv := newTLSServerWithFreshCert(t, http.NotFoundHandler())
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)

	transport := createSSRFProtectedTransport(false, []string{"localhost"}, nil, noProxy, privateaddrtest.LoopbackAsPrivate(isPrivateIP))

	conn, err := transport.Base.DialContext(t.Context(), "tcp", net.JoinHostPort("localhost", port))
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	_, err = transport.Base.DialContext(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", port))
	require.ErrorContains(t, err, errPrivateIP)

	production := createSSRFProtectedTransport(false, []string{"localhost"}, nil, noProxy, checkListedMetadataHost)
	_, err = production.Base.DialContext(t.Context(), "tcp", net.JoinHostPort("localhost", port))
	require.ErrorContains(t, err, errListedHost)
}

// TestFetchClientMetadata_AllowedPrivateHostsAndRootCAs fetches a CIMD
// document from a loopback server whose certificate chains to its own CA: a
// listed host does not lift loopback, and the blanket fetch succeeds only with
// that CA configured.
func TestFetchClientMetadata_AllowedPrivateHostsAndRootCAs(t *testing.T) {
	srv := newTLSServerWithFreshCert(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("Traceparent"))
		assert.Empty(t, r.Header.Get("Baggage"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ClientMetadata{
			ClientID:                "https://" + r.Host + r.URL.Path,
			ClientName:              "Private Host Client",
			RedirectURIs:            []string{"https://app.example.com/callback"},
			GrantTypes:              []string{"authorization_code"},
			ResponseTypes:           []string{"code"},
			TokenEndpointAuthMethod: "none",
		})
	}))
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	byName := "https://" + net.JoinHostPort("localhost", u.Port()) + "/client.json"
	byIP := srv.URL + "/client.json"

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	fetch := func(t *testing.T, ctx context.Context, clientID string, cfg Config) (*ClientMetadata, error) {
		t.Helper()
		cfg.EnableClientIDMetadataDocuments = true
		s := &Server{
			Config:          &cfg,
			Logger:          slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError})),
			Instrumentation: testInstrumentation(t),
			Auditor:         testAuditor(),
		}
		md, _, err := s.fetchClientMetadata(ctx, clientID)
		return md, err
	}

	t.Run("listed host resolving to loopback is refused", func(t *testing.T) {
		_, err := fetch(t, t.Context(), byName, Config{
			AllowPrivateIPClientMetadataHosts: []string{"localhost"},
			ClientMetadataRootCAs:             pool,
		})
		require.ErrorContains(t, err, errListedHost)
	})

	t.Run("blanket without the pool fails certificate verification", func(t *testing.T) {
		_, err := fetch(t, t.Context(), byName, Config{AllowPrivateIPClientMetadata: true})
		require.ErrorContains(t, err, "certificate")
		require.NotContains(t, err.Error(), errPrivateIP)
	})

	t.Run("another private host is refused", func(t *testing.T) {
		_, err := fetch(t, t.Context(), byIP, Config{
			AllowPrivateIPClientMetadataHosts: []string{"localhost"},
			ClientMetadataRootCAs:             pool,
		})
		require.ErrorContains(t, err, errPrivateIP)
	})

	t.Run("global bool with the configured pool fetches any private host", func(t *testing.T) {
		previousPropagator := otel.GetTextMapPropagator()
		otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
		t.Cleanup(func() { otel.SetTextMapPropagator(previousPropagator) })
		recorder := tracetest.NewSpanRecorder()
		tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
		t.Cleanup(func() { require.NoError(t, tracerProvider.Shutdown(context.WithoutCancel(t.Context()))) })
		requestBaggage, err := baggage.Parse("visibility=internal")
		require.NoError(t, err)
		ctx, parent := tracerProvider.Tracer("test").Start(baggage.ContextWithBaggage(t.Context(), requestBaggage), "metadata fetch")
		defer parent.End()
		md, err := fetch(t, ctx, byIP, Config{
			AllowPrivateIPClientMetadata: true,
			ClientMetadataRootCAs:        pool,
		})
		require.NoError(t, err)
		require.Equal(t, "Private Host Client", md.ClientName)
		var httpSpans []sdktrace.ReadOnlySpan
		for _, span := range recorder.Ended() {
			if span.SpanKind() == trace.SpanKindClient {
				httpSpans = append(httpSpans, span)
			}
		}
		require.Len(t, httpSpans, 1)
		require.Equal(t, parent.SpanContext(), httpSpans[0].Parent())
	})
}

func noProxy(string, string, string) (*url.URL, error) { return nil, nil }

func proxyAlways(proxyURL *url.URL) proxytunnel.Selector {
	return func(string, string, string) (*url.URL, error) { return proxyURL, nil }
}

// TestSSRFProtectedTransport_TunnelsTheCheckedIPThroughTheProxy fetches over
// HTTPS through a CONNECT proxy: the proxy is asked for the validated IP, not
// the hostname, and TLS still verifies the hostname.
func TestSSRFProtectedTransport_TunnelsTheCheckedIPThroughTheProxy(t *testing.T) {
	srv := newTLSServerWithFreshCert(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("metadata"))
	}))
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	proxy := proxytunneltest.New(t, http.StatusOK)

	client := &http.Client{Transport: createSSRFProtectedTransport(false, []string{"localhost"}, pool, proxyAlways(proxy.URL()), privateaddrtest.LoopbackAsPrivate(isPrivateIP))}
	resp, err := client.Get("https://" + net.JoinHostPort("localhost", port) + "/client.json")
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, "metadata", string(body))

	// localhost may resolve to ::1 and 127.0.0.1; each checked address the
	// dialer tries is its own CONNECT, and none names the host.
	requests := proxy.Requests()
	require.NotEmpty(t, requests)
	for _, request := range requests {
		host, _, err := net.SplitHostPort(request.Host)
		require.NoError(t, err)
		require.True(t, net.ParseIP(host).IsLoopback(), "CONNECT target %q must be a checked IP", request.Host)
	}
}

// TestSSRFProtectedTransport_RefusesPrivateTargetBeforeTheProxy pins that the
// guard runs before any proxy is contacted.
func TestSSRFProtectedTransport_RefusesPrivateTargetBeforeTheProxy(t *testing.T) {
	proxy := proxytunneltest.New(t, http.StatusOK)
	transport := createSSRFProtectedTransport(false, nil, nil, proxyAlways(proxy.URL()), checkListedMetadataHost)

	_, err := transport.Base.DialContext(t.Context(), "tcp", net.JoinHostPort("localhost", "443"))
	require.ErrorContains(t, err, errPrivateIP)
	require.Empty(t, proxy.Requests())
}

// TestFetchClientMetadata_NeverFetchesJWKSURI pins that a jwks_uri inside a
// metadata document is not fetched, so an allowed metadata host cannot be
// used to reach another private host. The blanket allowance is used because
// it is the widest: what it does not fetch, a host list does not either.
func TestFetchClientMetadata_NeverFetchesJWKSURI(t *testing.T) {
	var jwksHits atomic.Int32
	jwks := newTLSServerWithFreshCert(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jwksHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	jwksURL, err := url.Parse(jwks.URL)
	require.NoError(t, err)

	for _, authMethod := range []string{"none", "private_key_jwt"} {
		t.Run(authMethod, func(t *testing.T) {
			srv := newTLSServerWithFreshCert(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				document := map[string]any{
					"client_id":                  "https://" + r.Host + r.URL.Path,
					"client_name":                "Client With Keys",
					"redirect_uris":              []string{"https://app.example.com/callback"},
					"token_endpoint_auth_method": authMethod,
					"jwks_uri":                   "https://" + net.JoinHostPort("localhost", jwksURL.Port()) + "/keys",
				}
				if authMethod == TokenEndpointAuthMethodPrivateKeyJWT {
					document["grant_types"] = []string{GrantTypeJWTBearer}
					document["token_endpoint_auth_signing_alg"] = SigningAlgorithmES256
				}
				_ = json.NewEncoder(w).Encode(document)
			}))
			u, err := url.Parse(srv.URL)
			require.NoError(t, err)
			pool := x509.NewCertPool()
			pool.AddCert(srv.Certificate())
			pool.AddCert(jwks.Certificate())

			s := &Server{
				Config: &Config{
					EnableClientIDMetadataDocuments:   true,
					AllowPrivateIPClientMetadata:      true,
					AllowPrivateIPClientMetadataHosts: []string{"localhost"},
					ClientMetadataRootCAs:             pool,
				},
				Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
				Instrumentation: testInstrumentation(t),
				Auditor:         testAuditor(),
			}
			md, _, err := s.fetchClientMetadata(t.Context(), "https://"+net.JoinHostPort("localhost", u.Port())+"/client.json")
			if authMethod == "none" {
				require.NoError(t, err)
				require.Equal(t, "Client With Keys", md.ClientName)
			} else {
				require.ErrorContains(t, err, "jwks_uri")
			}
			require.Zero(t, jwksHits.Load())
		})
	}
}

// TestMetadataFetchError_NamesPinningOnARefusedConnect pins the hint an
// operator gets when a proxy that allows by domain refuses the CONNECT to the
// checked IP.
func TestMetadataFetchError_NamesPinningOnARefusedConnect(t *testing.T) {
	proxy := proxytunneltest.New(t, http.StatusForbidden)
	client := &http.Client{Transport: createSSRFProtectedTransport(false, []string{"localhost"}, nil, proxyAlways(proxy.URL()), privateaddrtest.LoopbackAsPrivate(isPrivateIP))}
	_, err := client.Get("https://localhost:443/client.json")
	require.Error(t, err)

	fetchErr := metadataFetchError("https://localhost/client.json", err)
	require.ErrorContains(t, fetchErr, "proxy refused CONNECT")
	require.ErrorContains(t, fetchErr, "PreRegisteredClientIDMetadataDocuments")
	var refused *proxytunnel.ConnectRefusedError
	require.ErrorAs(t, fetchErr, &refused)

	plain := metadataFetchError("https://localhost/client.json", errors.New("connection reset"))
	require.NotContains(t, plain.Error(), "PreRegisteredClientIDMetadataDocuments")

	authRequired := metadataFetchError("https://localhost/client.json", &proxytunnel.ConnectRefusedError{
		Target: "127.0.0.1:443", StatusCode: http.StatusProxyAuthRequired, Status: "407 Proxy Authentication Required",
	})
	require.NotContains(t, authRequired.Error(), "PreRegisteredClientIDMetadataDocuments")
}
