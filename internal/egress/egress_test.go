package egress_test

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/giantswarm/mcp-oauth/internal/egress"
	"github.com/giantswarm/mcp-oauth/internal/privateaddr"
	"github.com/giantswarm/mcp-oauth/internal/privateaddr/privateaddrtest"
	"github.com/giantswarm/mcp-oauth/internal/proxytunnel/proxytunneltest"
)

// TestRestricted pins the address classes the guard refuses for an unlisted
// host, and that a listed private destination gains RFC 1918, RFC 4193 and RFC 6598
// only: never loopback, link-local (the metadata address), unspecified or
// another special-purpose range.
func TestRestricted(t *testing.T) {
	for _, tt := range []struct {
		addr     string
		unlisted bool // reachable by an unlisted host
		listed   bool // reachable by a listed private destination
	}{
		{"8.8.8.8", true, true},
		{"2001:4860:4860::8888", true, true},
		{"::ffff:8.8.8.8", true, true},
		{"100.128.0.1", true, true},
		{"10.0.0.1", false, true},
		{"172.16.0.1", false, true},
		{"192.168.1.1", false, true},
		{"fd00::1", false, true},
		{"::ffff:10.0.0.1", false, true},
		{"127.0.0.1", false, false},
		{"::1", false, false},
		{"::ffff:127.0.0.1", false, false},
		{"169.254.169.254", false, false},
		{"::ffff:169.254.169.254", false, false},
		{"fe80::1", false, false},
		{"0.0.0.0", false, false},
		{"::", false, false},
		{"100.64.0.0", false, true},
		{"100.64.0.1", false, true},
		{"100.127.255.255", false, true},
		{"::ffff:100.64.0.1", false, true},
		{"100.100.100.200", false, false},
		{"::ffff:100.100.100.200", false, false},
		{"fd00:ec2::254", false, false},
		{"fd00:ec2::23", false, false},
		{"fd20:ce::254", false, false},
		{"64:ff9b::808:808", true, true},
		{"64:ff9b::7f00:1", false, false},
		{"64:ff9b::a9fe:a9fe", false, false},
		{"2002:7f00:1::", false, false},
		{"224.0.0.1", false, false},
		{"255.255.255.255", false, false},
	} {
		t.Run(tt.addr, func(t *testing.T) {
			ip := net.ParseIP(tt.addr)
			require.Equal(t, tt.unlisted, !egress.Restricted(ip))
			require.Equal(t, tt.listed, privateaddr.CheckListedHost("gateway.internal", []net.IP{ip}, egress.Restricted) == nil)
		})
	}
}

// listedLocalhost is a policy in which "localhost" stands for a listed
// private destination (loopback accepted as private) and every other host,
// 127.0.0.1 included, gets the production guard.
func listedLocalhost(proxyFor func(scheme, host, port string) (*url.URL, error)) egress.Options {
	if proxyFor == nil {
		proxyFor = func(string, string, string) (*url.URL, error) { return nil, nil }
	}
	return egress.Options{Policy: egress.Policy{
		PrivateHosts: []string{"localhost"},
		CheckListed:  privateaddrtest.LoopbackAsPrivate(egress.Restricted),
		ProxyFor:     proxyFor,
	}}
}

func guardedClient(opts egress.Options) *http.Client {
	return &http.Client{Transport: egress.NewTransport(opts), CheckRedirect: egress.CheckRedirect}
}

// localhostURL is srv's URL with the host spelled "localhost".
func localhostURL(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)
	return srv.URL[:strings.Index(srv.URL, "://")+3] + net.JoinHostPort("localhost", port)
}

// TestTransportRefusesInternalDestinations pins that an internal address is
// refused at connect time, directly and through a redirect from an allowed
// origin, and that the internal server is never reached.
func TestTransportRefusesInternalDestinations(t *testing.T) {
	var internalHits atomic.Int32
	internal := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		internalHits.Add(1)
	}))
	t.Cleanup(internal.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/secret", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	client := guardedClient(listedLocalhost(nil))

	_, err := client.Get(internal.URL + "/secret")
	require.ErrorIs(t, err, egress.ErrRefusedDestination)
	require.ErrorContains(t, err, "resolves to private/internal IP")

	_, err = client.Get(localhostURL(t, redirector) + "/start")
	require.ErrorIs(t, err, egress.ErrRefusedDestination)
	require.ErrorContains(t, err, "resolves to private/internal IP")

	require.Zero(t, internalHits.Load())
}

// TestTransportSendsPlainHTTPOnlyToListedHosts pins that an unlisted host is
// reached over https only, before any connection is made.
func TestTransportSendsPlainHTTPOnlyToListedHosts(t *testing.T) {
	client := guardedClient(listedLocalhost(func(string, string, string) (*url.URL, error) {
		t.Fatal("no connection may be attempted")
		return nil, nil
	}))
	_, err := client.Get("http://public.example.com/")
	require.ErrorIs(t, err, egress.ErrRefusedDestination)
	require.ErrorContains(t, err, "plain http")
}

// TestCheckRedirectDropsCredentialsAcrossOrigins pins that no credential
// header reaches another origin, that a same-origin redirect keeps them, and
// that a request body is not resent to another origin.
func TestCheckRedirectDropsCredentialsAcrossOrigins(t *testing.T) {
	received := make(chan http.Header, 1)
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
	}))
	t.Cleanup(target.Close)
	targetURL := localhostURL(t, target)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/landing", http.StatusFound)
		case "/landing":
			received <- r.Header.Clone()
		case "/cross":
			http.Redirect(w, r, targetURL+"/landing", http.StatusFound)
		case "/cross-post":
			http.Redirect(w, r, targetURL+"/landing", http.StatusTemporaryRedirect)
		}
	}))
	t.Cleanup(origin.Close)
	originURL := localhostURL(t, origin)

	client := guardedClient(listedLocalhost(nil))
	send := func(method, path string) error {
		req, err := http.NewRequestWithContext(t.Context(), method, originURL+path, bytes.NewReader([]byte("subject_token=secret")))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer secret")
		req.Header.Set("Cookie", "session=secret")
		req.Header.Set("X-API-Key", "secret")
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}

	require.NoError(t, send(http.MethodGet, "/same"))
	header := <-received
	require.Equal(t, "Bearer secret", header.Get("Authorization"))
	require.Equal(t, "secret", header.Get("X-API-Key"))
	require.Equal(t, "session=secret", header.Get("Cookie"))

	require.NoError(t, send(http.MethodGet, "/cross"))
	header = <-received
	require.Empty(t, header.Get("Authorization"))
	require.Empty(t, header.Get("X-API-Key"))
	require.Empty(t, header.Get("Cookie"))
	require.Empty(t, header.Get("Referer"))
	require.Equal(t, "application/json", header.Get("Accept"))

	for _, method := range []string{http.MethodPost, http.MethodGet} {
		err := send(method, "/cross-post")
		require.ErrorContains(t, err, "refusing to resend a "+method+" request body")
	}
	select {
	case <-received:
		t.Fatal("the other origin must not receive the request")
	default:
	}
}

// TestTransportDropsCredentialsWithoutCheckRedirect pins that the transport
// applies the cross-origin rule itself: to cookie jar cookies, which the
// client adds after CheckRedirect, and for a client without this package's
// CheckRedirect, here on a redirect that changes only the scheme.
func TestTransportDropsCredentialsWithoutCheckRedirect(t *testing.T) {
	received := make(chan http.Header, 1)
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
	}))
	t.Cleanup(target.Close)
	targetURL := localhostURL(t, target)

	t.Run("cookies and trace propagation after leaving the first origin", func(t *testing.T) {
		propagator := otel.GetTextMapPropagator()
		otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
		t.Cleanup(func() { otel.SetTextMapPropagator(propagator) })
		recorder := tracetest.NewSpanRecorder()
		tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
		t.Cleanup(func() { require.NoError(t, tracerProvider.Shutdown(context.WithoutCancel(t.Context()))) })
		privateBaggage, err := baggage.Parse("visibility=internal")
		require.NoError(t, err)
		ctx, parent := tracerProvider.Tracer("test").Start(baggage.ContextWithBaggage(t.Context(), privateBaggage), "outbound request")
		defer parent.End()
		originHeaders := make(chan http.Header, 3)
		redirectHeaders := make(chan http.Header, 1)
		returnURL := make(chan string, 1)
		redirect := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			redirectHeaders <- request.Header.Clone()
			http.Redirect(writer, request, <-returnURL, http.StatusFound)
		}))
		t.Cleanup(redirect.Close)
		redirectURL := localhostURL(t, redirect)
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originHeaders <- r.Header.Clone()
			switch r.URL.Path {
			case "/login":
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "secret", HttpOnly: true, SameSite: http.SameSiteStrictMode}) //nolint:gosec // plain-http test server: a Secure cookie would never be sent
				http.Redirect(w, r, "/continue", http.StatusFound)
			case "/continue":
				http.Redirect(w, r, redirectURL+"/landing", http.StatusFound)
			case "/return":
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(origin.Close)
		originURL := localhostURL(t, origin)
		returnURL <- originURL + "/return"
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		client := guardedClient(listedLocalhost(nil))
		client.Jar = jar

		request, err := http.NewRequestWithContext(ctx, http.MethodGet, originURL+"/login", nil)
		require.NoError(t, err)
		resp, err := client.Do(request)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Len(t, originHeaders, 3)
		require.Len(t, redirectHeaders, 1)
		for range 2 {
			headers := <-originHeaders
			require.NotEmpty(t, headers.Get("Traceparent"))
			require.Equal(t, "visibility=internal", headers.Get("Baggage"))
		}
		for _, headers := range []http.Header{<-redirectHeaders, <-originHeaders} {
			require.Empty(t, headers.Get("Cookie"))
			require.Empty(t, headers.Get("Traceparent"))
			require.Empty(t, headers.Get("Baggage"))
		}
		spans := recorder.Ended()
		require.Len(t, spans, 4)
		for _, span := range spans {
			require.Equal(t, parent.SpanContext(), span.Parent())
		}
	})

	t.Run("scheme change under the default redirect policy", func(t *testing.T) {
		_, port, err := net.SplitHostPort(target.Listener.Addr().String())
		require.NoError(t, err)
		previous, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+net.JoinHostPort("localhost", port)+"/start", nil)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, targetURL+"/landing", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer secret")
		req.Response = &http.Response{Request: previous}

		resp, err := egress.NewTransport(listedLocalhost(nil)).RoundTrip(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Empty(t, (<-received).Get("Authorization"))
		require.Equal(t, "Bearer secret", req.Header.Get("Authorization"), "the caller's request is not modified")
	})
}

// TestTransportThroughTheProxy pins the proxy path: a request goes through a
// CONNECT tunnel to the checked IP, never the hostname, with the proxy chosen
// for the request's scheme; an internal destination is refused before the
// proxy is contacted, proxied or not.
func TestTransportThroughTheProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(backend.Close)
	proxy := proxytunneltest.New(t, http.StatusOK)
	var schemes []string
	client := guardedClient(listedLocalhost(func(scheme, _, _ string) (*url.URL, error) {
		schemes = append(schemes, scheme)
		return proxy.URL(), nil
	}))

	resp, err := client.Get(localhostURL(t, backend) + "/")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, []string{"http"}, schemes)
	requests := proxy.Requests()
	require.NotEmpty(t, requests)
	host, _, err := net.SplitHostPort(requests[len(requests)-1].Host)
	require.NoError(t, err)
	require.NotNil(t, net.ParseIP(host), "CONNECT target %q must be the checked IP", requests[len(requests)-1].Host)

	for name, proxyURL := range map[string]*url.URL{"proxied": proxy.URL(), "NO_PROXY match": nil} {
		t.Run(name, func(t *testing.T) {
			before := len(proxy.Requests())
			client := guardedClient(egress.Options{Policy: egress.Policy{
				ProxyFor: func(string, string, string) (*url.URL, error) { return proxyURL, nil },
			}})
			_, err := client.Get("https://localhost:443/")
			require.ErrorIs(t, err, egress.ErrRefusedDestination)
			require.Len(t, proxy.Requests(), before)
		})
	}
}
