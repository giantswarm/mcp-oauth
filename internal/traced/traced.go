package traced

import (
	"net/http"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// Transport sends requests through Base as client spans. Base stays reachable
// so a caller can read the transport's settings.
type Transport struct {
	// Base is the transport that sends the requests.
	Base *http.Transport

	rt http.RoundTripper
}

// New returns a Transport over base.
func New(base *http.Transport) *Transport {
	return &Transport{Base: base, rt: otelhttp.NewTransport(base)}
}

// RoundTrip sends req through Base as a client span.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.rt.RoundTrip(req)
}

// CloseIdleConnections closes Base's idle connections.
func (t *Transport) CloseIdleConnections() { t.Base.CloseIdleConnections() }

// Default returns a transport that sends requests as client spans through
// http.DefaultTransport, read at each request: a process that replaces it at
// start (to add a CA, say) keeps that for the default clients.
func Default() http.RoundTripper {
	return otelhttp.NewTransport(processTransport{})
}

// DefaultClient instruments a copy of http.DefaultClient and retains its
// timeout, cookie jar, redirect policy and transport.
func DefaultClient() *http.Client {
	client := *http.DefaultClient
	client.Transport = otelhttp.NewTransport(client.Transport)
	return &client
}

type processTransport struct{}

func (processTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return http.DefaultTransport.RoundTrip(req)
}
