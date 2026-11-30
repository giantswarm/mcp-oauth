package outbound

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestNewClientRefusesAnInternalDestination pins the public default: an
// internal address is refused and never reached.
func TestNewClientRefusesAnInternalDestination(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)

	client, err := NewClient(Options{}, 5*time.Second)
	require.NoError(t, err)
	_, err = client.Get(srv.URL)
	require.ErrorIs(t, err, ErrRefusedDestination)
	require.Zero(t, hits.Load())
}

// TestInterceptingProxyCA pins the opt-in: the proxy's CA is trusted on top of
// the given pool, and a value without a certificate is refused.
func TestInterceptingProxyCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cert := srv.Certificate()
	proxyCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})

	pool, err := trustPool(nil, proxyCA)
	require.NoError(t, err)
	_, err = cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "example.com"})
	require.NoError(t, err)

	_, err = NewTransport(Options{InterceptingProxyCA: []byte("not a certificate")})
	require.ErrorContains(t, err, "InterceptingProxyCA holds no PEM certificate")
}
