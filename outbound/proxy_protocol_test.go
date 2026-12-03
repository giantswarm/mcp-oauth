package outbound

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func protocolCertificate(t *testing.T, address string) tls.Certificate {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP(address)}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(encoded)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: privateKey, Leaf: certificate}
}

func TestTransportSharedAddressThroughHTTPSProxy(t *testing.T) {
	for _, test := range []struct {
		name                 string
		destination          string
		listed               bool
		proxyCA              bool
		destinationCA        bool
		wrongProxyName       bool
		wrongDestination     bool
		untrustedDestination bool
		connects             int32
		refused              bool
	}{
		{name: "listed shared destination", destination: "100.64.0.1", listed: true, proxyCA: true, connects: 1},
		{name: "proxy CA missing", destination: "100.64.0.1", listed: true},
		{name: "destination trust does not authorize the proxy", destination: "100.64.0.1", listed: true, destinationCA: true},
		{name: "proxy hostname mismatch", destination: "100.64.0.1", listed: true, proxyCA: true, wrongProxyName: true},
		{name: "destination hostname mismatch", destination: "100.64.0.1", listed: true, proxyCA: true, wrongDestination: true, connects: 1},
		{name: "destination CA missing", destination: "100.64.0.1", listed: true, proxyCA: true, untrustedDestination: true, connects: 1},
		{name: "unlisted shared destination", destination: "100.64.0.1", proxyCA: true, refused: true},
		{name: "listed loopback", destination: "127.0.0.1", listed: true, proxyCA: true, refused: true},
		{name: "listed metadata", destination: "169.254.169.254", listed: true, proxyCA: true, refused: true},
		{name: "listed shared metadata", destination: "100.100.100.200", listed: true, proxyCA: true, refused: true},
		{name: "listed AWS IPv6 metadata", destination: "fd00:ec2::254", listed: true, proxyCA: true, refused: true},
		{name: "listed EKS IPv6 credentials", destination: "fd00:ec2::23", listed: true, proxyCA: true, refused: true},
		{name: "listed Google IPv6 metadata", destination: "fd20:ce::254", listed: true, proxyCA: true, refused: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			proxyAddress := "127.0.0.1"
			if test.wrongProxyName {
				proxyAddress = "127.0.0.2"
			}
			proxyCertificate := protocolCertificate(t, proxyAddress)
			destinationAddress := test.destination
			if test.wrongDestination {
				destinationAddress = "100.64.0.2"
			}
			destinationCertificate := protocolCertificate(t, destinationAddress)
			backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "transport reached destination")
			}))
			backend.TLS = &tls.Config{Certificates: []tls.Certificate{destinationCertificate}, MinVersion: tls.VersionTLS12}
			backend.StartTLS()
			t.Cleanup(backend.Close)
			var connects atomic.Int32
			proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodConnect || request.Host != net.JoinHostPort(test.destination, "443") {
					t.Errorf("unexpected proxy request: %s %s", request.Method, request.Host)
					http.Error(w, "unexpected target", http.StatusBadRequest)
					return
				}
				connects.Add(1)
				upstream, err := (&net.Dialer{}).DialContext(request.Context(), "tcp", backend.Listener.Addr().String())
				if err != nil {
					t.Error(err)
					http.Error(w, "backend unavailable", http.StatusBadGateway)
					return
				}
				defer func() { _ = upstream.Close() }()
				connection, buffered, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer func() { _ = connection.Close() }()
				_, _ = buffered.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
				if err := buffered.Flush(); err != nil {
					return
				}
				go func() { _, _ = io.Copy(upstream, buffered) }()
				_, _ = io.Copy(connection, upstream)
			}))
			proxy.TLS = &tls.Config{Certificates: []tls.Certificate{proxyCertificate}, MinVersion: tls.VersionTLS12}
			proxy.StartTLS()
			t.Cleanup(proxy.Close)
			t.Setenv("HTTPS_PROXY", proxy.URL)
			t.Setenv("NO_PROXY", "")
			options := Options{}
			if test.listed {
				options.PrivateHosts = []string{test.destination}
			}
			if test.proxyCA {
				options.InterceptingProxyCA = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxyCertificate.Leaf.Raw})
			}
			options.RootCAs = x509.NewCertPool()
			if !test.untrustedDestination {
				options.RootCAs.AddCert(destinationCertificate.Leaf)
			}
			if test.destinationCA {
				options.RootCAs.AddCert(proxyCertificate.Leaf)
			}
			client, err := NewClient(options, 5*time.Second)
			require.NoError(t, err)
			t.Cleanup(client.CloseIdleConnections)
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+net.JoinHostPort(test.destination, "443")+"/resource", nil)
			require.NoError(t, err)
			response, err := client.Do(request)
			switch {
			case test.refused:
				require.ErrorIs(t, err, ErrRefusedDestination)
			case !test.proxyCA || test.untrustedDestination:
				var unknown x509.UnknownAuthorityError
				require.ErrorAs(t, err, &unknown)
			case test.wrongProxyName || test.wrongDestination:
				var mismatch x509.HostnameError
				require.ErrorAs(t, err, &mismatch)
			default:
				require.NoError(t, err)
				defer func() { require.NoError(t, response.Body.Close()) }()
				body, err := io.ReadAll(response.Body)
				require.NoError(t, err)
				require.Equal(t, "transport reached destination", string(body))
			}
			require.Equal(t, test.connects, connects.Load())
		})
	}
}
