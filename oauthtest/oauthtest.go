// Package oauthtest runs a fake OpenID Provider for the tests of servers that
// use mcp-oauth, shaped like Dex on a private management cluster: discovery
// and the JWKS under /dex, served over TLS with a certificate of its own on a
// hostname that resolves to an RFC 1918 address of this machine. mcp-oauth
// reaches it as it reaches a real Dex, through its guarded dialers, so a test
// exercises the production validation path: signature, issuer, audience,
// expiry and the private-address rules.
//
// A test using [New] cannot be parallel: New calls t.Setenv, and it replaces
// net.DefaultResolver for the rest of the test so that [IssuerHost] and
// [KeysHost] resolve.
package oauthtest

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/giantswarm/mcp-oauth/oauthconfig"
)

const (
	// IssuerHost is the hostname of the issuer.
	IssuerHost = "idp.test"
	// KeysHost is the hostname of the JWKS with [WithJWKSOnKeysHost].
	KeysHost = "keys.test"
	// ClientID is the client the environment of [IdP.Env] signs in with
	// and trusts forwarded ID tokens for.
	ClientID = "oauthtest-client"
	// Subject, Email, Name and Group are the claims an issued token carries
	// unless the caller overrides them.
	Subject = "oauthtest-subject"
	Email   = "person@idp.test"
	Name    = "Test Person"
	Group   = "oauthtest-group"

	clientSecret = "oauthtest-secret" // #nosec G101 -- a fixture for a fake provider
	serverIssuer = "https://server.test"
	keyID        = "oauthtest"
	issuerKey    = "issuer"
)

// IdP is a running fake OpenID Provider.
type IdP struct {
	// Issuer is https://idp.test:<port>/dex.
	Issuer string
	// JWKSURI is the jwks_uri discovery advertises: on IssuerHost, or on
	// KeysHost with WithJWKSOnKeysHost.
	JWKSURI string
	// CAFile is the PEM file of the self-signed certificate the provider
	// serves, which is its own CA.
	CAFile string

	key *rsa.PrivateKey
}

type options struct {
	jwksHost string
}

// Option changes how [New] serves the provider.
type Option func(*options)

// WithJWKSOnKeysHost advertises the JWKS on [KeysHost], which resolves to the
// same private address as the issuer: a private JWKS host other than the
// issuer's.
func WithJWKSOnKeysHost() Option {
	return func(o *options) { o.jwksHost = KeysHost }
}

// New starts a provider that stops when t ends. It skips t when the machine
// has no RFC 1918 IPv4 address, since mcp-oauth never fetches a JWKS from
// loopback, or when the process proxy setting, which net/http reads once,
// routes the test hosts through a proxy.
func New(t testing.TB, opts ...Option) *IdP {
	t.Helper()
	o := options{jwksHost: IssuerHost}
	for _, opt := range opts {
		opt(&o)
	}
	ip := privateIPv4(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)

	listener, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
	must(t, err)
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	p := &IdP{
		Issuer:  "https://" + net.JoinHostPort(IssuerHost, port) + "/dex",
		JWKSURI: "https://" + net.JoinHostPort(o.jwksHost, port) + "/dex/keys",
		key:     key,
	}

	cert := selfSigned(t, IssuerHost, KeysHost)
	srv := httptest.NewUnstartedServer(p.mux())
	srv.Listener = listener
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	p.CAFile = filepath.Join(t.TempDir(), "ca.crt")
	must(t, os.WriteFile(p.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600))

	bypassProxy(t, IssuerHost, KeysHost)
	resolve(t, ip, IssuerHost, KeysHost)
	return p
}

// IDToken issues an ID token (typ JWT) for audience, valid for 30 minutes,
// for Subject with the Email, Name and Group profile. claims are added last
// and replace any of these, registered claims included.
func (p *IdP) IDToken(t testing.TB, audience []string, claims map[string]any) string {
	t.Helper()
	return p.sign(t, "JWT", audience, claims)
}

// AccessToken is [IdP.IDToken] with the RFC 9068 typ at+jwt, the type a
// trusted issuer entry accepts by default.
func (p *IdP) AccessToken(t testing.TB, audience []string, claims map[string]any) string {
	t.Helper()
	return p.sign(t, "at+jwt", audience, claims)
}

// IDJAG issues an Identity Assertion JWT Authorization Grant (typ
// oauth-id-jag+jwt, draft-ietf-oauth-identity-assertion-authz-grant section
// 3) that the Resource Authorization Server whose issuer identifier is
// audience exchanges for an access token, for the client it knows as
// clientID. It carries a fresh jti and the IDToken profile; claims, such as
// resource or scope, are added last and replace any of these.
func (p *IdP) IDJAG(t testing.TB, audience, clientID string, claims map[string]any) string {
	t.Helper()
	grant := map[string]any{"client_id": clientID, "jti": rand.Text()}
	maps.Copy(grant, claims)
	return p.sign(t, "oauth-id-jag+jwt", audience, grant)
}

// sign issues a token of type typ whose aud is audience, a string or a list.
func (p *IdP) sign(t testing.TB, typ string, audience any, more map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key},
		(&jose.SignerOptions{}).WithHeader("kid", keyID).WithType(jose.ContentType(typ)))
	must(t, err)
	now := time.Now()
	claims := map[string]any{
		"iss":            p.Issuer,
		"sub":            Subject,
		"aud":            audience,
		"exp":            now.Add(30 * time.Minute).Unix(),
		"iat":            now.Add(-time.Minute).Unix(),
		"email":          Email,
		"email_verified": true,
		"name":           Name,
		"groups":         []string{Group},
	}
	maps.Copy(claims, more)
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	must(t, err)
	return token
}

// Env is the OAUTH_* environment of a server that signs people in with this
// provider as Dex and accepts its ID tokens forwarded for [ClientID]. Change
// the map before passing it to [Settings], for example to set
// OAUTH_ALLOW_PRIVATE_IP_JWKS_HOSTS or OAUTH_TRUSTED_ISSUERS.
func (p *IdP) Env() map[string]string {
	return map[string]string{
		"OAUTH_ISSUER":                              serverIssuer,
		"OAUTH_PROVIDER":                            "dex",
		"OAUTH_DEX_ISSUER_URL":                      p.Issuer,
		"OAUTH_DEX_CLIENT_ID":                       ClientID,
		"OAUTH_DEX_CLIENT_SECRET":                   clientSecret,
		"OAUTH_DEX_CA_FILE":                         p.CAFile,
		"OAUTH_TRUSTED_AUDIENCES":                   ClientID,
		"OAUTH_ENABLE_CLIENT_ID_METADATA_DOCUMENTS": "true",
	}
}

// TrustedIssuers is an OAUTH_TRUSTED_ISSUERS value with one entry for this
// provider: its issuer, JWKS URI and CA, and audiences. The keys of more,
// such as openIDProvider, acceptedTypHeaders or allowPrivateIPJWKSHosts, are
// added last and replace any of these.
func (p *IdP) TrustedIssuers(t testing.TB, audiences []string, more map[string]any) string {
	t.Helper()
	return p.issuerList(t, map[string]any{"jwksURI": p.JWKSURI, "audiences": audiences}, more)
}

// IdPAuthorizationServers returns an OAUTH_IDP_AUTHORIZATION_SERVERS value
// for the provider, without jwksURI, so the server reads it from discovery.
// Extra keys such as allowPrivateIPJWKSHosts go in more.
func (p *IdP) IdPAuthorizationServers(t testing.TB, more map[string]any) string {
	t.Helper()
	return p.issuerList(t, nil, more)
}

// issuerList is a JSON array with one entry for this provider: its issuer and
// CA, then the keys of fields, then those of more.
func (p *IdP) issuerList(t testing.TB, fields, more map[string]any) string {
	t.Helper()
	entry := map[string]any{issuerKey: p.Issuer, "caFile": p.CAFile}
	maps.Copy(entry, fields)
	maps.Copy(entry, more)
	raw, err := json.Marshal([]map[string]any{entry})
	must(t, err)
	return string(raw)
}

// Settings sets env for the rest of t, with every other inherited OAUTH_*
// variable unset, and returns what [oauthconfig.SettingsFromEnv] reads from
// it.
func Settings(t testing.TB, env map[string]string) oauthconfig.Settings {
	t.Helper()
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if _, set := env[name]; strings.HasPrefix(name, "OAUTH_") && !set {
			t.Setenv(name, "")
			must(t, os.Unsetenv(name))
		}
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	settings, err := oauthconfig.SettingsFromEnv()
	must(t, err)
	return settings
}

func (p *IdP) mux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server/dex", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			issuerKey: p.Issuer, "jwks_uri": p.JWKSURI,
			"token_endpoint":           p.Issuer + "/token",
			"response_types_supported": []string{"code"},
		})
	})
	mux.HandleFunc("GET /dex/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			issuerKey:                               p.Issuer,
			"authorization_endpoint":                p.Issuer + "/auth",
			"token_endpoint":                        p.Issuer + "/token",
			"userinfo_endpoint":                     p.Issuer + "/userinfo",
			"jwks_uri":                              p.JWKSURI,
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"scopes_supported":                      []string{"openid", "email", "profile", "groups", "offline_access"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		})
	})
	mux.HandleFunc("GET /dex/keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &p.key.PublicKey, KeyID: keyID, Algorithm: string(jose.RS256), Use: "sig"},
		}})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func privateIPv4(t testing.TB) net.IP {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	must(t, err)
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			return n.IP.To4()
		}
	}
	t.Skip("oauthtest: no RFC 1918 IPv4 address on this machine")
	return nil
}

func selfSigned(t testing.TB, hosts ...string) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hosts[0]},
		DNSNames:              hosts,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// bypassProxy clears the proxy variables for t, then skips t when the
// process proxy setting, which net/http read once from the environment the
// process started with, still routes hosts through a proxy that cannot
// resolve them.
func bypassProxy(t testing.TB, hosts ...string) {
	t.Helper()
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(name, "")
	}
	for _, h := range hosts {
		req, err := http.NewRequest(http.MethodGet, "https://"+h+"/", nil)
		must(t, err)
		if proxy, _ := http.ProxyFromEnvironment(req); proxy != nil {
			t.Skipf("oauthtest: the process proxy setting routes %s through %s", h, proxy.Host)
		}
	}
}

// resolve answers A queries for hosts with ip, from a DNS server on loopback
// that net.DefaultResolver uses until t ends, the resolver mcp-oauth's
// dialers look names up with. Every other name gets NXDOMAIN.
func resolve(t testing.TB, ip net.IP, hosts ...string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	known := map[string]bool{}
	for _, h := range hosts {
		known[h+"."] = true
	}
	var a [4]byte
	copy(a[:], ip.To4())
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if reply, ok := answer(buf[:n], known, a); ok {
				_, _ = conn.WriteTo(reply, from)
			}
		}
	}()

	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", conn.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = previous })
}

func answer(query []byte, known map[string]bool, a [4]byte) ([]byte, bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, false
	}
	question, err := parser.Question()
	if err != nil {
		return nil, false
	}
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeSuccess},
		Questions: []dnsmessage.Question{question},
	}
	switch name := strings.ToLower(question.Name.String()); {
	case !known[name]:
		reply.RCode = dnsmessage.RCodeNameError
	case question.Type == dnsmessage.TypeA:
		reply.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: a},
		}}
	}
	packed, err := reply.Pack()
	return packed, err == nil
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
