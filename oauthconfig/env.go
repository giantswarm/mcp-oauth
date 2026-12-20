package oauthconfig

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/providers/dex"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
)

// FromEnv reads the standard OAUTH_* variables and returns a populated
// *server.Config. Defaults are NOT applied here — server.New runs applyDefaults
// and remains the single source of truth for default values. FromEnv only
// populates what the caller provided.
//
// Returns an error for:
//   - missing required variables (OAUTH_ISSUER)
//   - malformed values (bad base64, bad duration, bad bool)
//   - secret _FILE paths that cannot be read
//   - insecure-HTTP issuer without the explicit opt-in
//
// See the package doc for the full variable list and the _FILE convention.
func FromEnv() (*server.Config, error) {
	return FromEnvWithPrefix("OAUTH_")
}

// FromEnvWithPrefix is [FromEnv] with a caller-supplied prefix. Useful for
// consumers that scope their env vars to their product name, e.g.
// FromEnvWithPrefix("MUSTER_OAUTH_"). The prefix is applied verbatim; include
// the trailing underscore if you want one.
func FromEnvWithPrefix(prefix string) (*server.Config, error) {
	return processEnvironment.serverConfig(prefix)
}

func (env environment) serverConfig(prefix string) (*server.Config, error) {
	cfg := &server.Config{}

	issuer, err := env.requireString(prefix + "ISSUER")
	if err != nil {
		return nil, err
	}
	cfg.Issuer = issuer

	allowInsecure, err := env.optionalBool(prefix+"ALLOW_INSECURE_HTTP", false)
	if err != nil {
		return nil, err
	}
	if err := validateIssuerScheme(issuer, allowInsecure, prefix); err != nil {
		return nil, err
	}
	cfg.AllowInsecureHTTP = allowInsecure

	cfg.AllowPublicClientRegistration, err = env.optionalBool(prefix+"ALLOW_PUBLIC_CLIENT_REGISTRATION", false)
	if err != nil {
		return nil, err
	}

	cfg.TrustProxy, err = env.optionalBool(prefix+"TRUST_PROXY", false)
	if err != nil {
		return nil, err
	}

	if err := env.loadDurationSecondsIfSet(prefix+"ACCESS_TOKEN_TTL", &cfg.AccessTokenTTL); err != nil {
		return nil, err
	}
	if err := env.loadDurationSecondsIfSet(prefix+"REFRESH_TOKEN_TTL", &cfg.RefreshTokenTTL); err != nil {
		return nil, err
	}
	if err := env.loadPositiveIntIfSet(prefix+"MAX_CLIENTS_PER_IP", &cfg.MaxClientsPerIP); err != nil {
		return nil, err
	}

	if cfg.InitialAccessToken, err = env.initialAccessToken(prefix); err != nil {
		return nil, err
	}

	// The encryption key is NOT read here because *server.Config does not
	// carry one — token-at-rest encryption is wired via the
	// server.WithEncryptor option at construction. See [NewEncryptorFromEnv]
	// for the corresponding loader.

	if err := env.loadSessionIDHMACKey(prefix, cfg); err != nil {
		return nil, err
	}
	cfg.ForwardedSessionIdentity = server.ForwardedSessionIdentity(env.get(prefix + "FORWARDED_SESSION_IDENTITY"))

	for _, load := range []func(string, *server.Config) error{
		env.loadTrustedAllowlistsFromEnv,
		env.loadConsentFromEnv,
		env.loadResourceServerFromEnv,
		env.loadTokenResponseAndRegistrationFromEnv,
		env.loadAccessTokensFromEnv,
		env.loadPreRegisteredClientsFromEnv,
	} {
		if err := load(prefix, cfg); err != nil {
			return nil, err
		}
	}

	allowLoopbackRedirectURIs, err := env.optionalBool(prefix+"ALLOW_LOCALHOST_REDIRECT_URIS", true)
	if err != nil {
		return nil, err
	}
	if !allowLoopbackRedirectURIs {
		slog.Default().Warn("DEPRECATED: "+prefix+"ALLOW_LOCALHOST_REDIRECT_URIS=false has no effect; loopback redirect URIs are always allowed (RFC 8252 §7.3), remove the variable",
			"env_var", prefix+"ALLOW_LOCALHOST_REDIRECT_URIS")
	}

	return cfg, nil
}

// loadTokenResponseAndRegistrationFromEnv loads OMIT_ID_TOKEN_IN_TOKEN_RESPONSE and
// RESTRICT_REGISTRATION_TO_LOOPBACK_REDIRECT_URIS into cfg.
func (env environment) loadTokenResponseAndRegistrationFromEnv(prefix string, cfg *server.Config) error {
	var err error
	cfg.OmitIDTokenInTokenResponse, err = env.optionalBool(prefix+"OMIT_ID_TOKEN_IN_TOKEN_RESPONSE", false)
	if err != nil {
		return err
	}
	cfg.RestrictRegistrationToLoopbackRedirectURIs, err = env.optionalBool(prefix+"RESTRICT_REGISTRATION_TO_LOOPBACK_REDIRECT_URIS", false)
	return err
}

// loadTrustedAllowlistsFromEnv loads the comma-separated allowlist env vars
// (TRUSTED_AUDIENCES, TRUSTED_REDIRECT_SCHEMES, TRUSTED_REDIRECT_URIS and the
// ALLOW_PRIVATE_IP_<OPERATION>_HOSTS lists) into cfg.
func (env environment) loadTrustedAllowlistsFromEnv(prefix string, cfg *server.Config) error {
	env.loadCSVIfSet(prefix+"TRUSTED_AUDIENCES", &cfg.TrustedAudiences)
	if err := dex.ValidateAudiences(cfg.TrustedAudiences); err != nil {
		return fmt.Errorf("%sTRUSTED_AUDIENCES: %w", prefix, err)
	}
	env.loadCSVIfSet(prefix+"TRUSTED_REDIRECT_SCHEMES", &cfg.TrustedPublicRegistrationSchemes)
	env.loadCSVIfSet(prefix+"TRUSTED_REDIRECT_URIS", &cfg.TrustedPublicRegistrationRedirectURIs)
	env.loadCSVIfSet(prefix+"ALLOW_PRIVATE_IP_CLIENT_METADATA_HOSTS", &cfg.AllowPrivateIPClientMetadataHosts) //nolint:staticcheck // the deprecated variable keeps working until v2
	env.loadCSVIfSet(prefix+"ALLOW_PRIVATE_IP_REDIRECT_URI_HOSTS", &cfg.AllowPrivateIPRedirectURIHosts)
	env.loadCSVIfSet(prefix+"ALLOW_PRIVATE_IP_JWKS_HOSTS", &cfg.AllowPrivateIPJWKSHosts)
	return nil
}

// loadCSVIfSet writes splitAndTrim(value, ",") into dst when the named env var is set.
// loadConsentFromEnv reads TRUSTED_CLIENTS, a JSON array of
// {"client_id": ..., "redirect_uris": [...]} objects, and CONSENT_COOKIE_KEY
// (or CONSENT_COOKIE_KEY_FILE), a 32-byte key in base64 or hex.
func (env environment) loadConsentFromEnv(prefix string, cfg *server.Config) error {
	if raw := env.get(prefix + "TRUSTED_CLIENTS"); raw != "" {
		if err := decodeJSON(raw, &cfg.TrustedClients); err != nil {
			return fmt.Errorf("%sTRUSTED_CLIENTS: %w", prefix, err)
		}
	}

	raw, err := env.optionalSecret(prefix + "CONSENT_COOKIE_KEY")
	if err != nil {
		return err
	}
	if raw == "" {
		return nil
	}
	key, err := decodeSymmetricKey(raw)
	if err != nil {
		return fmt.Errorf("%sCONSENT_COOKIE_KEY: %w", prefix, err)
	}
	cfg.ConsentCookieKey = key
	return nil
}

// loadResourceServerFromEnv reads the client metadata, endpoint switch and
// protected resource variables.
func (env environment) loadResourceServerFromEnv(prefix string, cfg *server.Config) error {
	if err := env.loadClientMetadataFromEnv(prefix, cfg); err != nil {
		return err
	}
	if err := env.loadEndpointSwitchesFromEnv(prefix, cfg); err != nil {
		return err
	}
	return env.loadProtectedResourcesFromEnv(prefix, cfg)
}

// loadClientMetadataFromEnv reads PRE_REGISTERED_CLIENT_ID_METADATA_DOCUMENTS, a JSON array
// of Client ID Metadata Documents, RESTRICT_CLIENT_METADATA and
// CLIENT_METADATA_HOSTS. Unknown document fields are ignored, as in a fetched
// document: a pinned copy of a live document may carry any RFC 7591 field.
func (env environment) loadClientMetadataFromEnv(prefix string, configuration *server.Config) error {
	enabled, err := env.optionalBool(prefix+"ENABLE_CLIENT_ID_METADATA_DOCUMENTS", false)
	if err != nil {
		return err
	}
	configuration.EnableClientIDMetadataDocuments = enabled

	if err := env.loadPreRegisteredClientIDMetadataDocumentsFromEnv(prefix, configuration); err != nil {
		return err
	}
	restrict, err := env.optionalBool(prefix+"RESTRICT_CLIENT_METADATA", false)
	if err != nil {
		return err
	}
	configuration.RestrictClientMetadata = restrict
	env.loadCSVIfSet(prefix+"CLIENT_METADATA_HOSTS", &configuration.ClientMetadataHosts)
	return nil
}

func (env environment) loadPreRegisteredClientIDMetadataDocumentsFromEnv(prefix string, configuration *server.Config) error {
	name := prefix + "PRE_REGISTERED_CLIENT_ID_METADATA_DOCUMENTS"
	legacyName := prefix + "PRE_REGISTERED_CLIENT_METADATA"
	raw, legacyRaw := env.get(name), env.get(legacyName)
	if raw != "" && legacyRaw != "" {
		return fmt.Errorf("%s and %s cannot be combined", name, legacyName)
	}
	documents := &configuration.PreRegisteredClientIDMetadataDocuments
	if legacyRaw != "" {
		name, raw = legacyName, legacyRaw
		documents = &configuration.PreRegisteredClientMetadata //nolint:staticcheck // Deprecated input populates its matching public config field.
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), documents); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// loadPreRegisteredClientsFromEnv reads PRE_REGISTERED_CLIENTS, a JSON array
// of RFC 7591 client metadata. Unknown fields are refused: the operator writes
// these, and a misspelt field would otherwise be dropped silently.
func (env environment) loadPreRegisteredClientsFromEnv(prefix string, configuration *server.Config) error {
	raw := env.get(prefix + "PRE_REGISTERED_CLIENTS")
	if raw == "" {
		return nil
	}
	if err := decodeJSON(raw, &configuration.PreRegisteredClients); err != nil {
		return fmt.Errorf("%sPRE_REGISTERED_CLIENTS: %w", prefix, err)
	}
	return nil
}

func (env environment) loadCSVIfSet(name string, dst *[]string) {
	if raw := env.get(name); raw != "" {
		*dst = splitAndTrim(raw, ",")
	}
}

// validateIssuerScheme rejects a plain-HTTP issuer unless the operator has
// explicitly opted in OR the issuer points at a loopback host. URL schemes
// are case-insensitive per RFC 3986 §3.1, so HTTP://example.com must not
// slip past a gate that catches http://example.com.
//
// The loopback exception (RFC 8252 native-app territory) skips the
// ALLOW_INSECURE_HTTP requirement for "http://localhost", "http://127.0.0.1",
// and "http://[::1]" so dev loops don't have to flip the global insecure flag
// — which would weaken every other http:// check at the same time.
func validateIssuerScheme(issuer string, allowInsecure bool, prefix string) error {
	if allowInsecure {
		return nil
	}
	u, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("%sISSUER is not a valid URL: %w", prefix, err)
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return nil
	}
	if helpers.IsLoopbackHostname(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("%sISSUER uses http:// but %sALLOW_INSECURE_HTTP is not set; refusing to run an OAuth server over plain HTTP without an explicit opt-in", prefix, prefix)
}

func (env environment) loadDurationSecondsIfSet(name string, dst *int64) error {
	v, err := env.optionalDurationSeconds(name)
	if err != nil {
		return err
	}
	if v != 0 {
		*dst = v
	}
	return nil
}

func (env environment) loadPositiveIntIfSet(name string, dst *int) error {
	v, err := env.optionalPositiveInt(name)
	if err != nil {
		return err
	}
	if v != 0 {
		*dst = v
	}
	return nil
}

func (env environment) loadSessionIDHMACKey(prefix string, cfg *server.Config) error {
	hmacB64, err := env.optionalSecret(prefix + "SESSION_ID_HMAC_KEY")
	if err != nil {
		return err
	}
	if hmacB64 == "" {
		return nil
	}
	key, err := security.KeyFromBase64(hmacB64)
	if err != nil {
		return fmt.Errorf("%sSESSION_ID_HMAC_KEY: %w", prefix, err)
	}
	cfg.SessionIDHMACKey = key
	return nil
}

// NewEncryptorFromEnv reads OAUTH_ENCRYPTION_KEY (or OAUTH_ENCRYPTION_KEY_FILE)
// as a 32-byte AES-GCM key and returns a *security.Encryptor ready to pass to
// the server.WithEncryptor option. Returns (nil, nil) when no key is
// configured — callers can decide whether to require encryption.
//
// The key may be encoded as either base64 (canonical, produced by
// `openssl rand -base64 32`) or hex (`openssl rand -hex 32`). Base64 is tried
// first; on any failure (decode error or wrong length) the value is retried as
// hex. base64 is the recommended form.
//
// Separate from [FromEnv] because token-at-rest encryption is wired via the
// server.WithEncryptor option at construction, not through *server.Config.
func NewEncryptorFromEnv() (*security.Encryptor, error) {
	return NewEncryptorFromEnvWithPrefix("OAUTH_")
}

// NewEncryptorFromEnvWithPrefix is [NewEncryptorFromEnv] with a caller-supplied
// prefix. See [FromEnvWithPrefix] for the convention.
func NewEncryptorFromEnvWithPrefix(prefix string) (*security.Encryptor, error) {
	return processEnvironment.encryptor(prefix)
}

func (env environment) encryptor(prefix string) (*security.Encryptor, error) {
	key, err := env.encryptionKey(prefix)
	if err != nil || key == nil {
		return nil, err
	}
	return security.NewEncryptor(key)
}

func (env environment) encryptionKey(prefix string) ([]byte, error) {
	raw, err := env.optionalSecret(prefix + "ENCRYPTION_KEY")
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, nil
	}
	key, err := decodeSymmetricKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%sENCRYPTION_KEY: %w", prefix, err)
	}
	return key, nil
}

// decodeSymmetricKey decodes a 32-byte symmetric key from either base64 (the
// canonical form produced by `openssl rand -base64 32`) or hex
// (`openssl rand -hex 32`). Base64 is attempted first; on any failure — bad
// charset OR a decoded length other than 32 — the value is retried as hex.
//
// The fallback exists because the previous loader accepted only base64, and
// dropping hex support broke operators who had generated keys with
// `openssl rand -hex 32`. The two encodings have disjoint shapes when the
// underlying key really is 32 bytes (base64 → 44 chars with `=` padding;
// hex → 64 chars [0-9a-f]), so the order is unambiguous in practice.
func decodeSymmetricKey(s string) ([]byte, error) {
	if key, err := security.KeyFromBase64(s); err == nil {
		return key, nil
	}
	key, err := security.KeyFromHex(s)
	if err != nil {
		return nil, fmt.Errorf("expected base64 or hex 32-byte key: %w", err)
	}
	return key, nil
}

// requireString returns the value of name, or an error if it is empty.
func (env environment) requireString(name string) (string, error) {
	v := env.get(name)
	if v == "" {
		return "", fmt.Errorf("required environment variable %s is not set", name)
	}
	return v, nil
}

// optionalBool parses truthy/falsy env values. Accepts the strconv.ParseBool
// set (1/t/T/TRUE/true/True, 0/f/F/FALSE/false/False). Missing → fallback.
func (env environment) optionalBool(name string, fallback bool) (bool, error) {
	v := env.get(name)
	if v == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s: expected a boolean (true/false, 1/0), got %q", name, v)
	}
	return b, nil
}

// optionalDurationSeconds parses a Go duration (e.g. "1h30m") and returns the
// equivalent whole seconds. Returns 0 when the variable is unset.
func (env environment) optionalDurationSeconds(name string) (int64, error) {
	v := env.get(name)
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: expected a Go duration (e.g. 1h, 30m), got %q: %w", name, v, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("%s: duration must be non-negative, got %s", name, d)
	}
	return int64(d.Seconds()), nil
}

// optionalPositiveInt parses a non-negative integer. Returns 0 when unset.
func (env environment) optionalPositiveInt(name string) (int, error) {
	v := env.get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s: expected a non-negative integer, got %q", name, v)
	}
	if n < 0 {
		return 0, fmt.Errorf("%s: must be non-negative, got %d", name, n)
	}
	return n, nil
}

// optionalSecret reads a secret that may come from either the plain env var or
// from a sibling "<NAME>_FILE" path (k8s mounted-secret convention). When both
// are set, the _FILE variant wins. A single trailing newline is trimmed from
// file contents (projected-volume files commonly carry one).
//
// File mode is checked against [secretFileTooOpen]. Unsafe permissions emit a
// WARN on [slog.Default]. Set OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS=true to
// upgrade the warning into an error.
func (env environment) optionalSecret(name string) (string, error) {
	if raw := env.get(name + "_FILE"); raw != "" {
		return env.readSecretFile(slog.String("env_var", name+"_FILE"), raw)
	}
	return env.get(name), nil
}

func (env environment) readSecretFile(label slog.Attr, path string) (string, error) {
	path = filepath.Clean(path)
	if err := env.checkSecretFilePermissions(label, path); err != nil {
		return "", err
	}
	data, err := os.ReadFile(path) // #nosec G703 -- operator-configured mounted secret
	if err != nil {
		return "", fmt.Errorf("%s: %w", label.Value.String(), err)
	}
	return strings.TrimSuffix(string(data), "\n"), nil
}

// checkSecretFilePermissions warns (or errors, under OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS)
// when a secret file's mode violates [secretFileTooOpen]. CWE-732.
func (env environment) checkSecretFilePermissions(label slog.Attr, path string) error {
	info, err := os.Stat(path) // #nosec G703 -- the operator's <NAME>_FILE mounted-secret path, checked by design
	if err != nil {
		// optionalSecret reports file access failures when reading the file.
		return nil
	}
	perm := info.Mode().Perm()
	if !secretFileTooOpen(perm, fileOwnerOf(info), processCredentials()) {
		return nil
	}
	mustFail := strings.EqualFold(env.get("OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS"), "true")
	if mustFail {
		return fmt.Errorf("%s %q has unsafe permissions (mode %#o); restrict to owner-only access or trusted group read access without group/other write permissions", label.Value.String(), path, perm)
	}
	slog.Default().Warn("Secret file has unsafe permissions; restrict to owner-only access or trusted group read access without group/other write permissions",
		label,
		"path", path,
		"mode", fmt.Sprintf("%#o", perm),
		"cwe", "CWE-732")
	return nil
}

// splitAndTrim splits s on sep, trims whitespace from each entry, and drops
// empty entries. Used for comma-separated list env vars.
func splitAndTrim(s, sep string) []string {
	parts := strings.Split(s, sep)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// initialAccessToken reads INITIAL_ACCESS_TOKEN (or its _FILE), else the
// deprecated REGISTRATION_ACCESS_TOKEN (or its _FILE). Setting the deprecated
// variable logs a warning even when INITIAL_ACCESS_TOKEN wins.
func (env environment) initialAccessToken(prefix string) (string, error) {
	name, deprecated := prefix+"INITIAL_ACCESS_TOKEN", prefix+"REGISTRATION_ACCESS_TOKEN"
	token, err := env.optionalSecret(name)
	if err != nil {
		return "", err
	}
	if env.get(deprecated) == "" && env.get(deprecated+"_FILE") == "" {
		return token, nil
	}
	if token != "" {
		slog.Default().Warn("DEPRECATED: "+deprecated+" is ignored because "+name+" is set; remove it", "replacement", name)
		return token, nil
	}
	slog.Default().Warn("DEPRECATED: "+deprecated+" is set; set "+name+" (RFC 7591 initial access token) instead", "replacement", name)
	return env.optionalSecret(deprecated)
}
