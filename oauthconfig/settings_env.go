package oauthconfig

import (
	"fmt"
	"slices"
)

// SettingsFromEnv reads every OAUTH_* variable into the [Settings] that
// [Setup] takes, so a server's whole OAuth setup is:
//
//	settings, err := oauthconfig.SettingsFromEnv()
//	...
//	runtime, cleanup, err := oauthconfig.Setup(settings)
//
// It combines [FromEnv], the provider selected by OAUTH_PROVIDER, the storage
// and encryption variables of [StorageFromEnv] and [NewEncryptorFromEnv], and
// [TrustedIssuersFromEnv]. OAUTH_DEX_CA_FILE supplies one shared CA pool for
// the provider and its forwarded ID tokens. Each advertised
// authorization server must be the server's own issuer or a trusted issuer,
// since an MCP client only presents tokens from the servers it was pointed at.
// With OAUTH_ENABLE_AUTHORIZATION_SERVER=false no provider is read, OAUTH_PROVIDER
// is refused, and each advertised server must be a trusted issuer.
//
// Logger and Instrumentation are left for the caller to set.
func SettingsFromEnv() (Settings, error) {
	return SettingsFromEnvWithPrefix("OAUTH_")
}

// SettingsFromEnvWithPrefix is [SettingsFromEnv] with a caller-supplied
// prefix. See [FromEnvWithPrefix] for the convention.
func SettingsFromEnvWithPrefix(prefix string) (Settings, error) {
	return processEnvironment.settings(prefix)
}

// SettingsFromLookup is [SettingsFromEnvWithPrefix] reading every variable,
// the <NAME>_FILE variants and OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS
// included, through lookup instead of the process environment. lookup has
// the signature of [os.LookupEnv]; an empty value counts as unset, as it does
// for the environment. Files that <NAME>_FILE variables name are still read
// from disk.
//
// A consumer that still accepts its earlier variable names resolves them in
// lookup and leaves the process environment unchanged:
//
//	settings, err := oauthconfig.SettingsFromLookup("OAUTH_", func(name string) (string, bool) {
//		if value := os.Getenv(name); value != "" {
//			return value, true
//		}
//		if name == "OAUTH_ISSUER" {
//			return os.LookupEnv("MCP_OAUTH_ISSUER")
//		}
//		return "", false
//	})
func SettingsFromLookup(prefix string, lookup func(name string) (string, bool)) (Settings, error) {
	return environment{lookup: lookup}.settings(prefix)
}

func (env environment) settings(prefix string) (Settings, error) {
	var settings Settings
	var err error
	if settings.Server, err = env.serverConfig(prefix); err != nil {
		return Settings{}, err
	}
	if settings.Server.DisableAuthorizationServer {
		if name := env.get(prefix + "PROVIDER"); name != "" {
			return Settings{}, fmt.Errorf("%sPROVIDER is set but %sENABLE_AUTHORIZATION_SERVER is false", prefix, prefix)
		}
	} else if err := env.providerSettingsFromEnv(prefix, &settings); err != nil {
		return Settings{}, err
	}
	if settings.Dex != nil {
		settings.Server.JWKSRootCAs = settings.Dex.RootCAs
	}
	if settings.Valkey, err = env.storageConfigFromEnv(prefix); err != nil {
		return Settings{}, err
	}
	if settings.Encryptor, err = env.encryptor(prefix); err != nil {
		return Settings{}, err
	}
	if settings.TrustedIssuers, err = env.trustedIssuers(prefix); err != nil {
		return Settings{}, err
	}
	if settings.IdPAuthorizationServers, err = env.idPAuthorizationServers(prefix); err != nil {
		return Settings{}, err
	}
	if err := checkAdvertisedAuthorizationServers(prefix, settings); err != nil {
		return Settings{}, err
	}
	return settings, nil
}

func checkAdvertisedAuthorizationServers(prefix string, settings Settings) error {
	var known []string
	if !settings.Server.DisableAuthorizationServer {
		known = append(known, settings.Server.Issuer)
	}
	for _, issuer := range settings.TrustedIssuers {
		known = append(known, issuer.Issuer)
	}
	for _, resource := range settings.Server.ResourceMetadataByPath {
		for _, advertised := range resource.AuthorizationServers {
			if slices.Contains(known, advertised) {
				continue
			}
			if settings.Server.DisableAuthorizationServer {
				return fmt.Errorf("%sAUTHORIZATION_SERVERS: %q is not in %sTRUSTED_ISSUERS", prefix, advertised, prefix)
			}
			return fmt.Errorf("%sAUTHORIZATION_SERVERS: %q is neither %sISSUER nor in %sTRUSTED_ISSUERS", prefix, advertised, prefix, prefix)
		}
	}
	return nil
}
