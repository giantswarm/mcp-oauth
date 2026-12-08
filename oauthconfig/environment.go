package oauthconfig

import "os"

// environment is where the loaders read their variables: the process
// environment, or the lookup a caller passes to [SettingsFromLookup].
type environment struct {
	lookup func(name string) (string, bool)
}

var processEnvironment = environment{lookup: os.LookupEnv}

// get returns the value of name, or "" when it is unset.
func (env environment) get(name string) string {
	value, _ := env.lookup(name)
	return value
}
