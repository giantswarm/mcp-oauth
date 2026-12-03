package valkey

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestNamedACLUser(t *testing.T) {
	administrator := testStore(t)
	foreign := testStore(t)
	username := "mcptest-" + t.Name()
	password := "test-only-password"
	prefix := administrator.prefix + "restricted:"
	ctx := t.Context()
	err := administrator.client.Do(ctx, administrator.client.B().Arbitrary("ACL", "SETUSER").
		Args(username, "reset", "on", ">"+password, "~"+prefix+"*",
			"+@read", "+@write", "+@connection", "-@dangerous",
			"+eval", "+evalsha", "+script|load", "+scan").Build()).Error()
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupContext, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), time.Second)
		defer cancel()
		require.NoError(t, administrator.client.Do(cleanupContext, administrator.client.B().
			Arbitrary("ACL", "DELUSER").Args(username).Build()).Error())
	})

	configuration := Config{
		Address: testValkeyAddress(), Username: username, Password: password,
		KeyPrefix: prefix, StartupTimeout: testStartupTimeout,
	}
	store, err := New(configuration)
	require.NoError(t, err)
	t.Cleanup(store.Close)
	token := &oauth2.Token{AccessToken: "own-token", TokenType: "Bearer", Expiry: time.Now().Add(time.Hour)}
	require.NoError(t, store.SaveToken(ctx, "user", token))
	loaded, err := store.GetToken(ctx, "user")
	require.NoError(t, err)
	require.Equal(t, token.AccessToken, loaded.AccessToken)

	foreignToken := &oauth2.Token{AccessToken: "foreign-token", Expiry: time.Now().Add(time.Hour)}
	require.NoError(t, foreign.SaveToken(ctx, "user", foreignToken))
	foreignKey := foreign.tokenKey("user")
	for _, command := range []string{"GET", "SET", "DEL"} {
		t.Run(command, func(t *testing.T) {
			builder := store.client.B().Arbitrary(command).Keys(foreignKey)
			if command == "SET" {
				builder = builder.Args("overwritten")
			}
			err := store.client.Do(t.Context(), builder.Build()).Error()
			require.ErrorContains(t, err, "NOPERM")
		})
	}
	loaded, err = foreign.GetToken(ctx, "user")
	require.NoError(t, err)
	require.Equal(t, foreignToken.AccessToken, loaded.AccessToken)
	require.NoError(t, store.DeleteToken(ctx, "user"))

	configuration.Password = "wrong-password"
	_, err = New(configuration)
	require.ErrorContains(t, err, "WRONGPASS")
}

func TestBuildClientOptsPasswordOnly(t *testing.T) {
	options := buildClientOpts(Config{Address: "localhost:6379", Password: "test-password"}, time.Second)
	require.Empty(t, options.Username)
	require.Equal(t, "test-password", options.Password)
}
