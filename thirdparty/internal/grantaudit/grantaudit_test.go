package grantaudit_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/thirdparty/internal/grantaudit"
)

var owner = providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "owner"}

type auditLine struct {
	Audit struct {
		EventType  string         `json:"event_type"`
		UserIDHash string         `json:"user_id_hash"`
		Details    map[string]any `json:"details"`
	} `json:"audit"`
}

func logged(t *testing.T, event string, owner providers.SubjectIdentifier, client string) auditLine {
	t.Helper()
	var out bytes.Buffer
	auditor := security.NewAuditor(slog.New(slog.NewJSONHandler(&out, nil)), true)

	grantaudit.Log(t.Context(), auditor, event, owner, client)

	var line auditLine
	require.NoError(t, json.Unmarshal(out.Bytes(), &line))
	return line
}

func TestLog_RecordsTheEventWithTheClientRegistration(t *testing.T) {
	line := logged(t, "grant_created", owner, "github")

	require.Equal(t, "grant_created", line.Audit.EventType)
	require.Equal(t, map[string]any{"client_registration": "github"}, line.Audit.Details)
}

func TestLog_IdentifiesTheOwnerByIssuerAndSubject(t *testing.T) {
	sameOwner := logged(t, "grant_revoked", owner, "gitlab")
	otherIssuer := logged(t, "grant_created", providers.SubjectIdentifier{Issuer: "https://other.example", Subject: owner.Subject}, "github")

	require.Equal(t, logged(t, "grant_created", owner, "github").Audit.UserIDHash, sameOwner.Audit.UserIDHash)
	require.NotEqual(t, sameOwner.Audit.UserIDHash, otherIssuer.Audit.UserIDHash, "a subject is unique only within its issuer")
}

func TestLog_RecordsNothingWithoutAnAuditor(t *testing.T) {
	require.NotPanics(t, func() { grantaudit.Log(t.Context(), nil, "grant_created", owner, "github") })
}
