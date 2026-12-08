package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/giantswarm/mcp-oauth/providers"
)

// RevokeToken deletes one access token of an OAuth App or GitHub App
// (DELETE /applications/{client_id}/token) using the application's
// credentials. Other tokens and the user's authorization of the application
// remain.
func (p *Provider) RevokeToken(ctx context.Context, accessToken string) error {
	return p.revoke(ctx, "token", accessToken)
}

// RevokeGrant deletes the user's authorization of this application
// (DELETE /applications/{client_id}/grant), naming the user with
// accessToken, using the application's credentials. GitHub then deletes all
// tokens of the application for that user, including ones issued after
// accessToken.
func (p *Provider) RevokeGrant(ctx context.Context, accessToken string) error {
	return p.revoke(ctx, "grant", accessToken)
}

// revoke calls DELETE /applications/{client_id}/{resource} for the user that
// accessToken belongs to.
func (p *Provider) revoke(ctx context.Context, resource, accessToken string) error {
	if accessToken == "" {
		return errors.New("GitHub access token is required for revocation")
	}
	ctx, cancel := providers.EnsureTimeout(ctx, p.requestTimeout)
	defer cancel()

	// #nosec G117 -- GitHub requires access_token in this authenticated revocation request.
	body, err := json.Marshal(struct {
		AccessToken string `json:"access_token"`
	}{AccessToken: accessToken})
	if err != nil {
		return fmt.Errorf("encode GitHub %s revocation: %w", resource, err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete,
		"https://api.github.com/applications/"+url.PathEscape(p.ClientID)+"/"+resource, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create GitHub %s revocation request: %w", resource, err)
	}
	request.SetBasicAuth(p.ClientID, p.ClientSecret)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-GitHub-Api-Version", "2026-03-10")

	// Redirects can replay the credential-bearing body even when net/http
	// removes the Authorization header.
	client := *p.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("GitHub %s revocation request failed: %w", resource, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("GitHub %s revocation returned HTTP %d", resource, response.StatusCode)
	}
	return nil
}
